package wireproxy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/rand"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	srand "crypto/rand"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/things-go/go-socks5"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// RoutineSpawner starts a proxy routine (socks5, http) after the configuration is parsed.
type RoutineSpawner interface {
	// Listen binds the routine's listeners, so a port conflict fails before the proxy reports
	// itself up. serve accepts connections until ctx is done, and ctx closes the listeners
	// even if serve never runs.
	Listen(ctx context.Context, vt *VirtualTun) (serve func() error, err error)
}

// CredentialValidator stores the authentication data of a socks5 proxy
type CredentialValidator struct {
	username string
	password string
}

// Valid checks the authentication data in CredentialValidator and compare them
// to username and password in constant time.
func (c CredentialValidator) Valid(username, password string) bool {
	u := subtle.ConstantTimeCompare([]byte(c.username), []byte(username))
	p := subtle.ConstantTimeCompare([]byte(c.password), []byte(password))
	return u&p == 1
}

func (d *VirtualTun) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.Logger.Verbosef("Health metric request: %s", r.URL.Path)
	switch path.Clean(r.URL.Path) {
	case "/readyz":
		body, err := json.Marshal(d.PingRecord)
		if err != nil {
			d.Logger.Errorf("Failed to get device metrics: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		status := http.StatusOK
		for _, record := range d.PingRecord {
			lastPong := time.Unix(int64(record), 0)
			// +2 seconds to account for the time it takes to ping the IP
			if time.Since(lastPong) > time.Duration(d.Conf.CheckAliveInterval+2)*time.Second {
				status = http.StatusServiceUnavailable
				break
			}
		}

		w.WriteHeader(status)
		_, _ = w.Write(body)
		_, _ = w.Write([]byte("\n"))
	case "/metrics":
		get, err := d.Dev.IpcGet()
		if err != nil {
			d.Logger.Errorf("Failed to get device metrics: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var buf bytes.Buffer
		buf.Grow(len(get) + (strings.Count(get, "\n") * 2))
		for _, peer := range strings.Split(get, "\n") {
			pair := strings.SplitN(peer, "=", 2)
			if len(pair) != 2 {
				buf.WriteString(peer)
				continue
			}
			if pair[0] == "private_key" || pair[0] == "preshared_key" {
				pair[1] = "REDACTED"
			}
			buf.WriteString(pair[0])
			buf.WriteString("=")
			buf.WriteString(pair[1])
			buf.WriteString("\n")
		}

		w.WriteHeader(http.StatusOK)
		buf.WriteTo(w)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *VirtualTun) pingIPs() {
	for _, addr := range d.Conf.CheckAlive {
		socket, err := d.Tnet.Dial("ping", addr.String())
		if err != nil {
			d.Logger.Errorf("Failed to ping %s: %v", addr, err)
			continue
		}

		data := make([]byte, 16)
		_, _ = srand.Read(data)

		requestPing := icmp.Echo{
			Seq:  rand.Intn(1 << 16),
			Data: data,
		}

		var icmpBytes []byte
		if addr.Is4() {
			icmpBytes, _ = (&icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &requestPing}).Marshal(nil)
		} else if addr.Is6() {
			icmpBytes, _ = (&icmp.Message{Type: ipv6.ICMPTypeEchoRequest, Code: 0, Body: &requestPing}).Marshal(nil)
		} else {
			d.Logger.Errorf("Failed to ping %s: invalid address: %s", addr, addr.String())
			continue
		}

		_ = socket.SetReadDeadline(time.Now().Add(time.Duration(d.Conf.CheckAliveInterval) * time.Second))
		_, err = socket.Write(icmpBytes)
		if err != nil {
			d.Logger.Errorf("Failed to ping %s: %v", addr, err)
			continue
		}

		addr := addr
		go func() {
			n, err := socket.Read(icmpBytes[:])
			if err != nil {
				d.Logger.Errorf("Failed to read ping response from %s: %v", addr, err)
				return
			}

			replyPacket, err := icmp.ParseMessage(1, icmpBytes[:n])
			if err != nil {
				d.Logger.Errorf("Failed to parse ping response from %s: %v", addr, err)
				return
			}

			if addr.Is4() {
				replyPing, ok := replyPacket.Body.(*icmp.Echo)
				if !ok {
					d.Logger.Errorf("Failed to parse ping response from %s: invalid reply type: %s", addr, replyPacket.Type)
					return
				}
				if !bytes.Equal(replyPing.Data, requestPing.Data) || replyPing.Seq != requestPing.Seq {
					d.Logger.Errorf("Failed to parse ping response from %s: invalid ping reply: %v", addr, replyPing)
					return
				}
			}

			if addr.Is6() {
				replyPing, ok := replyPacket.Body.(*icmp.RawBody)
				if !ok {
					d.Logger.Errorf("Failed to parse ping response from %s: invalid reply type: %s", addr, replyPacket.Type)
					return
				}

				seq := binary.BigEndian.Uint16(replyPing.Data[2:4])
				pongBody := replyPing.Data[4:]
				if !bytes.Equal(pongBody, requestPing.Data) || int(seq) != requestPing.Seq {
					d.Logger.Errorf("Failed to parse ping response from %s: invalid ping reply: %v", addr, replyPing)
					return
				}
			}

			d.PingRecordLock.Lock()
			d.PingRecord[addr.String()] = uint64(time.Now().Unix())
			d.PingRecordLock.Unlock()

			defer socket.Close()
		}()
	}
}

func (d *VirtualTun) StartPingIPs() {
	for _, addr := range d.Conf.CheckAlive {
		d.PingRecord[addr.String()] = 0
	}

	go func() {
		for {
			d.pingIPs()
			time.Sleep(time.Duration(d.Conf.CheckAliveInterval) * time.Second)
		}
	}()
}

// Listen binds a socks5 server.
func (config *Socks5Config) Listen(ctx context.Context, vt *VirtualTun) (func() error, error) {
	logger := vt.Logger
	logger.Verbosef("SOCKS5 starting for bindAddress %s", config.BindAddress)
	var authMethods []socks5.Authenticator
	if username := config.Username; username != "" {
		logger.Verbosef("SOCKS5 using authentication")
		authMethods = append(authMethods, socks5.UserPassAuthenticator{
			Credentials: socks5.StaticCredentials{username: config.Password},
		})
	} else {
		logger.Verbosef("SOCKS5 using no authentication")
		authMethods = append(authMethods, socks5.NoAuthAuthenticator{})
	}

	listener, udpConn, err := listenSocks(config.BindAddress, vt.UDPRelayControl)
	if err != nil {
		logger.Errorf("SOCKS5 listen failed: %v", err)
		return nil, err
	}
	logger.Verbosef("SOCKS5 listener bound successfully on %s", listener.Addr())

	dialer := newTUNDialer(vt)
	relay := newUDPRelay(udpConn, dialer.DialContext, logger.Verbosef)
	go relay.serve()
	vt.reportListener("tcp", listener.Addr(), true)
	vt.reportListener("udp", udpConn.LocalAddr(), true)
	go func() {
		<-ctx.Done()
		listener.Close()
		relay.close()
		vt.reportListener("tcp", listener.Addr(), false)
		vt.reportListener("udp", udpConn.LocalAddr(), false)
		logger.Verbosef("SOCKS5 listener closed on context done")
	}()

	options := []socks5.Option{
		// Hostnames are resolved by the shared tunnel dialer (dial.go).
		socks5.WithDial(dialer.DialContext),
		socks5.WithResolver(dialer.resolver),
		socks5.WithAuthMethods(authMethods),
		// UDP replies are appended onto the slice, so SOCKS gets the
		// zero-length view of the shared pool
		socks5.WithBufferPool(socksBuffers),
		socks5.WithAssociateHandle(relay.associate),
	}

	server := socks5.NewServer(options...)
	logger.Verbosef("SOCKS5 server object created")

	return func() error {
		for {
			conn, err := listener.Accept()
			if err != nil {
				var opErr *net.OpError
				if errors.As(err, &opErr) && errors.Is(opErr.Err, net.ErrClosed) {
					logger.Verbosef("SOCKS5 accept loop exited gracefully on listener close")
					return nil // Graceful shutdown
				}
				logger.Errorf("SOCKS5 accept error: %v", err)
				return err
			}
			logger.Verbosef("SOCKS5 accepted connection from %s", conn.RemoteAddr())
			go config.serveAccepted(server, dialer, logger, conn)
		}
	}, nil
}

func (config *Socks5Config) serveAccepted(server *socks5.Server, dialer *tunDialer, logger *device.Logger, conn net.Conn) {
	if config.AllowSocks4 {
		if config.Username != "" || config.Password != "" {
			logger.Verbosef("SOCKS4 enabled but auth is set; SOCKS4 has no password, serving SOCKS5 only")
		} else {
			serveSocksConn(server, dialer, logger, conn)
			return
		}
	}
	defer func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			logger.Errorf("SOCKS5 network connect close failed: %v", err)
		}
	}()
	if err := server.ServeConn(conn); err != nil && !isBenignConnError(err) {
		logger.Errorf("SOCKS5 ServeConn error for %s: %v", conn.RemoteAddr(), err)
	}
}

// Listen binds an http server.
func (config *HTTPConfig) Listen(ctx context.Context, vt *VirtualTun) (func() error, error) {
	logger := vt.Logger
	logger.Verbosef("HTTP starting for bindAddress %s", config.BindAddress)

	server := &HTTPServer{
		config: config,
		// All proxy protocols share one tunnel dialer (dial.go) so
		// hostname resolution behaves identically on every path.
		dial:         newTUNDialer(vt).Dial,
		auth:         CredentialValidator{config.Username, config.Password},
		logger:       logger,
		authRequired: config.Username != "" || config.Password != "",
	}
	if server.authRequired {
		logger.Verbosef("HTTP using authentication with username %s", config.Username)
	} else {
		logger.Verbosef("HTTP using no authentication")
	}

	host, _, err := net.SplitHostPort(config.BindAddress)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen(listenNetwork("tcp", host), config.BindAddress)
	if err != nil {
		logger.Errorf("HTTP net.Listen failed: %v", err)
		return nil, err
	}
	logger.Verbosef("HTTP listener bound successfully on %s", listener.Addr())
	vt.reportListener("tcp", listener.Addr(), true)
	go func() {
		<-ctx.Done()
		listener.Close()
		vt.reportListener("tcp", listener.Addr(), false)
	}()
	return func() error { return server.Serve(ctx, listener) }, nil
}
