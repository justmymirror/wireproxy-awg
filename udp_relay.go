package wireproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

// SocketControl configures a socket before it binds, like net.ListenConfig.Control.
type SocketControl func(network, address string, c syscall.RawConn) error

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// maxPortTries bounds the search for a port that is free for both TCP and UDP.
const maxPortTries = 16

// listenSocks binds the SOCKS5 TCP listener and its UDP relay on the same port, so a
// firewall can open one port number for both. A fixed port fails if either is taken.
// Port 0 retries until it finds a port free for both.
func listenSocks(bindAddress string, control SocketControl) (net.Listener, *net.UDPConn, error) {
	host, port, err := net.SplitHostPort(bindAddress)
	if err != nil {
		return nil, nil, err
	}
	lc := net.ListenConfig{}
	if needsControl(host) {
		lc.Control = control
	}
	tries := 1
	if port == "0" {
		tries = maxPortTries
	}
	for range tries {
		tl, err := net.Listen(listenNetwork("tcp", host), bindAddress)
		if err != nil {
			return nil, nil, err
		}
		p := tl.Addr().(*net.TCPAddr).Port
		pc, err := lc.ListenPacket(context.Background(), listenNetwork("udp", host), net.JoinHostPort(host, strconv.Itoa(p)))
		if err == nil {
			return tl, pc.(*net.UDPConn), nil
		}
		tl.Close()
		if port != "0" {
			return nil, nil, fmt.Errorf("udp relay on port %d: %w", p, err)
		}
	}
	return nil, nil, errors.New("no port free for both tcp and udp")
}

// listenNetwork keeps an IPv4 bind address on an IPv4 socket. Go otherwise opens 0.0.0.0 as a
// dual-stack socket, which macOS and Windows let bind next to another app's IPv4 socket on the
// same port, so a port conflict would go unnoticed and that app would get the IPv4 traffic.
func listenNetwork(proto, host string) string {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		return proto + "4"
	}
	return proto
}

// needsControl reports whether relay sockets on host can reach clients off this device.
// A loopback relay only talks to a local client, which never goes through a VPN.
func needsControl(host string) bool {
	if host == "localhost" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err != nil || !ip.Unmap().IsLoopback()
}

// udpRelay is the SOCKS5 UDP relay shared by every association of one server. It
// accepts datagrams only from the IP of an authenticated TCP association (RFC 1928
// section 7) and sends each association's replies back to its own client address.
type udpRelay struct {
	conn   *net.UDPConn
	port   int
	dial   dialFunc
	logger func(format string, args ...any)

	mu     sync.Mutex
	assocs []*association
	bySrc  map[netip.AddrPort]*association
}

type association struct {
	ctx      context.Context
	client   netip.Addr
	declared *statute.AddrSpec
	// src is the client's UDP address, learned from its first datagram
	src     netip.AddrPort
	targets map[string]net.Conn
}

func newUDPRelay(conn *net.UDPConn, dial dialFunc, logger func(format string, args ...any)) *udpRelay {
	return &udpRelay{
		conn:   conn,
		port:   conn.LocalAddr().(*net.UDPAddr).Port,
		dial:   dial,
		logger: logger,
		bySrc:  make(map[netip.AddrPort]*association),
	}
}

// associate handles SOCKS5 UDP ASSOCIATE. The association lives as long as the TCP connection.
func (r *udpRelay) associate(ctx context.Context, writer io.Writer, request *socks5.Request) error {
	tcpLocal, ok := request.LocalAddr.(*net.TCPAddr)
	if !ok {
		_ = socks5.SendReply(writer, statute.RepServerFailure, nil)
		return fmt.Errorf("local address is not TCP: %T", request.LocalAddr)
	}
	client, ok := clientIP(request.RemoteAddr)
	if !ok {
		_ = socks5.SendReply(writer, statute.RepServerFailure, nil)
		return fmt.Errorf("remote address is not TCP: %T", request.RemoteAddr)
	}
	a := &association{ctx: ctx, client: client, declared: request.DestAddr, targets: make(map[string]net.Conn)}
	r.add(a)
	defer r.remove(a)

	if err := socks5.SendReply(writer, statute.RepSuccess, &net.UDPAddr{IP: tcpLocal.IP, Port: r.port}); err != nil {
		return fmt.Errorf("failed to send reply, %v", err)
	}

	buf := socksBuffers.Get()[:bufSize]
	defer socksBuffers.Put(buf)
	for {
		if _, err := request.Reader.Read(buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
	}
}

func (r *udpRelay) add(a *association) {
	r.mu.Lock()
	r.assocs = append(r.assocs, a)
	r.mu.Unlock()
}

func (r *udpRelay) remove(a *association) {
	r.mu.Lock()
	r.assocs = slices.DeleteFunc(r.assocs, func(x *association) bool { return x == a })
	if a.src.IsValid() && r.bySrc[a.src] == a {
		delete(r.bySrc, a.src)
	}
	targets := a.targets
	a.targets = nil
	r.mu.Unlock()
	for _, c := range targets {
		c.Close()
	}
}

// lookup finds the association a datagram from src belongs to. A source seen for the
// first time goes to the oldest association from that IP that has no source yet.
func (r *udpRelay) lookup(src netip.AddrPort) *association {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.bySrc[src]; ok {
		return a
	}
	for _, a := range r.assocs {
		if !a.src.IsValid() && fromClient(src, a.client, a.declared) {
			a.src = src
			r.bySrc[src] = a
			return a
		}
	}
	return nil
}

// serve relays datagrams until the relay socket closes.
func (r *udpRelay) serve() {
	buf := socksBuffers.Get()[:bufSize]
	defer socksBuffers.Put(buf)
	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		src := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		a := r.lookup(src)
		if a == nil {
			continue
		}
		pk, err := statute.ParseDatagram(buf[:n])
		if err != nil {
			continue
		}
		dst := pk.DstAddr.String()
		target, err := r.target(a, from, dst, pk.Header())
		if err != nil {
			r.logger("udp relay: dial %s: %v", dst, err)
			continue
		}
		if _, err := target.Write(pk.Data); err != nil {
			r.logger("udp relay: write to %s: %v", dst, err)
		}
	}
}

// target returns the association's connection to dst, dialing it on first use.
func (r *udpRelay) target(a *association, from netip.AddrPort, dst string, header []byte) (net.Conn, error) {
	r.mu.Lock()
	c, ok := a.targets[dst]
	r.mu.Unlock()
	if ok {
		return c, nil
	}
	c, err := r.dial(a.ctx, "udp", dst)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if a.targets == nil {
		// the association ended while dialing
		r.mu.Unlock()
		c.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := a.targets[dst]; ok {
		r.mu.Unlock()
		c.Close()
		return existing, nil
	}
	a.targets[dst] = c
	r.mu.Unlock()
	go r.replyToClient(a, c, from, dst, header)
	return c, nil
}

func (r *udpRelay) replyToClient(a *association, target net.Conn, client netip.AddrPort, dst string, header []byte) {
	buf := socksBuffers.Get()[:bufSize]
	out := socksBuffers.Get()
	defer func() {
		target.Close()
		r.mu.Lock()
		if a.targets != nil && a.targets[dst] == target {
			delete(a.targets, dst)
		}
		r.mu.Unlock()
		socksBuffers.Put(buf)
		socksBuffers.Put(out)
	}()
	for {
		n, err := target.Read(buf)
		if err != nil {
			return
		}
		out = append(append(out[:0], header...), buf[:n]...)
		if _, err := r.conn.WriteToUDPAddrPort(out, client); err != nil {
			return
		}
	}
}

func (r *udpRelay) close() {
	r.conn.Close()
	r.mu.Lock()
	assocs := slices.Clone(r.assocs)
	r.mu.Unlock()
	for _, a := range assocs {
		r.remove(a)
	}
}

func clientIP(addr net.Addr) (netip.Addr, bool) {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	return ip.Unmap(), ok
}

// fromClient reports whether a datagram from src can belong to an association: the TCP
// client's IP, and the address and port it declared when it gave one.
func fromClient(src netip.AddrPort, client netip.Addr, declared *statute.AddrSpec) bool {
	if src.Addr().Unmap() != client {
		return false
	}
	if declared == nil {
		return true
	}
	if ip, ok := netip.AddrFromSlice(declared.IP); ok && !ip.Unmap().IsUnspecified() && ip.Unmap() != client {
		return false
	}
	return declared.Port == 0 || declared.Port == int(src.Port())
}
