package wireproxy

import (
	"net"
	"net/netip"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// VirtualTun stores a reference to netstack network and DNS configuration
type VirtualTun struct {
	Tnet   *netstack.Net
	Dev    *device.Device
	Logger *device.Logger
	Uapi   net.Listener
	Conf   *DeviceConfig
	// PingRecord stores the last time an IP was pinged
	PingRecord     map[string]uint64
	PingRecordLock *sync.Mutex
	// UDPRelayControl, when set, configures the SOCKS5 UDP relay sockets before they bind
	UDPRelayControl SocketControl
	// ListenerHook, when set, is told about each proxy listener once it is bound, and
	// again with open false once it closes
	ListenerHook ListenerHook
}

// ListenerHook reports a proxy listener on network "tcp" or "udp".
type ListenerHook func(network string, addr netip.AddrPort, open bool)

func (d *VirtualTun) reportListener(network string, addr net.Addr, open bool) {
	if d.ListenerHook == nil {
		return
	}
	var ap netip.AddrPort
	switch a := addr.(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case *net.UDPAddr:
		ap = a.AddrPort()
	default:
		return
	}
	d.ListenerHook(network, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), open)
}
