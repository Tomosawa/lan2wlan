// Package exitforwarder forwards IP packets from a single authorized exit
// session using a userspace stack and host TCP and UDP sockets.
package exitforwarder

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	packetMTU   = 1280
	packetQueue = 64
	maxFlows    = 32
	dialTimeout = 5 * time.Second
)

var (
	ErrClosed        = errors.New("exit forwarding session closed")
	ErrInvalidPacket = errors.New("invalid exit IP packet")
	ErrDenied        = errors.New("exit address not authorized")
)

// DialContext must dial a numeric destination over an authorized physical
// Windows interface. The caller supplies the binding for its current network.
type DialContext func(context.Context, string, string) (net.Conn, error)

type Config struct {
	ClientIPv4 netip.Addr
	ClientIPv6 netip.Addr
	LAN        []netip.Prefix
	Denied     []netip.Prefix
	Dial       DialContext
}

type Forwarder struct {
	ctx    context.Context
	cancel context.CancelFunc
	link   *channel.Endpoint
	stack  *stack.Stack
	config Config

	mu      sync.Mutex
	closed  bool
	workers sync.WaitGroup
	active  chan struct{}
	dropped atomic.Uint64
}

func New(parent context.Context, config Config) (*Forwarder, error) {
	if config.Dial == nil || (!config.ClientIPv4.IsValid() && !config.ClientIPv6.IsValid()) ||
		config.ClientIPv4.IsValid() && (!config.ClientIPv4.Is4() || !config.ClientIPv4.IsGlobalUnicast()) ||
		config.ClientIPv6.IsValid() && (!config.ClientIPv6.Is6() || config.ClientIPv6.Is4In6() || !config.ClientIPv6.IsGlobalUnicast()) ||
		len(config.LAN) > 32 || len(config.Denied) > 32 {
		return nil, ErrDenied
	}
	prefixes := make([]netip.Prefix, 0, len(config.LAN)+len(config.Denied))
	prefixes = append(prefixes, config.LAN...)
	prefixes = append(prefixes, config.Denied...)
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() {
			return nil, ErrDenied
		}
	}
	config.LAN = prefixes[:len(config.LAN):len(config.LAN)]
	config.Denied = prefixes[len(config.LAN):]
	ctx, cancel := context.WithCancel(parent)
	f := &Forwarder{ctx: ctx, cancel: cancel, config: config,
		link: channel.New(packetQueue, packetMTU, ""), active: make(chan struct{}, maxFlows)}
	f.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	f.registerHandlers()
	const nic tcpip.NICID = 1
	for _, configure := range []func() tcpip.Error{
		func() tcpip.Error { return f.stack.CreateNIC(nic, f.link) },
		func() tcpip.Error { return f.stack.SetPromiscuousMode(nic, true) },
		func() tcpip.Error { return f.stack.SetSpoofing(nic, true) },
	} {
		if err := configure(); err != nil {
			f.Close()
			return nil, fmt.Errorf("initialize user-space IP interface: %s", err)
		}
	}
	f.stack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	return f, nil
}

// WritePacket accepts an authenticated, decrypted packet from this specific
// exit session. No host socket is opened for an unassigned source address.
func (f *Forwarder) WritePacket(data []byte) error {
	if f.ctx.Err() != nil {
		return ErrClosed
	}
	if len(data) == 0 || len(data) > packetMTU {
		return ErrInvalidPacket
	}
	protocol, src, dst, err := packetAddresses(data)
	if err != nil {
		return err
	}
	if (src != f.config.ClientIPv4 && src != f.config.ClientIPv6) || !f.permits(dst) {
		return ErrDenied
	}
	if f.ctx.Err() != nil {
		return ErrClosed
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	defer packet.DecRef()
	f.link.InjectInbound(protocol, packet)
	return nil
}

// ReadPacket returns one response IP packet to the same exit session.
func (f *Forwarder) ReadPacket() ([]byte, error) {
	buffer := f.link.ReadContext(f.ctx)
	if buffer == nil {
		return nil, ErrClosed
	}
	defer buffer.DecRef()
	if f.ctx.Err() != nil {
		return nil, ErrClosed
	}
	view := buffer.ToView()
	defer view.Release()
	return append([]byte(nil), view.AsSlice()...), nil
}

func (f *Forwarder) RejectedFlows() uint64 {
	return f.dropped.Load()
}

func (f *Forwarder) Close() {
	f.mu.Lock()
	owned := !f.closed
	f.closed = true
	f.cancel()
	f.mu.Unlock()
	if !owned {
		return
	}
	f.link.Close()
	f.stack.Close()
	f.workers.Wait()
	f.stack.Wait()
}

func (f *Forwarder) startFlow() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed && f.ctx.Err() == nil {
		select {
		case f.active <- struct{}{}:
			f.workers.Add(1)
			return true
		default:
		}
	}
	f.dropped.Add(1)
	return false
}

func (f *Forwarder) endFlow() {
	<-f.active
	f.workers.Done()
}

func packetAddresses(data []byte) (tcpip.NetworkProtocolNumber, netip.Addr, netip.Addr, error) {
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if !ip.IsValid(len(data)) || int(ip.TotalLength()) != len(data) {
			break
		}
		return ipv4.ProtocolNumber, netip.AddrFrom4(ip.SourceAddress().As4()), netip.AddrFrom4(ip.DestinationAddress().As4()), nil
	case header.IPv6Version:
		ip := header.IPv6(data)
		if !ip.IsValid(len(data)) || int(ip.PayloadLength())+header.IPv6MinimumSize != len(data) {
			break
		}
		return ipv6.ProtocolNumber, netip.AddrFrom16(ip.SourceAddress().As16()), netip.AddrFrom16(ip.DestinationAddress().As16()), nil
	}
	return 0, netip.Addr{}, netip.Addr{}, ErrInvalidPacket
}

var restrictedIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func (f *Forwarder) permits(dst netip.Addr) bool {
	if !dst.IsGlobalUnicast() || dst.Is4In6() || dst == f.config.ClientIPv4 || dst == f.config.ClientIPv6 {
		return false
	}
	for _, prefix := range f.config.Denied {
		if prefix.Contains(dst) {
			return false
		}
	}
	for _, prefix := range restrictedIPv4 {
		if prefix.Contains(dst) {
			return false
		}
	}
	if dst.IsPrivate() {
		for _, prefix := range f.config.LAN {
			if prefix.Contains(dst) {
				return true
			}
		}
		return false
	}
	return true
}
