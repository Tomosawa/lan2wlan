package exitforwarder

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/netutil"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

var (
	ClientIPv4   = netip.AddrFrom4([4]byte{198, 18, 0, 2})
	ClientIPv6   = netip.MustParseAddr("fd42:6567:7265:7373::2")
	exitResolver = netip.MustParseAddrPort("1.1.1.1:53")
)

// ProxyClient originates traffic inside the tunnel. The only native socket
// it creates listens on loopback; DNS and application traffic use the stack.
type ProxyClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	link      *channel.Endpoint
	stack     *stack.Stack
	listener  net.Listener
	server    *http.Server
	transport *http.Transport
	closeOnce sync.Once
}

func NewProxyClient(parent context.Context) (*ProxyClient, error) {
	ctx, cancel := context.WithCancel(parent)
	p := &ProxyClient{ctx: ctx, cancel: cancel, link: channel.New(packetQueue, packetMTU, "")}
	p.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := p.configure(); err != nil {
		p.Close()
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		p.Close()
		return nil, err
	}
	p.listener = netutil.LimitListener(listener, maxFlows)
	p.transport = &http.Transport{
		DialContext: p.dial, DisableKeepAlives: true,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	p.server = &http.Server{
		Handler: http.HandlerFunc(p.handle), ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 15 * time.Second,
		MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx },
	}
	go p.server.Serve(p.listener)
	return p, nil
}

func (p *ProxyClient) configure() error {
	if err := p.stack.CreateNIC(1, p.link); err != nil {
		return errors.New(err.String())
	}
	for _, a := range []netip.Addr{ClientIPv4, ClientIPv6} {
		protocol := ipv6.ProtocolNumber
		if a.Is4() {
			protocol = ipv4.ProtocolNumber
		}
		address := tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tcpip.AddrFromSlice(a.AsSlice()), PrefixLen: a.BitLen(),
		}}
		if err := p.stack.AddProtocolAddress(1, address, stack.AddressProperties{}); err != nil {
			return errors.New(err.String())
		}
	}
	p.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	return nil
}

func (p *ProxyClient) Port() int {
	return p.listener.Addr().(*net.TCPAddr).Port
}

func (p *ProxyClient) Close() {
	p.closeOnce.Do(func() {
		p.cancel()
		if p.server != nil {
			p.server.Close()
		}
		if p.transport != nil {
			p.transport.CloseIdleConnections()
		}
		p.link.Close()
		p.stack.Close()
		p.stack.Wait()
	})
}

func (p *ProxyClient) ReadPacket() ([]byte, error) {
	packet := p.link.ReadContext(p.ctx)
	if packet == nil {
		return nil, ErrClosed
	}
	defer packet.DecRef()
	if p.ctx.Err() != nil {
		return nil, ErrClosed
	}
	view := packet.ToView()
	defer view.Release()
	return append([]byte(nil), view.AsSlice()...), nil
}

func (p *ProxyClient) WritePacket(data []byte) error {
	if p.ctx.Err() != nil {
		return ErrClosed
	}
	if len(data) == 0 || len(data) > packetMTU {
		return ErrInvalidPacket
	}
	protocol, _, destination, err := packetAddresses(data)
	if err != nil {
		return err
	}
	if destination != ClientIPv4 && destination != ClientIPv6 {
		return ErrDenied
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
	defer packet.DecRef()
	p.link.InjectInbound(protocol, packet)
	return nil
}

func (p *ProxyClient) dial(ctx context.Context, _ string, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, ErrInvalidPacket
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, addr := range addrs {
		addr = addr.Unmap()
		protocol := ipv6.ProtocolNumber
		if addr.Is4() {
			protocol = ipv4.ProtocolNumber
		}
		conn, dialErr := gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{
			NIC: 1, Addr: tcpip.AddrFromSlice(addr.AsSlice()), Port: uint16(port),
		}, protocol)
		if dialErr == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, ErrDenied
}

func (p *ProxyClient) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return nil, ErrDenied
		}
		return []netip.Addr{addr}, nil
	}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(exitResolver.Addr().As4()), Port: exitResolver.Port()}
		if strings.HasPrefix(network, "tcp") {
			return gonet.DialContextTCP(ctx, p.stack, addr, ipv4.ProtocolNumber)
		}
		return gonet.DialUDP(p.stack, nil, &addr, ipv4.ProtocolNumber)
	}}
	result, err := resolver.LookupNetIP(ctx, "ip", host)
	if len(result) > 8 {
		result = result[:8]
	}
	return result, err
}

func (p *ProxyClient) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connectHTTP(w, r)
		return
	}
	if r.URL.Scheme != "http" || r.URL.Host == "" || r.URL.User != nil {
		http.Error(w, "An absolute HTTP URL is required", http.StatusBadRequest)
		return
	}
	request := r.Clone(r.Context())
	request.RequestURI = ""
	stripProxyHeaders(request.Header)
	reply, err := p.transport.RoundTrip(request)
	if err != nil {
		http.Error(w, "Exit path unavailable", http.StatusBadGateway)
		return
	}
	defer reply.Body.Close()
	stripProxyHeaders(reply.Header)
	for key, values := range reply.Header {
		w.Header()[key] = values
	}
	w.WriteHeader(reply.StatusCode)
	io.Copy(w, reply.Body)
}

func (p *ProxyClient) connectHTTP(w http.ResponseWriter, r *http.Request) {
	remote, err := p.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "Exit path unavailable", http.StatusBadGateway)
		return
	}
	defer remote.Close()
	local, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer local.Close()
	closed := func() { local.Close(); remote.Close() }
	stop := context.AfterFunc(p.ctx, closed)
	defer stop()
	local.SetDeadline(time.Time{})
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer closed()
		io.Copy(deadlineConn{remote, p.ctx, 2 * time.Minute}, buffered.Reader)
	}()
	io.Copy(deadlineConn{local, p.ctx, 2 * time.Minute}, deadlineConn{remote, p.ctx, 2 * time.Minute})
	closed()
	<-finished
}

func stripProxyHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(name)
	}
}
