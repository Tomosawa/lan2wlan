package exitforwarder

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (f *Forwarder) registerHandlers() {
	streams := tcp.NewForwarder(f.stack, 32<<10, maxFlows, f.acceptTCP)
	f.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, streams.HandlePacket)
	f.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		// UDP endpoint creation consumes the current dispatch synchronously.
		// The request must not retain or copy the dispatch packet on rejection.
		return f.acceptUDP(udp.NewForwarderRequest(f.stack, id, packet))
	})
}

func (f *Forwarder) acceptTCP(request *tcp.ForwarderRequest) {
	destination := targetEndpoint(request.ID())
	if !f.permits(destination.Addr()) || !f.startFlow() {
		request.Complete(true)
		return
	}
	defer f.endFlow()
	remote, err := f.connect("tcp", destination)
	if err != nil {
		request.Complete(true)
		return
	}
	defer remote.Close()
	queue := new(waiter.Queue)
	endpoint, errTCP := request.CreateEndpoint(queue)
	request.Complete(errTCP != nil)
	if errTCP != nil {
		f.dropped.Add(1)
		return
	}
	endpoint.SocketOptions().SetReceiveBufferSize(32<<10, false)
	endpoint.SocketOptions().SetSendBufferSize(32<<10, false)
	local := gonet.NewTCPConn(queue, endpoint)
	defer local.Close()
	f.bridge(local, remote, false)
}

func (f *Forwarder) acceptUDP(request *udp.ForwarderRequest) bool {
	destination := targetEndpoint(request.ID())
	if !f.permits(destination.Addr()) || !f.startFlow() {
		return false
	}
	queue := new(waiter.Queue)
	endpoint, err := request.CreateEndpoint(queue)
	if err != nil {
		f.dropped.Add(1)
		f.endFlow()
		return false
	}
	endpoint.SocketOptions().SetReceiveBufferSize(32<<10, false)
	local := gonet.NewUDPConn(queue, endpoint)
	go func() {
		defer f.endFlow()
		defer local.Close()
		remote, err := f.connect("udp", destination)
		if err != nil {
			return
		}
		defer remote.Close()
		f.bridge(local, remote, true)
	}()
	return true
}

func targetEndpoint(id stack.TransportEndpointID) netip.AddrPort {
	var ip netip.Addr
	switch id.LocalAddress.Len() {
	case 4:
		ip = netip.AddrFrom4(id.LocalAddress.As4())
	case 16:
		ip = netip.AddrFrom16(id.LocalAddress.As16())
	}
	return netip.AddrPortFrom(ip, id.LocalPort)
}

func (f *Forwarder) connect(network string, destination netip.AddrPort) (net.Conn, error) {
	if f.ctx.Err() != nil {
		return nil, ErrClosed
	}
	ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
	defer cancel()
	remote, err := f.config.Dial(ctx, network, destination.String())
	if err != nil {
		f.dropped.Add(1)
		return nil, err
	}
	if f.ctx.Err() != nil {
		remote.Close()
		return nil, ErrClosed
	}
	return remote, nil
}

type deadlineConn struct {
	net.Conn
	ctx  context.Context
	idle time.Duration
}

func (c deadlineConn) Read(data []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Read(data)
}

func (c deadlineConn) Write(data []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.SetWriteDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Write(data)
}

func (f *Forwarder) bridge(local, remote net.Conn, datagram bool) {
	closePair := func() {
		local.Close()
		remote.Close()
	}
	defer closePair()
	stop := context.AfterFunc(f.ctx, closePair)
	defer stop()
	idle := 2 * time.Minute
	bufferSize := 16 << 10
	if datagram {
		idle = 30 * time.Second
		bufferSize = 65535
	}
	copyOne := func(to, from net.Conn) {
		sink := deadlineConn{to, f.ctx, idle}
		source := deadlineConn{from, f.ctx, idle}
		if _, err := io.CopyBuffer(sink, source, make([]byte, bufferSize)); err != nil || datagram {
			closePair()
			return
		}
		if writer, ok := to.(interface{ CloseWrite() error }); ok {
			if err := writer.CloseWrite(); err == nil {
				return
			}
		}
		closePair()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyOne(remote, local)
	}()
	copyOne(local, remote)
	<-done
}

// Require TCP and UDP endpoints to have the expected transport interfaces.
var (
	_ net.Conn = (*gonet.TCPConn)(nil)
	_ net.Conn = (*gonet.UDPConn)(nil)
)
