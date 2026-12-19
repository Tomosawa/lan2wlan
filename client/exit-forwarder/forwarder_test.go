package exitforwarder

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"
	"time"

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

func TestHTTPProxyUsesExitForIPv4AndIPv6(t *testing.T) {
	for _, address := range []string{"198.51.100.9", "2001:db8::9"} {
		t.Run(address, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/test" {
					t.Errorf("upstream path = %q", r.URL.Path)
				}
				io.WriteString(w, "served through the exit")
			}))
			defer upstream.Close()
			target := net.JoinHostPort(address, "41881")
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			gateway, err := New(ctx, Config{
				ClientIPv4: ClientIPv4, ClientIPv6: ClientIPv6,
				Dial: func(ctx context.Context, network, destination string) (net.Conn, error) {
					if network != "tcp" || destination != target {
						t.Errorf("unexpected exit dial %q %q", network, destination)
					}
					return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.Close()
			consumer, err := NewProxyClient(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer consumer.Close()
			pump := func(read func() ([]byte, error), write func([]byte) error) {
				for {
					packet, err := read()
					if err != nil || write(packet) != nil {
						return
					}
				}
			}
			go pump(gateway.ReadPacket, consumer.WritePacket)
			go pump(consumer.ReadPacket, gateway.WritePacket)
			proxy := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(consumer.Port())}
			client := &http.Client{Timeout: 7 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
			defer client.CloseIdleConnections()
			response, err := client.Get("http://" + target + "/test")
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if response.StatusCode != 200 || err != nil || string(body) != "served through the exit" {
				t.Fatalf("response = %d %q %v", response.StatusCode, body, err)
			}
		})
	}
}

func TestExitForwardsTCPAndUDPAcrossBothAddressFamilies(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, family := range []string{"4", "6"} {
			t.Run(network+family, func(t *testing.T) {
				target := netip.MustParseAddrPort("198.51.100.9:43500")
				client := netip.MustParseAddr("198.18.0.2")
				protocol := ipv4.ProtocolNumber
				local := "127.0.0.1:0"
				if family == "6" {
					target = netip.MustParseAddrPort("[2001:db8::9]:43500")
					client = netip.MustParseAddr("fd42:4:1::2")
					protocol = ipv6.ProtocolNumber
					local = "[::1]:0"
				}
				hostAddress := echoHost(t, network+family, local)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				config := Config{Dial: func(ctx context.Context, gotNetwork, gotDestination string) (net.Conn, error) {
					if gotNetwork != network || gotDestination != target.String() {
						t.Errorf("host socket %s %s, want %s %s", gotNetwork, gotDestination, network, target)
					}
					return (&net.Dialer{}).DialContext(ctx, network+family, hostAddress)
				}}
				if client.Is4() {
					config.ClientIPv4 = client
				} else {
					config.ClientIPv6 = client
				}
				exit, err := New(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				defer exit.Close()
				clientStack := simulatedClient(t, ctx, exit, client, protocol)
				dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(target.Addr().AsSlice()), Port: target.Port()}
				var conn net.Conn
				if network == "tcp" {
					conn, err = gonet.DialContextTCP(ctx, clientStack, dst, protocol)
				} else {
					conn, err = gonet.DialUDP(clientStack, nil, &dst, protocol)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				want := []byte("forwarded by a host socket")
				if _, err := conn.Write(want); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(want))
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(want) {
					t.Fatalf("reply = %q, %v", got, err)
				}
			})
		}
	}
}

func echoHost(t *testing.T, network, addr string) string {
	t.Helper()
	if network == "tcp4" || network == "tcp6" {
		l, err := net.Listen(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			io.Copy(conn, conn)
		}()
		return l.Addr().String()
	}
	l, err := net.ListenPacket(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		data := make([]byte, packetMTU)
		n, peer, err := l.ReadFrom(data)
		if err == nil {
			l.WriteTo(data[:n], peer)
		}
	}()
	return l.LocalAddr().String()
}

func simulatedClient(t *testing.T, ctx context.Context, exit *Forwarder, addr netip.Addr, protocol tcpip.NetworkProtocolNumber) *stack.Stack {
	t.Helper()
	link := channel.New(packetQueue, packetMTU, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	client := tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: tcpip.AddressWithPrefix{
		Address: tcpip.AddrFromSlice(addr.AsSlice()), PrefixLen: addr.BitLen(),
	}}
	if err := s.AddProtocolAddress(1, client, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	t.Cleanup(func() { link.Close(); s.Close(); s.Wait() })
	go func() {
		for {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			err := exit.WritePacket(view.AsSlice())
			view.Release()
			packet.DecRef()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			data, err := exit.ReadPacket()
			if err != nil {
				return
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(protocol, packet)
			packet.DecRef()
		}
	}()
	return s
}

func TestExitForwarderRejectsSpoofingAndProtectedDestinations(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := netip.MustParseAddr("198.18.0.2")
	f, err := New(ctx, Config{
		ClientIPv4: client,
		LAN:        []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")},
		Denied:     []netip.Prefix{netip.MustParsePrefix("192.168.2.7/32")},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrDenied
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, bad := range []string{"127.0.0.1", "192.168.1.1", "192.168.2.7", "169.254.169.254", "100.64.0.1", "224.0.0.251"} {
		if f.permits(netip.MustParseAddr(bad)) {
			t.Errorf("permitted %s", bad)
		}
	}
	if !f.permits(netip.MustParseAddr("192.168.2.8")) {
		t.Fatal("configured LAN blocked")
	}
	packet := header.IPv4(make([]byte, header.IPv4MinimumSize))
	packet.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)), TTL: 32,
		SrcAddr: tcpip.AddrFrom4([4]byte{198, 18, 0, 3}),
		DstAddr: tcpip.AddrFrom4([4]byte{192, 168, 2, 8}),
	})
	if err := f.WritePacket(packet); err != ErrDenied {
		t.Fatalf("spoofed source = %v", err)
	}
	cancel()
	if _, err := f.ReadPacket(); err != ErrClosed {
		t.Fatalf("canceled session read = %v", err)
	}
}
