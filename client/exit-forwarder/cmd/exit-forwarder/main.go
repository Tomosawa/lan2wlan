//go:build windows || darwin

// exit-forwarder is a private, stdio-only worker for one exit authorization.
// The parent owns authorization and transport. It closes the worker's stdin
// or lets the short monotonic lease expire when it can no longer forward.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	exit "github.com/yhan-sun/p2wlan/client/exit-forwarder"
)

const (
	maxFrame    = 8192
	maxPacket   = 1280
	maxLeaseMS  = 30000
	setupFrame  = 1
	packetFrame = 2
	renewFrame  = 3
	readyFrame  = 4
)

var (
	errProtocol = errors.New("invalid exit worker frame")
	errLease    = errors.New("exit worker lease expired")
	errUplink   = errors.New("exit worker uplink unavailable")
)

type uplink struct {
	Interface uint32     `json:"interface"`
	Source    netip.Addr `json:"source"`
}

type settings struct {
	Role            string         `json:"role"`
	ClientIPv4      netip.Addr     `json:"client_ipv4"`
	ClientIPv6      netip.Addr     `json:"client_ipv6"`
	IPv4            uplink         `json:"ipv4_uplink"`
	IPv6            uplink         `json:"ipv6_uplink"`
	LAN             []netip.Prefix `json:"lan"`
	Denied          []netip.Prefix `json:"denied"`
	LeaseDeadlineMS uint64         `json:"lease_deadline_ms"`
}

type packetWorker interface {
	WritePacket([]byte) error
	ReadPacket() ([]byte, error)
	Close()
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, errLease) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(input io.Reader, output io.Writer) error {
	frame, err := readFrame(input)
	if err != nil {
		return err
	}
	config, err := parseSetup(frame)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	expiry := config.LeaseDeadlineMS
	lease, err := remainingLease(expiry)
	if err != nil {
		return err
	}
	timer := time.AfterFunc(lease, cancel)
	defer timer.Stop()
	f, ready, err := startWorker(ctx, config)
	if err != nil {
		return err
	}
	defer f.Close()
	if ctx.Err() != nil || tickMS() >= expiry {
		return errLease
	}
	if err := writeFrame(output, readyFrame, ready); err != nil {
		return err
	}

	frames := make(chan []byte)
	results := make(chan error, 2)
	go readInput(ctx, input, frames, results)
	go writeOutput(f, output, results)

	for {
		select {
		case <-ctx.Done():
			return errLease
		case err := <-results:
			if ctx.Err() != nil {
				return errLease
			}
			return err
		case frame := <-frames:
			if tickMS() >= expiry {
				return errLease
			}
			switch frame[0] {
			case packetFrame:
				if len(frame) <= 1 || len(frame) > maxPacket+1 {
					return errProtocol
				}
				if err := f.WritePacket(frame[1:]); err != nil {
					return err
				}
			case renewFrame:
				deadline, err := renewal(frame)
				if err != nil {
					return err
				}
				lease, err := remainingLease(deadline)
				if err != nil {
					return err
				}
				if !timer.Stop() {
					return errLease
				}
				expiry = deadline
				timer.Reset(lease)
			default:
				return errProtocol
			}
		}
	}
}

func startWorker(ctx context.Context, config settings) (packetWorker, []byte, error) {
	if config.Role == "consumer" {
		client, err := exit.NewProxyClient(ctx)
		if err != nil {
			return nil, nil, err
		}
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], uint16(client.Port()))
		return client, port[:], nil
	}
	forwarder, err := exit.New(ctx, exit.Config{
		ClientIPv4: config.ClientIPv4, ClientIPv6: config.ClientIPv6, LAN: config.LAN,
		Denied: config.Denied, Dial: config.dial,
	})
	return forwarder, nil, err
}

func parseSetup(frame []byte) (settings, error) {
	var config settings
	if len(frame) < 2 || frame[0] != setupFrame {
		return config, errProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(frame[1:]))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return config, errProtocol
	}
	if config.Role == "consumer" {
		return config, nil
	}
	if config.Role != "" && config.Role != "gateway" {
		return config, errProtocol
	}
	v4Ready := config.IPv4.Interface != 0 && config.IPv4.Source.Is4()
	v6Ready := config.IPv6.Interface != 0 && config.IPv6.Source.Is6() && !config.IPv6.Source.Is4In6()
	if !(v4Ready || v6Ready) {
		return config, errUplink
	}
	return config, nil
}

func renewal(frame []byte) (uint64, error) {
	if len(frame) != 9 {
		return 0, errProtocol
	}
	return binary.BigEndian.Uint64(frame[1:]), nil
}

func remainingLease(deadline uint64) (time.Duration, error) {
	now := tickMS()
	if deadline <= now {
		return 0, errLease
	}
	if deadline-now > maxLeaseMS {
		return 0, errProtocol
	}
	return time.Duration(deadline-now) * time.Millisecond, nil
}

func readInput(ctx context.Context, input io.Reader, frames chan<- []byte, results chan<- error) {
	for {
		frame, err := readFrame(input)
		if err != nil {
			results <- err
			return
		}
		select {
		case frames <- frame:
		case <-ctx.Done():
			return
		}
	}
}

func writeOutput(f packetWorker, output io.Writer, results chan<- error) {
	for {
		packet, err := f.ReadPacket()
		if err != nil {
			results <- err
			return
		}
		if err := writeFrame(output, packetFrame, packet); err != nil {
			results <- err
			return
		}
	}
}

func readFrame(input io.Reader) ([]byte, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(input, prefix[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size == 0 || size > maxFrame {
		return nil, errProtocol
	}
	frame := make([]byte, size)
	_, err := io.ReadFull(input, frame)
	return frame, err
}

func writeFrame(output io.Writer, kind byte, packet []byte) error {
	frame := make([]byte, 5+len(packet))
	binary.BigEndian.PutUint32(frame, uint32(len(packet)+1))
	frame[4] = kind
	copy(frame[5:], packet)
	n, err := output.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (s settings) dial(ctx context.Context, network, address string) (net.Conn, error) {
	dest, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	outbound, suffix := s.IPv4, "4"
	ipv6 := dest.Addr().Is6()
	if ipv6 {
		outbound, suffix = s.IPv6, "6"
	}
	if outbound.Interface == 0 || !outbound.Source.IsGlobalUnicast() ||
		outbound.Source.Is4() != dest.Addr().Is4() || outbound.Source.Is4In6() {
		return nil, errUplink
	}
	dialer := net.Dialer{Control: bindInterface(outbound.Interface, ipv6)}
	source := net.IP(outbound.Source.AsSlice())
	switch network {
	case "tcp":
		dialer.LocalAddr = &net.TCPAddr{IP: source}
	case "udp":
		dialer.LocalAddr = &net.UDPAddr{IP: source}
	default:
		return nil, errProtocol
	}
	return dialer.DialContext(ctx, network+suffix, address)
}
