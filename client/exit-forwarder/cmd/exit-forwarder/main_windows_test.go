//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

func TestWorkerExpiresWithoutFreshLease(t *testing.T) {
	in, writer := io.Pipe()
	defer in.Close()
	defer writer.Close()
	result := make(chan error, 1)
	go func() { result <- run(in, io.Discard) }()
	config := append([]byte{setupFrame}, fmt.Appendf(nil, `{"client_ipv4":"198.18.0.2","ipv4_uplink":{"interface":1,"source":"192.0.2.1"},"lease_deadline_ms":%d}`, tickMS()+100)...)
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(config)))
	if _, err := writer.Write(append(prefix[:], config...)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, errLease) {
			t.Fatalf("worker returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not expire")
	}
}

func TestWorkerRejectsInvalidFrames(t *testing.T) {
	if _, err := renewal([]byte{renewFrame, 0, 0, 0, 0}); !errors.Is(err, errProtocol) {
		t.Fatal(err)
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 0, 0x80, 0})); !errors.Is(err, errProtocol) {
		t.Fatal(err)
	}
}
