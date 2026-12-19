package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func tickMS() uint64 {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &now) != nil {
		// A failed clock read also makes a later lease validation fail closed.
		return ^uint64(0)
	}
	return uint64(now.Sec)*1000 + uint64(now.Nsec)/1000000
}

func bindInterface(index uint32, ipv6 bool) func(string, string, syscall.RawConn) error {
	level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if ipv6 {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	return func(_, _ string, fd syscall.RawConn) error {
		var setErr error
		if err := fd.Control(func(handle uintptr) {
			setErr = unix.SetsockoptInt(int(handle), level, option, int(index))
		}); err != nil {
			return err
		}
		return setErr
	}
}
