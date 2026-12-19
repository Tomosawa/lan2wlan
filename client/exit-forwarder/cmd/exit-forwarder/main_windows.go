package main

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

var getTickCount64 = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")

func tickMS() uint64 {
	value, _, _ := getTickCount64.Call()
	return uint64(value)
}

func bindInterface(index uint32, ipv6 bool) func(string, string, syscall.RawConn) error {
	// The Windows SDK uses option 31 at each IP protocol level.
	const unicastInterfaceOption = 31
	level := windows.IPPROTO_IPV6
	if !ipv6 {
		level = windows.IPPROTO_IP
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], index)
		index = binary.NativeEndian.Uint32(raw[:])
	}
	return func(_, _ string, fd syscall.RawConn) error {
		var setErr error
		if err := fd.Control(func(handle uintptr) {
			setErr = windows.SetsockoptInt(windows.Handle(handle), level, unicastInterfaceOption, int(index))
		}); err != nil {
			return err
		}
		return setErr
	}
}
