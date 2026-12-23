package croll_test

import (
	"net"
	"strconv"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	deviceName = "croll0"
	hasOffload = false
	hasNetem   = false
)

// winsock reports an unreachable udp port as a reset
var errRefused, errUnreachable error = windows.WSAECONNREFUSED, windows.WSAECONNRESET

func configure(t *testing.T, name string, o setup) {
	t.Helper()
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	idx := strconv.Itoa(i.Index)
	for _, v := range []string{"ipv4", "ipv6"} {
		sh(t, "netsh interface "+v+" set subinterface "+idx+" mtu="+strconv.Itoa(o.mtu)+" store=active")
	}
	sh(t, "netsh interface ipv4 add address "+idx+" 10.9.0.1/24 store=active")
	sh(t, "netsh interface ipv6 add address "+idx+" fd09::1/64 store=active")
	sh(t, "netsh interface ipv4 add route 203.0.113.0/24 "+idx+" store=active")
	sh(t, "netsh interface ipv6 add route 2001:db8::/64 "+idx+" store=active")
}

func ping(t *testing.T, addr string) {
	t.Helper()
	sh(t, "ping -n 1 -w 2000 -l 1000 "+addr)
}

// go turns these reports off for udp sockets, see go.dev/issue/5834
func reportUnreachable(t *testing.T, c net.Conn) {
	t.Helper()
	raw, err := c.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var ioErr error
	err = raw.Control(func(fd uintptr) {
		flag, ret := uint32(1), uint32(0)
		ioErr = windows.WSAIoctl(windows.Handle(fd), windows.SIO_UDP_CONNRESET, (*byte)(unsafe.Pointer(&flag)), 4, nil, 0, &ret, nil, 0)
	})
	if err != nil || ioErr != nil {
		t.Fatal(err, ioErr)
	}
}
