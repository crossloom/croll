package croll_test

import (
	"net"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	deviceName = "croll0"
	hasOffload = true
	hasNetem   = true
)

var errRefused, errUnreachable error = syscall.ECONNREFUSED, syscall.ECONNREFUSED

func configure(t *testing.T, name string, o setup) {
	t.Helper()
	sh(t, "ip link set lo up")
	sh(t, "ip link set "+name+" up mtu "+strconv.Itoa(o.mtu))
	sh(t, "ip addr add 10.9.0.1/24 dev "+name)
	sh(t, "ip addr add fd09::1/64 dev "+name+" nodad")
	sh(t, "ip route add 203.0.113.0/24 dev "+name)
	sh(t, "ip route add 2001:db8::/64 dev "+name)
	if o.netem != "" {
		sh(t, "tc qdisc add dev "+name+" root netem "+o.netem)
	}
}

func ping(t *testing.T, addr string) {
	t.Helper()
	sh(t, "ping -c1 -W2 -s1000 "+addr)
}

// a connected udp socket reports these on its own
func reportUnreachable(*testing.T, net.Conn) {}

func tcpInfo(c net.Conn) (info *unix.TCPInfo, err error) {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	if cerr := rc.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); cerr != nil {
		return nil, cerr
	}
	return
}
