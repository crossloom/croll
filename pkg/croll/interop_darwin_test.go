package croll_test

import (
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const (
	deviceName = "utun"
	hasOffload = false
	hasNetem   = false
)

var errRefused, errUnreachable error = syscall.ECONNREFUSED, syscall.ECONNREFUSED

func configure(t *testing.T, name string, o setup) {
	t.Helper()
	sh(t, "ifconfig "+name+" inet 10.9.0.1 10.9.0.2 mtu "+strconv.Itoa(o.mtu)+" up")
	sh(t, "ifconfig "+name+" inet6 fd09::1 prefixlen 64")
	sh(t, "route -n add -net 203.0.113.0/24 -interface "+name)
	sh(t, "route -n add -inet6 2001:db8::/64 -interface "+name)
	// the system may have added this one with the address
	exec.Command("route", "-n", "add", "-inet6", "fd09::/64", "-interface", name).Run()
}

func ping(t *testing.T, addr string) {
	t.Helper()
	if strings.Contains(addr, ":") {
		sh(t, "ping6 -c1 -s1000 "+addr)
		return
	}
	sh(t, "ping -c1 -t2 -s1000 "+addr)
}

// a connected udp socket reports these on its own
func reportUnreachable(*testing.T, net.Conn) {}
