package croll_test

// what only linux can set up: a router with a narrow link

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

const pathChild = "CROLL_PATH_CHILD"

// the kernel routes between the tun device and another network namespace, over a
// link that takes 1300 bytes. neither end knows about it: segments are cut to
// 1500, and the kernel in the middle answers that they are too big
func TestKernelPathMTU(t *testing.T) {
	for _, offload := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "offload"}[offload], func(t *testing.T) {
			s := start(t, setup{mtu: 1500, offload: offload}, echoConfig())
			dial(t, "tcp", "203.0.113.7:443").Close() // the device is up
			child := exec.Command(os.Args[0], "-test.run", "^TestPathChild$", "-test.v")
			child.Env = append(os.Environ(), pathChild+"=1")
			child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
			var out bytes.Buffer
			child.Stdout, child.Stderr = &out, &out
			if err := child.Start(); err != nil {
				t.Fatal(err)
			}
			for _, c := range []string{
				"sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1",
				"ip link add croll-a type veth peer name croll-b netns " + strconv.Itoa(child.Process.Pid),
				"ip addr add 10.8.0.1/24 dev croll-a",
				"ip addr add fd08::1/64 dev croll-a nodad",
				"ip link set croll-a up",
				"ip route add 10.8.0.2/32 dev croll-a mtu lock 1300",
				"ip route add fd08::2/128 dev croll-a mtu lock 1300",
			} {
				sh(t, c)
			}
			err := child.Wait()
			// usually gone already, together with the namespace
			exec.Command("ip", "link", "del", "croll-a").Run()
			if err != nil {
				t.Fatalf("%v\n%s", err, out.Bytes())
			}
			// found out from the first report, not by timing out
			st := s.Stats()
			if st.Timeouts != 0 || st.Retransmits == 0 {
				t.Fatalf("%+v", st)
			}
		})
	}
}

// the far end of TestKernelPathMTU, in a process and a namespace of its own
func TestPathChild(t *testing.T) {
	if os.Getenv(pathChild) == "" {
		t.Skip("run by TestKernelPathMTU")
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := net.InterfaceByName("croll-b"); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	for _, c := range []string{
		"ip addr add 10.8.0.2/24 dev croll-b",
		"ip addr add fd08::2/64 dev croll-b nodad",
		"ip link set croll-b up",
		"ip route add default via 10.8.0.1",
		"ip route add default via fd08::1",
	} {
		sh(t, c)
	}
	data := randomBytes(1 << 20)
	for _, addr := range []string{"203.0.113.7:443", "[2001:db8::7]:443"} {
		c := dial(t, "tcp", addr)
		c.SetDeadline(time.Now().Add(10 * time.Second))
		go func() {
			c.Write(data)
			c.(*net.TCPConn).CloseWrite()
		}()
		if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %d of %d bytes, %v", addr, len(got), len(data), err)
		}
		c.Close()
	}
}
