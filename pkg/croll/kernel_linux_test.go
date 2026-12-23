package croll_test

// what only linux can set up: a router with a narrow link, and congestion marks

import (
	"bytes"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crossloom/croll/pkg/croll"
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

// counts the segments in which the stack says it has slowed down
type watched struct {
	croll.Device
	cwr *atomic.Int32
}

func (w watched) WritePacket(p []byte) error {
	if p[0]>>4 == 4 && p[9] == 6 && p[33]&0x80 != 0 && p[33]&2 == 0 {
		w.cwr.Add(1)
	}
	return w.Device.WritePacket(p)
}

// marks every n-th data packet from the stack that allows it
type marker struct {
	watched
	n     int
	count int
}

func (m *marker) WritePacket(p []byte) error {
	if p[0]>>4 == 4 && p[1]&3 == 2 {
		if m.count++; m.count%m.n == 0 {
			p[1] |= 3
			sum := uint32(^(uint16(p[10])<<8 | uint16(p[11]))) + 1
			sum += sum >> 16
			p[10], p[11] = byte(^sum>>8), byte(^sum)
		}
	}
	return m.watched.WritePacket(p)
}

// bits of tcpi_options, linux/tcp.h
const (
	optECN     = 8
	optECNSeen = 16
)

// both directions meet congestion marks and no loss: the two ends understand
// each other, and nothing has to be sent twice
func TestKernelECN(t *testing.T) {
	var cwr atomic.Int32
	o := setup{mtu: 1500, netem: "delay 2ms loss 2% ecn"}
	o.wrap = func(d croll.Device) croll.Device { return &marker{watched: watched{d, &cwr}, n: 50} }
	s := start(t, o, echoConfig())
	sh(t, "sysctl -qw net.ipv4.tcp_ecn=1")
	// netem marks what the kernel queues, and that is up to 64 KiB at once: too
	// few packets to be sure of a mark
	sh(t, "ip link set "+deviceName+" gso_max_segs 1")
	// a syn cannot be marked and may be lost; the kernel then repeats it without
	// ecn. five in a row are no accident
	var c net.Conn
	for try := 1; ; try++ {
		c = dial(t, "tcp", "203.0.113.7:443")
		defer c.Close()
		info, err := tcpInfo(c)
		if err != nil {
			t.Fatal(err)
		}
		if info.Options&optECN != 0 {
			break
		}
		if try == 5 {
			t.Fatal("ecn is never agreed on")
		}
	}
	c.SetDeadline(time.Now().Add(20 * time.Second))
	data := randomBytes(4 << 20)
	go func() {
		c.Write(data)
		c.(*net.TCPConn).CloseWrite()
	}()
	if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d of %d bytes, %v", len(got), len(data), err)
	}
	if cwr.Load() == 0 {
		t.Fatal("the stack never slowed down for a mark")
	}
	info, err := tcpInfo(c)
	if err != nil {
		t.Fatal(err)
	}
	if info.Options&optECNSeen == 0 {
		t.Fatalf("no data of ours was marked as capable: options %#x", info.Options)
	}
	if info.Delivered_ce == 0 {
		t.Fatal("the kernel's marked packets were not reported back")
	}
	t.Logf("cwr from the stack %d, marks reported to the kernel %d, kernel resent %d, stack resent %d",
		cwr.Load(), info.Delivered_ce, info.Total_retrans, s.Stats().Retransmits)
}
