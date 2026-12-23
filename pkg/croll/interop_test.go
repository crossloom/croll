package croll_test

// against the tcp/ip stack of the running kernel, over a real tun device. needs
// CROLL_TUN=1 and the right to create one:
//
//	linux    CROLL_TUN=1 unshare -Urn go test ./pkg/croll -run Kernel
//	macos    sudo CROLL_TUN=1 go test ./pkg/croll -run Kernel
//	windows  as administrator, with wintun.dll on PATH and the firewall off
//
// linux runs in its own network namespace. the other two change the routes of
// the machine and are meant for throwaway ones, like ci runners

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/crossloom/croll/pkg/croll"
	"github.com/crossloom/croll/tun"
)

func sh(t *testing.T, cmd string) {
	t.Helper()
	f := strings.Fields(cmd)
	if out, err := exec.Command(f[0], f[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", cmd, err, out)
	}
}

// a new address takes a moment to become usable
func dial(t *testing.T, network, addr string) net.Conn {
	t.Helper()
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		var c net.Conn
		if c, err = net.DialTimeout(network, addr, 10*time.Second); err == nil {
			return c
		}
	}
	t.Fatal(err)
	return nil
}

// the stack connects to the kernel. asked from the stack's side, because macos
// sends what the kernel says to its own tun address out of the device
func stackDial(t *testing.T, s *croll.Stack, src string, dst netip.AddrPort) net.Conn {
	t.Helper()
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var c *croll.TCPConn
		c, err = s.Dial(ctx, netip.AddrPortFrom(netip.MustParseAddr(src), 0), dst)
		cancel()
		if err == nil {
			return c
		}
	}
	t.Fatal(err)
	return nil
}

// drops a share of what the stack writes; netem covers the other direction
type lossy struct {
	croll.Device
	rate float64
}

func (l lossy) WritePacket(p []byte) error {
	if rand.Float64() < l.rate {
		return nil
	}
	return l.Device.WritePacket(p)
}

type lossyOffload struct{ lossy }

func (l lossyOffload) WriteOffload(p [][]byte, o croll.Offload) error {
	if rand.Float64() < l.rate {
		return nil
	}
	return l.Device.(croll.Offloader).WriteOffload(p, o)
}

type setup struct {
	offload bool
	mtu     int
	netem   string  // on packets from the kernel, linux only
	loss    float64 // on packets from the stack
	wrap    func(croll.Device) croll.Device
}

func start(t *testing.T, o setup, cfg croll.Config) *croll.Stack {
	t.Helper()
	if os.Getenv("CROLL_TUN") == "" {
		t.Skip("set CROLL_TUN=1, see the top of this file")
	}
	if o.offload && !hasOffload {
		t.Skip("no offload on this system")
	}
	if o.netem != "" && !hasNetem {
		if o.loss == 0 {
			t.Skip("needs netem")
		}
		o.netem = ""
	}
	dev, err := tun.Open(deviceName, o.offload)
	if err != nil {
		t.Fatal(err)
	}
	name := dev.(interface{ Name() string }).Name()
	if o.loss > 0 {
		if o.offload {
			dev = lossyOffload{lossy{dev, o.loss}}
		} else {
			dev = lossy{dev, o.loss}
		}
	}
	if o.wrap != nil {
		dev = o.wrap(dev)
	}
	cfg.MTU, cfg.RxChecksumOffload = uint32(o.mtu), o.offload
	cfg.RecvBuffer, cfg.SendBuffer, cfg.Congestion = 1<<20, 1<<20, croll.Cubic
	s, err := croll.New(dev, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		// the addresses go with the device, but not at once
		for range 500 {
			if _, err := net.InterfaceByName(name); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("device is still there")
	})
	configure(t, name, o)
	return s
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{}).Read(b)
	return b
}

// sends n bytes and expects them back
func exchange(t *testing.T, c net.Conn, n int) {
	t.Helper()
	data := randomBytes(n)
	c.SetDeadline(time.Now().Add(60 * time.Second))
	errc := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		if err == nil {
			err = c.(interface{ CloseWrite() error }).CloseWrite()
		}
		errc <- err
	}()
	h := sha256.New()
	got, err := io.Copy(h, c)
	if err != nil {
		t.Fatalf("read after %d bytes: %v", got, err)
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
	want := sha256.Sum256(data)
	if got != int64(n) || !bytes.Equal(h.Sum(nil), want[:]) {
		t.Fatalf("got %d of %d bytes, or wrong ones", got, n)
	}
}

func echoConfig() croll.Config {
	return croll.Config{
		TCP: func(r *croll.TCPRequest) {
			if r.Flow().Dst.Port() == 81 {
				r.Reject()
				return
			}
			c, err := r.Accept()
			if err != nil {
				return
			}
			io.Copy(c, c)
			c.Close()
		},
		UDP: func(c *croll.UDPConn) {
			defer c.Close()
			b := make([]byte, 1<<16)
			for {
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := c.Read(b)
				if err != nil {
					return
				}
				c.Write(b[:n])
			}
		},
	}
}

var cases = []struct {
	name string
	setup
	size int
}{
	{"plain", setup{mtu: 1500}, 32 << 20},
	{"offload", setup{mtu: 1500, offload: true}, 64 << 20},
	{"offload jumbo", setup{mtu: 65535, offload: true}, 64 << 20},
	{"small mtu", setup{mtu: 1280}, 4 << 20},
	{"loss", setup{mtu: 1500, netem: "loss 2% delay 2ms", loss: 0.02}, 4 << 20},
	{"loss offload", setup{mtu: 1500, offload: true, netem: "loss 1% delay 2ms", loss: 0.01}, 8 << 20},
	{"reorder", setup{mtu: 1500, netem: "delay 4ms reorder 90% 50% duplicate 1%"}, 4 << 20},
	{"long path", setup{mtu: 1500, netem: "delay 50ms limit 10000"}, 8 << 20},
}

// the kernel connects and the stack accepts
func TestKernelDials(t *testing.T) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := start(t, tc.setup, echoConfig())
			for _, addr := range []string{"203.0.113.7:443", "[2001:db8::7]:443"} {
				c := dial(t, "tcp", addr)
				begin := time.Now()
				exchange(t, c, tc.size)
				c.Close()
				t.Logf("%s: %.0f mbit/s each way, %+v", addr, float64(tc.size)*8/1e6/time.Since(begin).Seconds(), s.Stats())
			}
		})
	}
}

// the stack connects and the kernel accepts
func TestKernelAccepts(t *testing.T) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := start(t, tc.setup, croll.Config{})
			l, err := net.Listen("tcp", ":0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func() {
						io.Copy(c, c)
						c.Close()
					}()
				}
			}()
			port := uint16(l.Addr().(*net.TCPAddr).Port)
			for _, pair := range [][2]string{{"10.9.0.2", "10.9.0.1"}, {"fd09::2", "fd09::1"}} {
				c := stackDial(t, s, pair[0], netip.AddrPortFrom(netip.MustParseAddr(pair[1]), port))
				begin := time.Now()
				exchange(t, c, tc.size)
				c.Close()
				t.Logf("%s: %.0f mbit/s each way, %+v", pair[1], float64(tc.size)*8/1e6/time.Since(begin).Seconds(), s.Stats())
			}
		})
	}
}

func TestKernelRefused(t *testing.T) {
	start(t, setup{mtu: 1500}, echoConfig())
	dial(t, "tcp", "203.0.113.7:443").Close() // the address is up
	if _, err := net.DialTimeout("tcp", "203.0.113.7:81", 10*time.Second); !errors.Is(err, errRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestKernelUDP(t *testing.T) {
	for _, offload := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain", true: "offload"}[offload], func(t *testing.T) {
			start(t, setup{mtu: 1500, offload: offload}, echoConfig())
			dial(t, "tcp", "203.0.113.7:443").Close()
			dial(t, "tcp", "[2001:db8::7]:443").Close()
			for _, addr := range []string{"203.0.113.7:53", "[2001:db8::7]:53"} {
				c := dial(t, "udp", addr)
				for _, size := range []int{1, 1200, 1472, 4000, 60000} {
					data := randomBytes(size)
					got := make([]byte, 1<<16)
					// a datagram may get lost on a busy machine, a
					// long one is dozens of fragments. not every
					// time, though
					var n int
					var err error
					for range 5 {
						c.SetDeadline(time.Now().Add(time.Second))
						if _, err = c.Write(data); err != nil {
							t.Fatal(err)
						}
						if n, err = c.Read(got); err == nil {
							break
						}
					}
					if err != nil || !bytes.Equal(got[:n], data) {
						t.Fatalf("%s size %d: got %d bytes, %v", addr, size, n, err)
					}
				}
				c.Close()
			}
		})
	}
}

func TestKernelICMP(t *testing.T) {
	// no udp handler: port unreachable
	start(t, setup{mtu: 1500}, croll.Config{TCP: echoConfig().TCP})
	dial(t, "tcp", "203.0.113.7:443").Close()
	dial(t, "tcp", "[2001:db8::7]:443").Close()
	for _, addr := range []string{"203.0.113.7", "2001:db8::7"} {
		ping(t, addr)
	}
	for _, addr := range []string{"203.0.113.7:9", "[2001:db8::7]:9"} {
		c := dial(t, "udp", addr)
		reportUnreachable(t, c)
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write([]byte("x"))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, errUnreachable) {
			t.Fatalf("%s: got %v", addr, err)
		}
		c.Close()
	}
}
