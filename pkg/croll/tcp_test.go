package croll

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
	"syscall"
	"testing"
	"time"
)

var (
	from4 = netip.MustParseAddrPort("10.0.0.1:0")
	to4   = netip.MustParseAddrPort("203.0.113.7:443")
	from6 = netip.MustParseAddrPort("[fd00::1]:0")
	to6   = netip.MustParseAddrPort("[2001:db8::7]:443")
)

func dial(t testing.TB, s *Stack, src, dst netip.AddrPort) *TCPConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := s.Dial(ctx, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// accepts everything and hands the connections to f
func serve(f func(*TCPConn)) func(*Config) {
	return func(c *Config) {
		c.TCP = func(r *TCPRequest) {
			if conn, err := r.Accept(); err == nil {
				f(conn)
			}
		}
	}
}

func echo(c *TCPConn) {
	io.Copy(c, c)
	c.Close()
}

func random(n int) []byte {
	b := make([]byte, n)
	var seed [32]byte
	rand.NewChaCha8(seed).Read(b)
	return b
}

// sends n bytes each way through an echo and compares
func roundTrip(t *testing.T, c *TCPConn, n int) {
	t.Helper()
	data := random(n)
	c.SetDeadline(time.Now().Add(60 * time.Second))
	errc := make(chan error, 1)
	go func() {
		for rest := data; len(rest) > 0; {
			k := min(1+rand.IntN(40000), len(rest))
			if _, err := c.Write(rest[:k]); err != nil {
				errc <- err
				return
			}
			rest = rest[k:]
		}
		errc <- c.CloseWrite()
	}()
	h := sha256.New()
	got, err := io.Copy(h, io.LimitReader(c, int64(n)+1))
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

func TestEcho(t *testing.T) {
	for _, tc := range []struct {
		name     string
		src, dst netip.AddrPort
		mtu      uint32
		chaos    chaos
		size     int
	}{
		{"ipv4", from4, to4, 1500, chaos{}, 8 << 20},
		{"ipv6", from6, to6, 1500, chaos{}, 8 << 20},
		{"jumbo", from4, to4, 65535, chaos{}, 8 << 20},
		{"small mtu", from4, to4, 576, chaos{}, 1 << 20},
		{"loss", from4, to4, 1500, chaos{loss: 0.02}, 2 << 20},
		{"heavy loss", from4, to4, 1500, chaos{loss: 0.15}, 128 << 10},
		{"reorder", from4, to4, 1500, chaos{reorder: 0.05}, 2 << 20},
		{"duplicates", from6, to6, 1500, chaos{dup: 0.05}, 2 << 20},
		{"everything", from4, to4, 1500, chaos{loss: 0.03, dup: 0.03, reorder: 0.05}, 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, server := pair(t, tc.chaos, tc.mtu, serve(echo))
			c := dial(t, client, tc.src, tc.dst)
			defer c.Close()
			start := time.Now()
			roundTrip(t, c, tc.size)
			t.Logf("%s: %v, client %+v, server %+v", tc.name, time.Since(start), client.Stats(), server.Stats())
		})
	}
}

// with offload the payload goes out straight from the send buffer. small
// buffers make Write wrap around onto what is being sent
func TestOffload(t *testing.T) {
	for _, c := range []chaos{{}, {loss: 0.02, reorder: 0.02}} {
		a, b := newPipe(c)
		cfg := testConfig()
		cfg.SendBuffer = 8 << 10
		client, err := New(offloadEnd{a}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		serve(echo)(&cfg)
		server, err := New(offloadEnd{b}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		conn := dial(t, client, from4, to4)
		roundTrip(t, conn, 4<<20)
		conn.Close()
		waitEmpty(t, client, server)
		client.Close()
		server.Close()
	}
}

func TestReno(t *testing.T) {
	client, _ := pair(t, chaos{loss: 0.02}, 1500, func(c *Config) {
		serve(echo)(c)
		c.Congestion = Reno
	})
	roundTrip(t, dial(t, client, from4, to4), 1<<20)
}

func TestManyConnections(t *testing.T) {
	client, server := pair(t, chaos{}, 1500, serve(echo))
	done := make(chan struct{})
	for range 200 {
		go func() {
			defer func() { done <- struct{}{} }()
			c, err := client.Dial(context.Background(), from4, to4)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			data := random(10000)
			c.Write(data)
			c.CloseWrite()
			got, err := io.ReadAll(c)
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("got %d bytes, %v", len(got), err)
			}
		}()
	}
	for range 200 {
		<-done
	}
	waitEmpty(t, client, server)
}

// connections are forgotten once both sides are done with them
func waitEmpty(t *testing.T, stacks ...*Stack) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for _, s := range stacks {
		for {
			s.mu.RLock()
			n := len(s.tcp)
			s.mu.RUnlock()
			if n == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d connections left", n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestTimeWait(t *testing.T) {
	client, server := pair(t, chaos{}, 1500, func(c *Config) {
		serve(echo)(c)
		c.TimeWait = 50 * time.Millisecond
	})
	c := dial(t, client, from4, to4)
	roundTrip(t, c, 1000)
	c.Close()
	waitEmpty(t, client, server)
}

func TestRefused(t *testing.T) {
	client, _ := pair(t, chaos{}, 1500, func(c *Config) {
		c.TCP = func(r *TCPRequest) { r.Reject() }
	})
	_, err := client.Dial(context.Background(), from4, to4)
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("got %v", err)
	}
	// and with no handler at all
	client, _ = pair(t, chaos{}, 1500, nil)
	if _, err = client.Dial(context.Background(), from4, to4); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("got %v", err)
	}
}

func TestDialContext(t *testing.T) {
	client, _ := pair(t, chaos{loss: 1}, 1500, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := client.Dial(ctx, from4, to4); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	waitEmpty(t, client)
}

func TestReset(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	client, server := pair(t, chaos{}, 1500, serve(func(c *TCPConn) { accepted <- c }))
	c := dial(t, client, from4, to4)
	s := <-accepted
	c.Write([]byte("unread"))
	time.Sleep(50 * time.Millisecond)
	s.Close() // with data unread
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("got %v", err)
	}
	waitEmpty(t, client, server)
}

func TestStackClose(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	client, server := pair(t, chaos{}, 1500, serve(func(c *TCPConn) { accepted <- c }))
	c := dial(t, client, from4, to4)
	s := <-accepted
	read := make(chan error)
	go func() {
		_, err := s.Read(make([]byte, 1))
		read <- err
	}()
	server.Close()
	if err := <-read; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("local read got %v", err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("peer read got %v", err)
	}
}

func TestDeadline(t *testing.T) {
	client, _ := pair(t, chaos{}, 1500, serve(func(*TCPConn) {}))
	c := dial(t, client, from4, to4)
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read got %v", err)
	}
	// nobody reads on the other side, so both buffers fill up
	c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	n, err := c.Write(make([]byte, 4<<20))
	if !errors.Is(err, os.ErrDeadlineExceeded) || n < 256<<10 {
		t.Fatalf("write got %d, %v", n, err)
	}
}

// a reader that stops closes the window; reading again opens it
func TestZeroWindow(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	client, _ := pair(t, chaos{}, 1500, serve(func(c *TCPConn) { accepted <- c }))
	c := dial(t, client, from4, to4)
	s := <-accepted
	data := random(2 << 20)
	go func() {
		c.Write(data)
		c.CloseWrite()
	}()
	time.Sleep(1500 * time.Millisecond) // long enough for window probes
	s.SetDeadline(time.Now().Add(20 * time.Second))
	got, err := io.ReadAll(io.LimitReader(s, 2<<20))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d bytes, %v", len(got), err)
	}
}

// an idle connection survives probes that are answered and ends when they are
// not
func TestKeepAlive(t *testing.T) {
	a, b := newPipe(chaos{})
	cfg := testConfig()
	cfg.KeepAlive = 30 * time.Millisecond
	client, err := New(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serve(echo)(&cfg)
	server, err := New(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c := dial(t, client, from4, to4)
	c.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("idle connection got %v", err)
	}
	a.cut.Store(true)
	b.cut.Store(true)
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ETIMEDOUT) {
		t.Fatalf("dead peer got %v", err)
	}
	waitEmpty(t, client, server)
}

func TestHalfClose(t *testing.T) {
	client, server := pair(t, chaos{}, 1500, serve(func(c *TCPConn) {
		b, _ := io.ReadAll(c)
		c.Write(b)
		c.Close()
	}))
	c := dial(t, client, from4, to4)
	c.Write([]byte("question"))
	c.CloseWrite()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "question" {
		t.Fatalf("got %q, %v", b, err)
	}
	c.Close()
	waitEmpty(t, client, server)
}

func TestUDP(t *testing.T) {
	a, b := newPipe(chaos{})
	cfg := testConfig()
	got := make(chan []byte, 16)
	var replies *UDPConn
	ready := make(chan struct{})
	cfg.UDP = func(c *UDPConn) {
		replies = c
		close(ready)
		buf := make([]byte, 1<<16)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			c.Write(buf[:n])
		}
	}
	server, err := New(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// the other end is driven by hand: a stack with a handler sees replies
	// as a new flow
	cfg.UDP = func(c *UDPConn) {
		buf := make([]byte, 1<<16)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			got <- bytes.Clone(buf[:n])
		}
	}
	client, err := New(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	for _, f := range []struct{ src, dst netip.AddrPort }{{to4, netip.MustParseAddrPort("10.0.0.1:5000")}, {to6, netip.MustParseAddrPort("[fd00::1]:5000")}} {
		for _, size := range []int{0, 1, 1200, 4000, 60000} {
			c := &UDPConn{s: client, key: Flow{Src: f.src, Dst: f.dst}, done: make(chan struct{})}
			data := random(size)
			if _, err := c.Write(data); err != nil {
				t.Fatal(err)
			}
			select {
			case d := <-got:
				if !bytes.Equal(d, data) {
					t.Fatalf("size %d: wrong datagram of %d bytes", size, len(d))
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%v size %d: no reply, %+v", f.dst, size, server.Stats())
			}
		}
		break // one flow per handler is enough for ipv4
	}
	<-ready
	if replies.Flow().Dst != to4 {
		t.Fatalf("flow %v", replies.Flow())
	}
}

// bytes are copied into the send buffer outside the connection's lock. whatever
// a Write reports as taken arrives, whole and in order, even when the end of
// the stream is declared in the middle of it
func TestCloseWriteDuringWrite(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	client, _ := pair(t, chaos{}, 1500, func(c *Config) {
		c.TCP = func(r *TCPRequest) {
			if c, err := r.Accept(); err == nil {
				accepted <- c
			}
		}
	})
	data := random(1 << 20)
	for i := range 200 {
		c, err := client.Dial(context.Background(), from4, to4)
		if err != nil {
			t.Fatal(err)
		}
		s := <-accepted
		taken := make(chan int)
		go func() {
			n, _ := c.Write(data)
			taken <- n
		}()
		go func() {
			time.Sleep(time.Duration(i) * 5 * time.Microsecond)
			c.CloseWrite()
		}()
		got, err := io.ReadAll(io.LimitReader(s, 2<<20))
		if n := <-taken; err != nil || !bytes.Equal(got, data[:n]) {
			t.Fatalf("round %d: %d bytes taken, %d arrived, %v", i, n, len(got), err)
		}
		c.Close()
		s.Close()
	}
}

// the same for reading: a Read cut short by CloseRead or Close returns bytes of
// the stream or an error, never something else
func TestCloseDuringRead(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	client, _ := pair(t, chaos{}, 1500, func(c *Config) {
		c.TCP = func(r *TCPRequest) {
			if c, err := r.Accept(); err == nil {
				accepted <- c
			}
		}
	})
	data := random(1 << 20)
	for i := range 200 {
		c, err := client.Dial(context.Background(), from4, to4)
		if err != nil {
			t.Fatal(err)
		}
		s := <-accepted
		go c.Write(data)
		go func() {
			time.Sleep(time.Duration(i) * 5 * time.Microsecond)
			if i%2 == 0 {
				s.CloseRead()
			} else {
				s.Close()
			}
		}()
		got, _ := io.ReadAll(io.LimitReader(s, 2<<20))
		if !bytes.HasPrefix(data, got) {
			t.Fatalf("round %d: %d bytes that were not sent", i, len(got))
		}
		c.Close()
		s.Close()
	}
}
