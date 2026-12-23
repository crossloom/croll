package croll

import (
	"bytes"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

const mss = 1448 // 1460 less timestamps

func payload(n int) []byte { return random(n) }

// sends n bytes starting at sq as one segment
func (p *peer) data(sq uint32, b []byte) { p.send(seg{seq: sq, ack: 1, data: b}) }

func TestEarlyDataIsAckedAtOnce(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.data(1, []byte("hello"))
		p.expect(ack, 1, 6, 0)
		if got := readAll(t, c); string(got) != "hello" {
			t.Fatalf("read %q", got)
		}
	})
}

// uses up the quick acks of a new connection
func (p *peer) settle(c *TCPConn) uint32 {
	p.t.Helper()
	sq := uint32(1)
	for range initialQuickAcks {
		p.data(sq, []byte("x"))
		sq++
		p.expect(ack, 1, sq, 0)
	}
	readAll(p.t, c)
	return sq
}

func TestDelayedAck(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		sq := p.settle(c)
		p.data(sq, []byte("lonely"))
		p.quiet()
		p.is(p.after(40*time.Millisecond), ack, 1, sq+6, 0)
	})
}

func TestEverySecondSegmentIsAcked(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		sq := p.settle(c)
		p.data(sq, payload(mss))
		p.quiet()
		p.data(sq+mss, payload(mss))
		p.expect(ack, 1, sq+2*mss, 0)
	})
}

func TestOutOfOrderIsReportedAndReassembled(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		b := payload(5 * 100)
		piece := func(i int) []byte { return b[i*100 : (i+1)*100] }
		at := func(i int) uint32 { return uint32(1 + i*100) }
		sacks := func(g seg, want ...[2]uint32) {
			t.Helper()
			if len(g.sack) != len(want) {
				t.Fatalf("got %s, want blocks %v", g, want)
			}
			for i := range want {
				if g.sack[i] != want[i] {
					t.Fatalf("got %s, want blocks %v", g, want)
				}
			}
		}
		p.data(at(1), piece(1))
		sacks(p.expect(ack, 1, 1, 0), [2]uint32{101, 201})
		p.data(at(3), piece(3))
		// the newest block first, rfc 2018 4
		sacks(p.expect(ack, 1, 1, 0), [2]uint32{301, 401}, [2]uint32{101, 201})
		p.data(at(0), piece(0))
		sacks(p.expect(ack, 1, 201, 0), [2]uint32{301, 401})
		p.data(at(4), piece(4))
		sacks(p.expect(ack, 1, 201, 0), [2]uint32{301, 501})
		p.data(at(2), piece(2))
		sacks(p.expect(ack, 1, 501, 0))
		if got := readAll(t, c); !bytes.Equal(got, b) {
			t.Fatal("wrong data")
		}
	})
}

func TestRetransmittedDataIsNotDeliveredTwice(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.data(1, []byte("abcd"))
		p.recv()
		p.data(1, []byte("abcd"))
		p.expect(ack, 1, 5, 0)
		p.data(3, []byte("cdef")) // overlaps
		p.expect(ack, 1, 7, 0)
		if got := readAll(t, c); string(got) != "abcdef" {
			t.Fatalf("read %q", got)
		}
	})
}

func TestSendsSegmentsOfPeerMSS(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.mss = 1000
		c := p.open()
		write(c, 3000)
		var sizes []int
		for _, g := range p.all() {
			sizes = append(sizes, len(g.data))
		}
		want := []int{988, 988, 988, 36} // 1000 less timestamps
		if !equal(sizes, want) {
			t.Fatalf("sizes %v", sizes)
		}
	})
}

func equal[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// rfc 6928: ten segments before the first ack
func TestInitialWindow(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 100*mss)
		if n := len(p.all()); n != 10 {
			t.Fatalf("%d segments", n)
		}
	})
}

func TestSlowStartDoublesPerRoundTrip(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 200*mss)
		p.all()
		p.send(seg{seq: 1, ack: 1 + 10*mss})
		if n := len(p.all()); n != 20 {
			t.Fatalf("%d segments after the first window was acked", n)
		}
	})
}

func TestStaysInsidePeerWindow(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.window, p.ws = 4000, -1
		c := p.open()
		write(c, 10000)
		g := p.all()
		// two full segments; the 1104 bytes left over are not worth a
		// tiny one while data is in flight
		if len(g) != 2 || len(g[0].data) != mss || len(g[1].data) != mss {
			t.Fatalf("got %v", g)
		}
		p.send(seg{seq: 1, ack: 1 + 2*mss, wnd: 500})
		// nothing in flight: what fits goes
		p.expect(ack, 1+2*mss, 1, 500)
		p.quiet()
	})
}

// the window field shrinks as data waits unread and reopens with an update
func TestReceiveWindow(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		const max = 8192
		p.data(1, payload(3000))
		if g := p.expect(ack, 1, 3001, 0); g.wnd != max-3000 {
			t.Fatalf("window %d", g.wnd)
		}
		p.data(3001, payload(max)) // more than fits: the rest is cut off
		if g := p.expect(ack, 1, 1+max, 0); g.wnd != 0 {
			t.Fatalf("window %d", g.wnd)
		}
		p.data(1+max, []byte("probe"))
		if g := p.expect(ack, 1, 1+max, 0); g.wnd != 0 {
			t.Fatalf("window %d", g.wnd)
		}
		b := make([]byte, 100)
		c.Read(b)
		p.quiet() // too little to tell about
		readAll(t, c)
		if g := p.expect(ack, 1, 1+max, 0); g.wnd != max {
			t.Fatalf("window %d", g.wnd)
		}
	}, withConfig(func(c *Config) { c.RecvBuffer = 8192 }))
}

func TestZeroWindowIsProbed(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 1, wnd: -1})
		write(c, 100)
		p.quiet()
		for _, wait := range []time.Duration{200, 400, 800, 1600} {
			p.is(p.after(wait*time.Millisecond), ack, 0, 1, 0) // one below what was acked: it must answer
			p.send(seg{seq: 1, ack: 1, wnd: -1})
		}
		p.send(seg{seq: 1, ack: 1})
		p.expect(ack, 1, 1, 100)
	})
}

// a peer that stops answering probes is given up on
func TestZeroWindowDeadPeer(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 1, wnd: -1})
		write(c, 100)
		time.Sleep(time.Hour)
		p.all()
		if _, err := c.Write([]byte("x")); err == nil {
			t.Fatal("still open")
		}
	})
}

func TestWriteBlocksOnFullBuffer(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		done := make(chan int, 1)
		go func() {
			n, _ := c.Write(payload(10000))
			done <- n
		}()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("write did not wait for room")
		}
		var next uint32 = 1
		for len(done) == 0 {
			for _, g := range p.all() {
				if g.seq != next {
					t.Fatalf("got %s, want seq %d", g, next)
				}
				next += uint32(len(g.data))
			}
			p.send(seg{seq: 1, ack: next})
		}
		if n := <-done; n != 10000 {
			t.Fatalf("wrote %d", n)
		}
	}, withConfig(func(c *Config) { c.SendBuffer = 4096 }))
}

func TestKeepAliveTiming(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.is(p.after(10*time.Second), ack, 0, 1, 0)
		p.send(seg{seq: 1, ack: 1}) // alive
		for range 1 + maxKeepProbes {
			p.after(10 * time.Second)
		}
		if _, err := c.Write([]byte("x")); err == nil {
			t.Fatal("dead peer kept")
		}
	}, withConfig(func(c *Config) { c.KeepAlive = 10 * time.Second }))
}

func TestIdleBuffersAreReleased(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.data(1, payload(40000))
		p.all()
		write(c, 40000)
		p.drain(40001)
		time.Sleep(time.Minute)
		held := func() (snd, rcv int) {
			locked(c, func() { snd, rcv = len(c.snd.buf), len(c.rcv.buf) })
			return
		}
		if snd, rcv := held(); snd != 0 || rcv == 0 {
			t.Fatalf("send buffer of %d bytes kept, unread data in %d", snd, rcv)
		}
		if got := readAll(t, c); len(got) != 40000 {
			t.Fatalf("read %d", len(got))
		}
		p.data(40001, payload(20000)) // grows again
		p.all()
		readAll(t, c)
		time.Sleep(time.Minute)
		if _, rcv := held(); rcv != 0 {
			t.Fatalf("receive buffer of %d bytes kept", rcv)
		}
		p.data(60001, []byte("still works"))
		if got := readAll(t, c); string(got) != "still works" {
			t.Fatalf("read %q", got)
		}
	})
}

func TestReadAfterPeerFinDrainsThenEOF(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{flags: fin, seq: 1, ack: 1, data: []byte("bye")})
		p.expect(ack, 1, 5, 0)
		b, err := io.ReadAll(c)
		if err != nil || string(b) != "bye" {
			t.Fatalf("%q %v", b, err)
		}
	})
}
