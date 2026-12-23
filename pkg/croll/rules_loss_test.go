package croll

import (
	"fmt"
	"testing"
	"time"
)

// the sequence number of the i-th full segment
func nth(i int) uint32 { return uint32(1 + i*mss) }

// opens a connection and has it send its first window of ten segments
func (p *peer) flight() *TCPConn {
	p.t.Helper()
	c := p.open()
	write(c, 10*mss)
	l := p.all()
	if len(l) != 10 {
		p.t.Fatalf("%d segments", len(l))
	}
	return c
}

// acks up to the i-th segment and reports the segments [from, to) as received
func (p *peer) sackUpTo(i, from, to int) {
	p.send(seg{seq: 1, ack: nth(i), sack: [][2]uint32{{nth(from), nth(to)}}})
}

func TestRetransmissionTimeout(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false // no tail loss probe in the way
		c := p.flight()
		// rfc 6298: at least 200ms here, doubling each time, one
		// segment at a time
		for _, wait := range []time.Duration{200, 400, 800, 1600} {
			p.is(p.after(wait*time.Millisecond), ack, 1, 1, mss)
			p.quiet()
		}
		if s := p.s.Stats(); s.Timeouts != 4 || s.Retransmits != 4 {
			t.Fatalf("%+v", s)
		}
		// the answer restarts from a window of one segment, growing
		p.send(seg{seq: 1, ack: nth(1)})
		if l := p.all(); len(l) != 2 || l[0].seq != nth(1) || l[1].seq != nth(2) {
			t.Fatalf("got %v", l)
		}
		c.Close()
	})
}

func TestGivesUpAfterRetries(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.flight()
		time.Sleep(time.Hour)
		sent := p.all()
		if len(sent) == 0 || sent[len(sent)-1].flags != rst|ack {
			t.Fatal("no reset at the end")
		}
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("still open")
		}
	})
}

// rfc 6675: three segments acked past a hole, and only the hole goes again.
// sequence numbers in the upper half of the space once made the sender repeat
// its last segment on every ack
func TestFastRetransmitWithSack(t *testing.T) {
	for _, iss := range []uint32{5000, 0x7fffff00, 0x90000000, 0xffffff00} {
		t.Run(fmt.Sprintf("iss=%#x", iss), func(t *testing.T) {
			script(t, func(t *testing.T, p *peer) {
				p.flight()
				p.sackUpTo(0, 1, 2)
				p.quiet()
				p.sackUpTo(0, 1, 3)
				p.quiet()
				p.sackUpTo(0, 1, 4)
				p.expect(ack, 1, 1, mss)
				p.quiet()
				// more of the same window arrives: nothing is
				// sent twice
				for to := 5; to <= 10; to++ {
					p.sackUpTo(0, 1, to)
					for _, g := range p.all() {
						t.Fatalf("to %d: sent %s", to, g)
					}
				}
				p.send(seg{seq: 1, ack: nth(10)})
				p.quiet()
				if n := p.s.Stats().Retransmits; n != 1 {
					t.Fatalf("%d retransmits", n)
				}
			}, withISS(1000, iss))
		})
	}
}

func TestSecondHoleIsFilledOnPartialAck(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.flight()
		// segments 0 and 5 are lost
		p.send(seg{seq: 1, ack: 1, sack: [][2]uint32{{nth(6), nth(10)}, {nth(1), nth(5)}}})
		l := p.all()
		var seqs []uint32
		for _, g := range l {
			seqs = append(seqs, g.seq)
		}
		if !equal(seqs, []uint32{nth(0), nth(5)}) {
			t.Fatalf("sent %v", l)
		}
	})
}

func TestLostRetransmissionIsSentAgain(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.flight()
		p.sackUpTo(0, 1, 4)
		p.expect(ack, 1, 1, mss)
		time.Sleep(50 * time.Millisecond) // well over two round trips
		p.sackUpTo(0, 1, 5)
		p.expect(ack, 1, 1, mss)
		p.quiet()
	})
}

func TestNewRenoWithoutSack(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false
		p.flight()
		dup := seg{seq: 1, ack: 1}
		p.send(dup)
		p.send(dup)
		p.quiet()
		p.send(dup)
		p.expect(ack, 1, 1, mss)
		p.send(dup)
		p.send(seg{seq: 1, ack: nth(4)}) // partial: the next one is lost too
		if g := p.recv(); g.seq != nth(4) {
			t.Fatalf("got %s", g)
		}
	})
}

// a window update is not a duplicate ack
func TestWindowUpdatesAreNotDuplicates(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false
		p.flight()
		for i := range 5 {
			p.send(seg{seq: 1, ack: 1, wnd: 8000 + i})
		}
		p.quiet()
	})
}

func TestTailLossProbe(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.rtt = 20 * time.Millisecond
		c := p.open()
		write(c, 100)
		p.expect(ack, 1, 1, 100)
		time.Sleep(20 * time.Millisecond)
		p.send(seg{seq: 1, ack: 101})
		write(c, 3*mss)
		p.all()
		// two round trips, not the 200ms of the retransmission timer
		g := p.after(40 * time.Millisecond)
		p.is(g, ack, 101+2*mss, 1, mss)
		p.quiet()
		p.is(p.after(220*time.Millisecond), ack, 101, 1, mss)
	})
}

// sends segments until the window is full, acking each round; returns how many
// went in the last one
func (p *peer) grow(c *TCPConn, rounds int) (inFlight int, next uint32) {
	p.t.Helper()
	write(c, 4000*mss)
	next = 1
	for i := range rounds {
		l := p.all()
		for _, g := range l {
			next = g.seq + uint32(len(g.data))
		}
		inFlight = len(l)
		if i < rounds-1 {
			p.send(seg{seq: 1, ack: next})
		}
	}
	return
}

// what remains of the window after a loss: seven tenths with cubic, half with
// reno
func TestWindowAfterLoss(t *testing.T) {
	for name, want := range map[string]int{Cubic: 28, Reno: 20} {
		t.Run(name, func(t *testing.T) {
			script(t, func(t *testing.T, p *peer) {
				c := p.open()
				n, next := p.grow(c, 3) // 10, 20, 40 segments
				if n != 40 {
					t.Fatalf("window of %d segments", n)
				}
				first := next - uint32(n*mss)
				p.send(seg{seq: 1, ack: first, sack: [][2]uint32{{first + mss, first + 4*mss}}})
				p.all()
				// everything acked: recovery ends at the
				// threshold, plus the segment of growth
				p.send(seg{seq: 1, ack: next})
				l := p.all()
				got := len(l)
				for _, g := range l {
					next = g.seq + uint32(len(g.data))
				}
				if got > want {
					t.Fatalf("%d segments, want about %d", got, want)
				}
				p.send(seg{seq: 1, ack: next})
				if got := len(p.all()); got < want || got > want+3 {
					t.Fatalf("%d segments a round later, want %d", got, want)
				}
			}, withConfig(func(c *Config) { c.Congestion, c.SendBuffer = name, 8<<20 }))
		})
	}
}

// after a timeout the stack sends again from the start of its window, but its
// acks must still carry the highest number it has used: one from the middle of
// what the peer already has is thrown away together with the ack in it. two
// ends doing that to each other never got out
func TestAckAfterTimeoutIsAcceptable(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false // no tail loss probe in the way
		c := p.open()
		write(c, 3*mss)
		p.all()
		data := random(100)
		p.send(seg{seq: 1, ack: 1, data: data})
		p.expect(ack, nth(3), 101, 0)
		p.is(p.after(200*time.Millisecond), ack, 1, 101, mss)
		// our copy of that ack was lost, so the data comes again
		p.send(seg{seq: 1, ack: 1, data: data})
		p.expect(ack, nth(3), 101, 0)
	})
}

// but not a number past the window: a peer that took its window back would not
// accept that either
func TestAckStaysInsideAShrunkWindow(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.flight()
		p.send(seg{seq: 1, ack: nth(2), wnd: -1})
		p.all()
		p.send(seg{seq: 1, ack: nth(2), wnd: -1, data: random(10)})
		p.expect(ack, nth(2), 11, 0)
		// also when it is short by less than the scale, 128 here, can
		// express
		p.send(seg{seq: 11, ack: nth(9), wnd: 11, data: random(10)})
		p.expect(ack, nth(9)+11*128, 21, 0)
	})
}

// a hole in what was sent during recovery itself goes again once as well, not
// as fast as the device takes it
func TestHoleAboveTheRecoveryPointIsSentOnce(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		n, next := p.grow(c, 3)
		first := next - uint32(n*mss)
		at := func(i int) uint32 { return first + uint32(i*mss) }
		p.send(seg{seq: 1, ack: first, sack: [][2]uint32{{at(1), at(n)}}})
		var fresh []seg
		for _, g := range p.all() {
			if g.seq >= next {
				fresh = append(fresh, g)
			}
		}
		if len(fresh) < 5 {
			t.Fatalf("%d new segments in recovery", len(fresh))
		}
		// the first of them is lost, and the hole at the start is too
		p.send(seg{seq: 1, ack: first, sack: [][2]uint32{{at(n + 1), at(n + 5)}, {at(1), at(n)}}})
		again := 0
		for _, g := range p.all() {
			if g.seq == next {
				again++
			}
		}
		if again != 1 {
			t.Fatalf("sent %d times", again)
		}
	}, withConfig(func(c *Config) { c.SendBuffer = 8 << 20 }))
}

// a sender that has filled the window acks from its right edge. when what it
// sent last was lost, that number is ahead of ours, and the ack still counts:
// with both directions full nothing else would ever get it across
func TestAckFromTheEdgeOfTheWindow(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.ws = -1
		c := p.open()
		write(c, 100)
		p.expect(ack, 1, 1, 100)
		p.send(seg{seq: 1 + 8<<10, ack: 101})
		locked(c, func() {
			if c.sndUna != c.sndMax {
				t.Fatal("the ack was thrown away")
			}
		})
		p.send(seg{seq: 2 + 8<<10, ack: 101}) // past it is past it
		p.expect(ack, 101, 1, 0)
	}, withConfig(func(c *Config) { c.RecvBuffer = 8 << 10 }))
}

// rounding the window to its scale must not take back what was offered
func TestOfferedWindowIsNotTakenBack(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		edge := uint32(0)
		next := uint32(1)
		for _, n := range []int{1000, 1, 1, 3, 1000, 5, 1} {
			p.send(seg{seq: next, ack: 1, data: random(n)})
			next += uint32(n)
			p.expect(ack, 1, next, 0)
			locked(c, func() {
				if e := uint32(c.rcvAdv - c.irs); e < edge {
					t.Fatalf("edge moved from %d to %d", edge, e)
				} else {
					edge = e
				}
			})
		}
	})
}

// rfc 9293 3.10.7.4: data that does not fit is dropped, the ack that came with
// it is not. macos goes on sending past a closed window, and its acks travel on
// nothing else
func TestAckOutsideTheWindow(t *testing.T) {
	const window = 8 << 10
	fill := func(p *peer) *TCPConn {
		c := p.open()
		for sq := uint32(1); sq < window; sq += 1024 {
			p.send(seg{seq: sq, ack: 1, data: random(1024)})
		}
		p.all()
		write(c, 3*mss)
		if l := p.all(); len(l) != 3 {
			p.t.Fatalf("%d segments", len(l))
		}
		return c
	}
	small := withConfig(func(c *Config) { c.RecvBuffer = window })
	past := uint32(1 + window + 5000)
	script(t, func(t *testing.T, p *peer) {
		c := fill(p)
		p.send(seg{seq: past, ack: nth(2), wnd: 50, data: random(1000)})
		// the answer says that the data was not taken
		p.expect(ack, nth(3), 1+window, 0)
		locked(c, func() {
			if c.sndUna != c.sndMax-mss || c.sndWnd != 50<<7 || c.rcv.n != window || len(c.ooo) != 0 {
				t.Fatalf("%d bytes unacked, window %d, %d bytes held", c.sndMax-c.sndUna, c.sndWnd, c.rcv.n)
			}
		})
		// and the window still follows segments with lower numbers
		p.send(seg{seq: 1 + window, ack: nth(3), wnd: 60})
		locked(c, func() {
			if c.sndUna != c.sndMax || c.sndWnd != 60<<7 {
				t.Fatalf("%d bytes unacked, window %d", c.sndMax-c.sndUna, c.sndWnd)
			}
		})
	}, small)
	// the same on data that is here already, the fin included
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 3*mss)
		p.all()
		last := seg{flags: fin | ack, seq: 1, ack: 1, data: random(10)}
		p.send(last)
		p.expect(ack, nth(3), 12, 0)
		p.send(seg{seq: 12, ack: 1, wnd: 70})
		p.send(last) // an old copy, with an old window
		p.expect(ack, nth(3), 12, 0)
		locked(c, func() {
			if c.sndWnd != 70<<7 {
				t.Fatalf("window %d", c.sndWnd)
			}
		})
		last.ack, last.wnd = nth(2), 80
		p.send(last)
		p.expect(ack, nth(3), 12, 0)
		locked(c, func() {
			if c.sndUna != c.sndMax-mss || c.sndWnd != 80<<7 {
				t.Fatalf("%d bytes unacked, window %d", c.sndMax-c.sndUna, c.sndWnd)
			}
		})
	})
	for name, g := range map[string]seg{
		"too far":        {seq: past + 2*window, ack: nth(2), data: random(100)},
		"reset":          {flags: rst | ack, seq: past, ack: nth(2)},
		"syn":            {flags: syn | ack, seq: past, ack: nth(2), ws: -1},
		"old timestamp":  {seq: past, ack: nth(2), data: random(100), ts: true, tsVal: 1},
		"ack of nothing": {seq: past, ack: nth(9), data: random(100)},
		"too old":        {seq: 0xffffff00, ack: nth(2), data: random(10)},
	} {
		t.Run(name, func(t *testing.T) {
			script(t, func(t *testing.T, p *peer) {
				c := fill(p)
				p.send(g)
				locked(c, func() {
					if c.state != stateEstablished || c.sndMax-c.sndUna != 3*mss {
						t.Fatalf("taken: state %d, %d bytes unacked", c.state, c.sndMax-c.sndUna)
					}
				})
			}, small)
		})
	}
}
