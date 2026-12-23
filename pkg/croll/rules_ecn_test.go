package croll

import (
	"slices"
	"testing"
	"time"
)

// explicit congestion notification, rfc 3168

func TestECNNegotiation(t *testing.T) {
	for _, tc := range []struct{ syn, answer uint8 }{
		{syn, syn | ack},
		{syn | ece | cwr, syn | ack | ece},
		{syn | ece, syn | ack}, // not an offer
		{syn | cwr, syn | ack},
	} {
		script(t, func(t *testing.T, p *peer) {
			p.s.cfg.TCP = func(r *TCPRequest) { r.Accept() }
			p.send(seg{flags: tc.syn, mss: 1460, ws: 7})
			if g := p.recv(); g.flags != tc.answer || g.ecn != 0 {
				t.Fatalf("%#x: got %s ecn %d", tc.syn, g, g.ecn)
			}
		})
	}
}

// the active side offers it, and stops when the offer gets no answer
func TestECNDial(t *testing.T) {
	for _, tc := range []struct {
		answer uint8
		want   bool
	}{
		{syn | ack | ece, true},
		{syn | ack, false},
		{syn | ack | ece | cwr, false}, // a peer that reflects flags
	} {
		script(t, func(t *testing.T, p *peer) {
			res, g := dialing(p)
			if g.flags != syn|ece|cwr {
				t.Fatalf("got %s", g)
			}
			if g = p.after(time.Second); g.flags != syn {
				t.Fatalf("repeated as %s", g)
			}
			p.send(seg{flags: tc.answer, ack: 1, mss: 1460, ws: 7})
			p.expect(ack, 1, 1, 0)
			<-res
			c := p.s.tcp[Flow{p.src, p.dst}]
			locked(c, func() {
				if c.ecn != tc.want {
					t.Fatalf("answer %#x: ecn %v", tc.answer, c.ecn)
				}
			})
		})
	}
}

func TestECNMarksOnlyNewData(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		p.ecn = true
		p.mss = 1440
		c := p.open()
		write(c, 100)
		if g := p.expect(ack, 1, 1, 100); g.ecn != ect0 {
			t.Fatalf("data with ecn field %d", g.ecn)
		}
		// lost and sent again by the probe and the timer
		for range 3 {
			g, ok := p.poll()
			for ; !ok; g, ok = p.poll() {
				time.Sleep(time.Millisecond)
			}
			if p.is(g, ack, 1, 1, 100); g.ecn != 0 {
				t.Fatalf("sent again with ecn field %d", g.ecn)
			}
		}
		p.send(seg{seq: 1, ack: 101, data: random(100)})
		if g := p.recv(); g.ecn != 0 || len(g.data) != 0 {
			t.Fatalf("ack %s with ecn field %d", g, g.ecn)
		}
	})
}

func TestNoECNWithoutAgreement(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 1, data: random(100), ecn: ce})
		p.expect(ack, 1, 101, 0)
		write(c, 20*mss)
		l := p.all()
		p.send(seg{flags: ack | ece, seq: 101, ack: nth(len(l))})
		for _, g := range append(l, p.all()...) {
			if g.ecn != 0 || g.flags&(ece|cwr) != 0 {
				t.Fatalf("%s with ecn field %d", g, g.ecn)
			}
		}
		if got := c.cc.cwnd; got < 20*mss {
			t.Fatalf("window %d: slowed down by a stray flag", got)
		}
	})
}

// a mark is reported on every ack until the peer says it has slowed down
func TestECNEcho(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		p.ecn = true
		c := p.open()
		locked(c, func() { c.quickAcks = 0 })
		p.send(seg{seq: 1, ack: 1, data: random(10), ecn: ce})
		p.expect(ack|ece, 1, 11, 0) // at once, not a delayed ack
		p.send(seg{seq: 11, ack: 1, data: random(10), ecn: ect0})
		p.is(p.after(40*time.Millisecond), ack|ece, 1, 21, 0)
		write(c, 10)
		p.expect(ack|ece, 1, 21, 10)
		p.send(seg{flags: ack | cwr, seq: 21, ack: 11, data: random(10), ecn: ect0})
		p.is(p.after(40*time.Millisecond), ack, 11, 31, 0)
		// reacted, and marked again on the same packet
		p.send(seg{flags: ack | cwr, seq: 31, ack: 11, data: random(10), ecn: ce})
		p.expect(ack|ece, 11, 41, 0)
	})
}

// the last ack of a connection that does not wait goes a way of its own
func TestECNEchoOnTheLastAck(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.ecn = true
		c := p.open()
		p.send(seg{seq: 1, ack: 1, data: random(10), ecn: ce})
		p.expect(ack|ece, 1, 11, 0)
		readAll(t, c)
		c.Close()
		p.expect(fin|ack|ece, 1, 11, 0)
		p.send(seg{flags: fin | ack, seq: 11, ack: 2})
		p.expect(ack|ece, 2, 12, 0)
	})
}

// the window shrinks once per round trip however many acks carry the news, one
// segment says so, and nothing is sent again
func TestECNReduction(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.ecn = true
		c := p.open()
		n, next := p.grow(c, 3)
		if n != 40 {
			t.Fatalf("window of %d segments", n)
		}
		first := next - uint32(n*mss)
		for i := 1; i <= n; i++ {
			p.send(seg{flags: ack | ece, seq: 1, ack: first + uint32(i*mss)})
		}
		locked(c, func() {
			if c.cc.cwnd != 28*mss {
				t.Fatalf("window of %d segments, want 28", c.cc.cwnd/mss)
			}
		})
		l := p.all()
		told := 0
		for i, g := range l {
			if g.seq != next+uint32(i*mss) || g.ecn != ect0 {
				t.Fatalf("%s ecn %d, want new data", g, g.ecn)
			}
			if g.flags&cwr != 0 {
				told++
			}
		}
		if len(l) != 28 || told != 1 || l[0].flags&cwr == 0 {
			t.Fatalf("%d segments, %d with cwr", len(l), told)
		}
		if s := p.s.Stats(); s.Retransmits != 0 {
			t.Fatalf("%+v", s)
		}
		// the next window is a new story
		p.send(seg{flags: ack | ece, seq: 1, ack: next + 28*mss})
		locked(c, func() {
			if got := c.cc.cwnd / mss; got != 19 {
				t.Fatalf("window of %d segments, want 19", got)
			}
		})
	}, withConfig(func(c *Config) { c.SendBuffer = 8 << 20 }))
}

// a loss in the window a mark was already answered for does not count twice,
// and a loss on its own is told to the peer too
func TestECNAndLoss(t *testing.T) {
	for _, flags := range []uint8{ack, ack | ece} {
		script(t, func(t *testing.T, p *peer) {
			p.ecn = true
			c := p.open()
			n, next := p.grow(c, 3)
			first := next - uint32(n*mss)
			for to := uint32(2); to < 6; to++ {
				p.send(seg{flags: flags, seq: 1, ack: first, sack: [][2]uint32{{first + mss, first + to*mss}}})
			}
			locked(c, func() {
				if !c.recovering || c.cc.cwnd != 28*mss {
					t.Fatalf("recovering %v, window of %d segments", c.recovering, c.cc.cwnd/mss)
				}
			})
			// maybe new data before the third duplicate, then the
			// hole, not marked with cwr
			g := p.recv()
			for g.seq != first {
				next = g.seq + mss
				g = p.recv()
			}
			p.is(g, ack, first, 1, mss)
			if g.ecn != 0 {
				t.Fatalf("sent again with ecn field %d", g.ecn)
			}
			p.send(seg{flags: flags, seq: 1, ack: next})
			if g = p.recv(); g.flags&^psh != ack|cwr || g.seq != next {
				t.Fatalf("got %s", g)
			}
		}, withConfig(func(c *Config) { c.SendBuffer = 8 << 20 }))
	}
}

// the system copies cwr to every segment it cuts, so it goes on one that is
// not cut
func TestECNWithOffload(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.ecn = true
		c := p.open()
		take := func() (l []written) {
			for {
				locked(c, func() {})
				select {
				case w := <-p.off:
					l = append(l, w)
				default:
					return
				}
			}
		}
		take()
		write(c, 200*mss)
		l := take()
		if len(l) != 1 || l[0].off.MSS != mss || l[0].pkt[1] != ect0 {
			t.Fatalf("%d packets", len(l))
		}
		p.send(seg{flags: ack | ece, seq: 1, ack: 1 + 10*mss})
		l = take()
		if len(l) != 2 || l[0].pkt[33]&cwr == 0 || l[0].off.MSS != 0 || len(l[0].pkt) != 52+mss ||
			l[1].pkt[33]&cwr != 0 || l[1].off.MSS != mss {
			t.Fatalf("%d packets", len(l))
		}
	}, withOffload())
}

// rfc 3168 5.3: a mark on any fragment is a mark on the datagram
func TestECNMarkOnFragment(t *testing.T) {
	for marked := range 4 { // 3: none
		families(t, func(t *testing.T, p *peer) {
			p.ecn = true
			p.open()
			whole := p.encode(seg{flags: ack, seq: 1, ack: 1, data: random(40), ts: true, tsVal: 200, wnd: 1000})
			hl := len(whole) - 72
			part := (len(whole) - hl) / 3
			for i, b := range slices.Collect(slices.Chunk(whole[hl:], part)) {
				pkt := fragmentOf(whole[:hl], b, i*part, i < 2)
				if i == marked {
					pkt = withECN(pkt, ce)
				}
				p.inject(pkt)
			}
			want := uint8(ack | ece)
			if marked == 3 {
				want = ack
			}
			p.expect(want, 1, 41, 0)
		})
	}
}
