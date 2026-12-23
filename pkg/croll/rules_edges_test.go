package croll

// malformed input and boundaries

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// recomputes the ipv4 header checksum after an edit
func fix4(p []byte) []byte {
	p[10], p[11] = 0, 0
	hl := int(p[0]&15) * 4
	if hl >= 20 && hl <= len(p) {
		binary.BigEndian.PutUint16(p[10:], ^uint16(refSum(0, p[:hl])))
	}
	return p
}

func (p *peer) drained() int {
	p.t.Helper()
	synctest.Wait()
	n := 0
	for len(p.w.out) > 0 {
		<-p.w.out
		n++
	}
	return n
}

func TestMalformedIPIsDropped(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 100)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		port := uint16(1000)
		udp := func() []byte {
			port++
			p.src = netip.AddrPortFrom(peerAddr.Addr(), port)
			return p.udpPacket([]byte("data"))
		}
		udp6 := func() []byte {
			port++
			p.src, p.dst = netip.AddrPortFrom(peer6.Addr(), port), stack6
			pkt := p.udpPacket([]byte("data"))
			p.dst = stackAddr
			return pkt
		}
		edit := func(b []byte, f func([]byte)) []byte {
			f(b)
			if b[0]>>4 == 4 {
				fix4(b)
			}
			return b
		}
		for name, pkt := range map[string][]byte{
			"empty":                  {0x45},
			"version 5":              edit(udp(), func(b []byte) { b[0] = 0x55 }),
			"header shorter than 20": edit(udp(), func(b []byte) { b[0] = 0x44 }),
			"total below header":     edit(udp(), func(b []byte) { b[2], b[3] = 0, 19 }),
			"total beyond packet":    edit(udp(), func(b []byte) { b[3]++ }),
			"truncated v6":           udp6()[:39],
			"v6 length beyond":       edit(udp6(), func(b []byte) { b[5]++ }),
			"udp length 7":           edit(udp(), func(b []byte) { b[25] = 7 }),
			"udp length beyond":      edit(udp(), func(b []byte) { b[25]++ }),
			"udp header cut":         edit(udp()[:27], func(b []byte) { b[3] = 27 }),
			"broadcast":              edit(udp(), func(b []byte) { copy(b[16:], []byte{255, 255, 255, 255}) }),
			"multicast source":       edit(udp(), func(b []byte) { b[12] = 224 }),
			"no source":              edit(udp(), func(b []byte) { copy(b[12:], []byte{0, 0, 0, 0}) }),
			"v6 multicast source":    edit(udp6(), func(b []byte) { b[8] = 0xff }),
			"v6 short extension":     ipPacket(peer6.Addr(), stack6.Addr(), 0, []byte{17, 0, 0, 0}),
			"v6 extension beyond":    ipPacket(peer6.Addr(), stack6.Addr(), 0, []byte{17, 1, 0, 0, 0, 0, 0, 0}),
			"v6 short fragment":      ipPacket(peer6.Addr(), stack6.Addr(), 44, []byte{17, 0, 0, 0}),
			// a v6 udp checksum cannot be left out
			"v6 no checksum": edit(udp6(), func(b []byte) { b[46], b[47] = 0, 0 }),
		} {
			p.inject(pkt)
			if len(flows) != 0 || p.drained() != 0 {
				t.Fatalf("%s: taken", name)
			}
		}
		// while these are fine
		for name, pkt := range map[string][]byte{
			"v4 no checksum": edit(udp(), func(b []byte) { b[26], b[27] = 0, 0 }),
			"v4 padding":     append(udp(), 0, 0, 0),
			"v6 padding":     append(udp6(), 0, 0, 0),
		} {
			p.inject(pkt)
			if len(flows) != 1 {
				t.Fatalf("%s: not taken", name)
			}
			c := <-flows
			b := make([]byte, 10)
			if n, _ := c.Read(b); string(b[:n]) != "data" {
				t.Fatalf("%s: read %q", name, b[:n])
			}
			c.Close()
		}
	})
}

func TestPingIsSelective(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		ping := func(dst netip.Addr, m []byte) []byte {
			m = append([]byte(nil), m...)
			binary.BigEndian.PutUint16(m[2:], 0)
			binary.BigEndian.PutUint16(m[2:], ^uint16(refSum(0, m)))
			return ipPacket(peerAddr.Addr(), dst, 1, m)
		}
		request := []byte{8, 0, 0, 0, 0, 1, 0, 1}
		for name, pkt := range map[string][]byte{
			"a reply":       ping(stackAddr.Addr(), []byte{0, 0, 0, 0, 0, 1, 0, 1}),
			"odd code":      ping(stackAddr.Addr(), []byte{8, 1, 0, 0, 0, 1, 0, 1}),
			"truncated":     ping(stackAddr.Addr(), request[:7]),
			"multicast":     ping(netip.MustParseAddr("224.0.0.1"), request),
			"echo over mtu": ping(stackAddr.Addr(), append(request, make([]byte, 1500)...)),
		} {
			p.inject(pkt)
			if p.drained() != 0 {
				t.Fatalf("%s: answered", name)
			}
		}
		p.inject(ping(stackAddr.Addr(), append(request, make([]byte, 1472)...))) // exactly the mtu
		if p.drained() != 1 {
			t.Fatal("not answered")
		}
	})
}

func TestTCPToMulticastIsIgnored(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.dst = netip.MustParseAddrPort("224.0.0.1:80")
		p.s.cfg.TCP = func(*TCPRequest) { t.Error("accepted") }
		p.send(seg{flags: syn, ws: 7})
		if p.drained() != 0 {
			t.Fatal("answered")
		}
	})
}

func TestReassemblyRules(t *testing.T) {
	data := random(64)
	k := fragKey{id: 1}
	var r reassembly
	for name, f := range map[string]func() []byte{
		"empty":                func() []byte { return r.add(k, 0, true, nil) },
		"middle not of eight":  func() []byte { return r.add(k, 0, true, data[:7]) },
		"past 64k":             func() []byte { return r.add(k, 0xfff8, false, data[:16]) },
		"two ends":             func() []byte { r.add(k, 16, false, data[:8]); return r.add(k, 8, false, data[:8]) },
		"beyond the end":       func() []byte { r.add(k, 8, false, data[:8]); return r.add(k, 24, true, data[:8]) },
		"end below what is in": func() []byte { r.add(k, 24, true, data[:8]); return r.add(k, 8, false, data[:8]) },
		"only the tail":        func() []byte { return r.add(k, 8, false, data[:8]) },
	} {
		r = reassembly{}
		if got := f(); got != nil {
			t.Fatalf("%s: completed with %d bytes", name, len(got))
		}
		if len(r.m) > 1 {
			t.Fatalf("%s: %d entries", name, len(r.m))
		}
	}
	// a datagram of the largest size
	r = reassembly{}
	big := random(0xffff)
	r.add(k, 0, true, big[:0x8000])
	if got := r.add(k, 0x8000, false, big[0x8000:]); !bytes.Equal(got, big) {
		t.Fatalf("got %d bytes", len(got))
	}
}

func TestReassemblyForgets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var r reassembly
		data := random(16)
		r.add(fragKey{id: 1}, 0, true, data[:8])
		time.Sleep(fragTimeout - time.Second)
		r.add(fragKey{id: 2}, 0, true, data[:8])
		if len(r.m) != 2 {
			t.Fatalf("%d entries", len(r.m))
		}
		time.Sleep(2 * time.Second)
		r.add(fragKey{id: 3}, 0, true, data[:8])
		if _, old := r.m[fragKey{id: 1}]; old || len(r.m) != 2 {
			t.Fatalf("stale entry kept: %d", len(r.m))
		}
		// full: the oldest goes
		for i := 4; i <= maxReassembling+2; i++ {
			time.Sleep(time.Millisecond)
			r.add(fragKey{id: uint32(i)}, 0, true, data[:8])
		}
		if _, ok := r.m[fragKey{id: 2}]; ok || len(r.m) != maxReassembling {
			t.Fatalf("%d entries, oldest kept %v", len(r.m), ok)
		}
	})
}

func TestOptionParsing(t *testing.T) {
	parse := func(opts ...byte) segment {
		for len(opts)%4 != 0 {
			opts = append(opts, 0)
		}
		b := make([]byte, 20, 64)
		b[12] = byte((20 + len(opts)) / 4 << 4)
		var g segment
		if !g.parse(append(b, opts...)) {
			t.Fatalf("rejected %v", opts)
		}
		return g
	}
	if g := parse(2, 4, 5, 180, 1, 3, 3, 9, 4, 2); g.mss != 1460 || g.wscale != 9 || !g.sackOK {
		t.Fatalf("%+v", g)
	}
	if g := parse(3, 3, 200); g.wscale != 14 {
		t.Fatalf("scale %d is not capped", g.wscale)
	}
	for _, o := range [][]byte{{2, 3, 1}, {3, 4, 1, 1}, {4, 3, 1}, {5, 6, 1, 1, 1, 1}, {8, 6, 1, 1, 1, 1}, {99, 4, 1, 1}, {0, 2, 4, 5, 180}} {
		if g := parse(o...); g.mss != 0 || g.wscale != -1 || g.sackOK || g.nsack != 0 || g.hasTS {
			t.Fatalf("%v read as %+v", o, g)
		}
	}
	// broken lengths end the list without panicking
	for _, o := range [][]byte{{2}, {2, 0}, {2, 1}, {2, 9, 0, 0}, {1, 1, 1, 2}} {
		parse(o...)
	}
	// more sack blocks than are kept
	o := append([]byte{5, 34}, make([]byte, 32)...)
	if g := parse(o...); g.nsack != 4 {
		t.Fatalf("%d blocks", g.nsack)
	}
	var g segment
	for _, b := range [][]byte{make([]byte, 19), append(make([]byte, 12), 0x40, 0, 0, 0, 0, 0, 0, 0), append(make([]byte, 12), 0x60, 0, 0, 0, 0, 0, 0, 0)} {
		if g.parse(b) {
			t.Fatalf("accepted %v", b)
		}
	}
}

// a sack block must lie between what is acked and what was sent
func TestBogusSackIsIgnored(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.flight()
		for _, b := range [][2]uint32{
			{nth(2), nth(1)},   // inverted
			{nth(2), nth(2)},   // empty
			{0, nth(3)},        // below the ack
			{1, nth(3)},        // at the ack
			{nth(5), nth(11)},  // never sent
			{nth(20), nth(21)}, // nor this
		} {
			p.send(seg{seq: 1, ack: 1, sack: [][2]uint32{b}})
			locked(c, func() {
				if len(c.sacked) != 0 {
					t.Fatalf("block %v taken: %v", b, c.sacked)
				}
			})
		}
		p.quiet()
		p.send(seg{seq: 1, ack: 1, sack: [][2]uint32{{nth(5), nth(10)}}}) // up to the last byte
		locked(c, func() {
			if c.sacked.size() != 5*mss {
				t.Fatalf("%v", c.sacked)
			}
		})
	})
}

// fewer than four segments out: three duplicates cannot come, rfc 5827
func TestEarlyRetransmit(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 3*mss)
		p.all()
		p.send(seg{seq: 1, ack: 1, sack: [][2]uint32{{nth(1), nth(2)}}})
		p.expect(ack, 1, 1, mss)
	})
}

// but with more data waiting, new segments will bring duplicates
func TestNoEarlyRetransmitWithDataWaiting(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.window, p.ws = 3*mss, -1
		c := p.open()
		write(c, 10*mss)
		p.all()
		p.send(seg{seq: 1, ack: 1, sack: [][2]uint32{{nth(1), nth(2)}}})
		p.quiet()
	})
}

func TestSackBlockCount(t *testing.T) {
	for ts, want := range map[bool]int{true: 3, false: 4} {
		script(t, func(t *testing.T, p *peer) {
			p.ts = ts
			p.open()
			var g seg
			for i := range 6 {
				p.send(seg{seq: uint32(11 + 20*i), ack: 1, data: []byte("0123456789")})
				g = p.recv()
			}
			if len(g.sack) != want {
				t.Fatalf("timestamps %v: %d blocks", ts, len(g.sack))
			}
			if g.sack[0] != [2]uint32{111, 121} {
				t.Fatalf("newest is not first: %v", g.sack)
			}
		})
	}
}

// psh marks the end of what was written
func TestPush(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 2*mss+5)
		l := p.all()
		if len(l) != 3 || l[0].flags&psh != 0 || l[1].flags&psh != 0 || l[2].flags&psh == 0 {
			t.Fatalf("got %v", l)
		}
	})
}

// one lone segment may sit in a delayed ack: the probe waits for that too
func TestTailProbeOfOneSegment(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.rtt = 30 * time.Millisecond
		c := p.open()
		write(c, 100)
		p.recv()
		p.is(p.after(100*time.Millisecond), ack, 1, 1, 100) // 2*30 + 40
		p.quiet()
	})
}

// the window closing under data in flight turns retransmission into probing
func TestWindowClosesOnDataInFlight(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false
		c := p.open()
		write(c, 100)
		p.recv()
		p.send(seg{seq: 1, ack: 1, wnd: -1})
		for range 30 { // far more than a retransmission would survive
			time.Sleep(time.Minute)
			for _, g := range p.all() {
				if len(g.data) != 0 {
					t.Fatalf("data into a closed window: %s", g)
				}
				p.send(seg{seq: 1, ack: 1, wnd: -1})
			}
		}
		p.send(seg{seq: 1, ack: 1})
		p.expect(ack, 1, 1, 100)
	})
}

func TestDialArguments(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		a4, a6 := peerAddr, peer6
		zero := netip.AddrPortFrom(a4.Addr(), 0)
		for name, pair := range map[string][2]netip.AddrPort{
			"no source":      {{}, a4},
			"no destination": {a4, {}},
			"mixed families": {a4, a6},
			"port 0":         {a4, zero},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			c, err := p.s.Dial(ctx, pair[0], pair[1])
			cancel()
			if c != nil || err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		p.quiet()
		for range 20 {
			go p.s.Dial(context.Background(), netip.AddrPortFrom(stackAddr.Addr(), 0), peerAddr)
			synctest.Wait()
			pkt := <-p.w.out
			if port := binary.BigEndian.Uint16(pkt.pkt[20:]); port < 32768 || port >= 61000 {
				t.Fatalf("port %d", port)
			}
		}
		go p.s.Dial(context.Background(), stackAddr, peerAddr)
		synctest.Wait()
		if _, err := p.s.Dial(context.Background(), stackAddr, peerAddr); !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("got %v", err)
		}
		p.drained()
	})
}

func TestUDPLimits(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 1)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		p.inject(p.udpPacket([]byte("first")))
		c := <-flows
		for range udpQueue + 10 {
			p.inject(p.udpPacket([]byte("more")))
		}
		if len(c.q) != udpQueue {
			t.Fatalf("%d queued", len(c.q))
		}
		ipl := 20
		if p.src.Addr().Is6() {
			ipl = 40
		}
		c.Write(make([]byte, 1500-ipl-8)) // exactly the mtu
		if n := p.drained(); n != 1 {
			t.Fatalf("%d packets for a datagram that fits", n)
		}
		c.Write(make([]byte, 1500-ipl-8+1))
		if n := p.drained(); n != 2 {
			t.Fatalf("%d packets for one byte too many", n)
		}
		if _, err := c.Write(make([]byte, 0xffff-20-8)); err != nil {
			t.Fatalf("largest datagram: %v", err)
		}
		p.drained()
		if _, err := c.Write(make([]byte, 0xffff-20-7)); !errors.Is(err, syscall.EMSGSIZE) {
			t.Fatalf("got %v", err)
		}
		c.SetWriteDeadline(time.Now().Add(-time.Second))
		if _, err := c.Write([]byte("x")); err == nil {
			t.Fatal("wrote past the deadline")
		}
		c.Close()
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatal("read after close")
		}
	})
}

// buffers are reused where they fit and only grow as far as they must
func TestRingGrowth(t *testing.T) {
	r := ring{max: 100_000}
	r.write(make([]byte, 100))
	if len(r.buf) != minRing {
		t.Fatalf("started with %d", len(r.buf))
	}
	first := &r.buf[0]
	r.write(make([]byte, minRing-100))
	if &r.buf[0] != first || len(r.buf) != minRing {
		t.Fatal("moved while it still fit")
	}
	r.write([]byte{1})
	if len(r.buf) != 2*minRing {
		t.Fatalf("grew to %d", len(r.buf))
	}
	r.write(make([]byte, 200_000))
	if r.n != r.max || len(r.buf) != r.max || r.free() != 0 {
		t.Fatalf("holds %d of %d in %d", r.n, r.max, len(r.buf))
	}
	if r.peek(r.n, make([]byte, 1)) != 0 || r.peek(r.n-1, make([]byte, 2)) != 1 {
		t.Fatal("peek past the end")
	}
	r.consume(10)
	if r.gone != 10 {
		t.Fatalf("gone %d", r.gone)
	}
}

func TestSpansLimit(t *testing.T) {
	var l spans
	for i := range maxSpans {
		if !l.add(span{seq(i * 10), seq(i*10 + 1)}) {
			t.Fatalf("span %d refused", i)
		}
	}
	if l.add(span{100_000, 100_001}) || len(l) != maxSpans {
		t.Fatal("grew past the limit")
	}
	if !l.add(span{1, 2}) || l.size() != maxSpans+1 {
		t.Fatal("cannot extend when full")
	}
}
