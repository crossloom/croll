package croll

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// path mtu discovery, rfc 1191 and 8201

// one fragment of a packet with this header
func fragmentOf(header, part []byte, off int, more bool) []byte {
	if header[0]>>4 == 4 {
		p := ipPacket(netip.AddrFrom4([4]byte(header[12:])), netip.AddrFrom4([4]byte(header[16:])), header[9], part)
		f := uint16(off / 8)
		if more {
			f |= 0x2000
		}
		binary.BigEndian.PutUint16(p[4:], 77)
		binary.BigEndian.PutUint16(p[6:], f)
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^uint16(refSum(0, p[:20])))
		return p
	}
	h := make([]byte, 8)
	h[0], h[7] = header[6], 77
	f := uint16(off)
	if more {
		f |= 1
	}
	binary.BigEndian.PutUint16(h[2:], f)
	return ipPacket(netip.AddrFrom16([16]byte(header[8:])), netip.AddrFrom16([16]byte(header[24:])), 44, append(h, part...))
}

var (
	router4 = netip.MustParseAddr("192.0.2.1")
	router6 = netip.MustParseAddr("2001:db8:1::1")
)

// what a router answers to a packet that is longer than mtu
func tooBigFor(pkt []byte, mtu int) []byte {
	if pkt[0]>>4 == 4 {
		m := append([]byte{3, 4, 0, 0, 0, 0, byte(mtu >> 8), byte(mtu)}, pkt[:min(len(pkt), 28)]...)
		binary.BigEndian.PutUint16(m[2:], ^uint16(refSum(0, m)))
		return ipPacket(router4, netip.AddrFrom4([4]byte(pkt[12:])), 1, m)
	}
	m := append([]byte{2, 0, 0, 0, 0, 0, byte(mtu >> 8), byte(mtu)}, pkt[:min(len(pkt), 1232)]...)
	dst := netip.AddrFrom16([16]byte(pkt[8:]))
	binary.BigEndian.PutUint16(m[2:], ^uint16(refSum(refPseudo(router6, dst, 58, len(m)), m)))
	return ipPacket(router6, dst, 58, m)
}

// what the stack has written, raw
func (p *peer) raw() (l [][]byte) {
	locked(&TCPConn{}, func() {})
	for {
		select {
		case w := <-p.w.out:
			l = append(l, w.pkt)
		default:
			return
		}
	}
}

func headers(p *peer) int {
	if p.src.Addr().Is4() {
		return 20 + 32
	}
	return 40 + 32
}

// the window goes again in pieces that fit, nothing is lost, and the window
// does not shrink: this is not congestion
func TestPathMTULowersSegments(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		c := p.open()
		data := random(30_000)
		go c.Write(data)
		first := p.raw()
		if len(first) != 10 || len(first[0]) != 1500 {
			t.Fatalf("%d packets of %d", len(first), len(first[0]))
		}
		var cwnd int
		locked(c, func() { cwnd = c.cc.cwnd })
		// a router reports every packet of the window
		for _, pkt := range first {
			p.inject(tooBigFor(pkt, 1400))
		}
		var got []byte
		for next := uint32(1); len(got) < len(data); {
			l := p.raw()
			if len(l) == 0 {
				t.Fatalf("stopped after %d bytes", len(got))
			}
			for _, pkt := range l {
				g := p.decode(pkt[headers(p)-32:])
				if len(pkt) > 1400 || g.seq != next {
					t.Fatalf("%s in %d bytes, want seq %d", g, len(pkt), next)
				}
				next += uint32(len(g.data))
				got = append(got, g.data...)
			}
			if len(got) == len(data) || next == 1 {
				break
			}
			if next < 1+uint32(cwnd)-1400 {
				t.Fatalf("only %d bytes of a window of %d", next, cwnd)
			}
			p.send(seg{seq: 1, ack: next})
		}
		if !bytes.Equal(got, data) {
			t.Fatal("data differs")
		}
		if s := p.s.Stats(); s.Timeouts != 0 {
			t.Fatalf("%+v", s)
		}
	})
}

func TestPathMTUWithOffload(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		write(c, 10*mss)
		var w written
		for len(p.off) > 0 {
			w = <-p.off
		}
		if w.off.MSS != mss {
			t.Fatalf("mss %d", w.off.MSS)
		}
		p.inject(tooBigFor(w.pkt, 1400))
		if w = <-p.off; w.off.MSS != 1348 || p.decode(w.pkt[20:]).seq != 1 {
			t.Fatalf("mss %d", w.off.MSS)
		}
	}, withOffload())
}

// anybody can send icmp: only a report about something in flight counts
func TestPathMTUForgeries(t *testing.T) {
	for name, spoil := range map[string]func(pkt []byte, hl int) []byte{
		"sequence below the window": func(b []byte, hl int) []byte { b[hl+4]--; return tooBigFor(b, 1400) },
		"sequence above the window": func(b []byte, hl int) []byte { b[hl+4]++; return tooBigFor(b, 1400) },
		"port":                      func(b []byte, hl int) []byte { b[hl+1]++; return tooBigFor(b, 1400) },
		"protocol": func(b []byte, hl int) []byte {
			b[map[int]int{20: 9, 40: 6}[hl]] = 17
			return tooBigFor(b, 1400)
		},
		"icmp checksum": func(b []byte, hl int) []byte { b = tooBigFor(b, 1400); b[hl+2] ^= 1; return b },
		"icmp code":     func(b []byte, hl int) []byte { b = tooBigFor(b, 1400); b[hl]++; return b },
		"not smaller":   func(b []byte, hl int) []byte { return tooBigFor(b, 1500) },
		"cut off": func(b []byte, hl int) []byte {
			b = tooBigFor(b[:hl+7], 1400)
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			families(t, func(t *testing.T, p *peer) {
				c := p.open()
				write(c, 3*mss)
				l := p.raw()
				p.inject(spoil(l[0], headers(p)-32))
				locked(c, func() {
					if want := 1500 - headers(p); c.mss != want || len(p.s.paths) != 0 {
						t.Fatalf("mss %d, %d paths", c.mss, len(p.s.paths))
					}
				})
				p.quiet()
			})
		})
	}
}

func TestPathMTUFloorAndPlateaus(t *testing.T) {
	for _, tc := range []struct {
		v6           bool
		report, want int
	}{
		{false, 68, 552},
		{true, 68, 1280},
		{false, 0, 1492}, // an old router: the next common size
	} {
		script(t, func(t *testing.T, p *peer) {
			if tc.v6 {
				p.src, p.dst = peer6, stack6
			}
			write(p.open(), 10*mss)
			p.inject(tooBigFor(p.raw()[0], tc.report))
			if got := len(p.raw()[0]); got != tc.want {
				t.Fatalf("%+v: packets of %d", tc, got)
			}
		})
	}
}

// the next connection to the same peer starts with what is known, and after ten
// minutes the full size gets another chance
func TestPathMTUIsRemembered(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		size := func() int {
			t.Helper()
			c := p.open()
			write(c, 3*mss)
			l := p.raw()
			if len(l) == 0 {
				t.Fatal("nothing sent")
			}
			return len(l[0])
		}
		size()
		c := p.s.tcp[Flow{p.src, p.dst}]
		write(c, 3*mss)
		p.inject(tooBigFor(p.lastData(c), 1300))
		p.raw()
		again := func() int {
			p.src = netip.AddrPortFrom(p.src.Addr(), p.src.Port()+1)
			return size()
		}
		if got := again(); got > 1300 || got < 1290 {
			t.Fatalf("packets of %d", got)
		}
		p.raw()
		time.Sleep(9 * time.Minute)
		p.raw()
		if got := again(); got > 1300 {
			t.Fatalf("packets of %d after nine minutes", got)
		}
		time.Sleep(time.Minute)
		p.raw()
		if got := again(); got != 1500 {
			t.Fatalf("packets of %d after ten minutes", got)
		}
	})
}

// a packet as the stack would have sent it from the start of its window
func (p *peer) lastData(c *TCPConn) (pkt []byte) {
	locked(c, func() {
		h := make([]byte, 20)
		binary.BigEndian.PutUint16(h, p.dst.Port())
		binary.BigEndian.PutUint16(h[2:], p.src.Port())
		binary.BigEndian.PutUint32(h[4:], uint32(c.sndUna))
		pkt = ipPacket(p.dst.Addr(), p.src.Addr(), 6, append(h, make([]byte, 1400)...))
	})
	return
}

// a datagram that did not get through is the application's loss; the next one
// goes in fragments
func TestPathMTUForUDP(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 1)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		p.inject(p.udpPacket([]byte("hello")))
		c := <-flows
		c.Write(random(1400))
		l := p.raw()
		if len(l) != 1 {
			t.Fatalf("%d packets", len(l))
		}
		p.inject(tooBigFor(l[0], 1350))
		c.Write(random(1400))
		if l = p.raw(); len(l) != 2 || len(l[0]) > 1350 || len(l[0]) < 1340 {
			t.Fatalf("%d packets, the first of %d", len(l), len(l[0]))
		}
		if p.src.Addr().Is4() {
			return
		}
		// ipv6 fragments are not cut on the way either: the report quotes
		// the fragment header before the ports
		p.inject(tooBigFor(l[1], 1300)) // no ports in this one
		c.Write(random(1400))
		if l = p.raw(); len(l[0]) < 1340 {
			t.Fatal("believed a report without ports")
		}
		p.inject(tooBigFor(l[0], 1300))
		c.Write(random(1400))
		if l = p.raw(); len(l) != 2 || len(l[0]) > 1300 {
			t.Fatalf("%d packets, the first of %d", len(l), len(l[0]))
		}
	})
}

func TestPathMTUOfUnknownUDPFlow(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		pkt := p.udpPacket(random(1400))
		p.src, p.dst = p.dst, p.src
		p.inject(tooBigFor(pkt, 1300))
		if len(p.s.paths) != 0 {
			t.Fatal("believed")
		}
	})
}

// the table has a limit; expired entries make room
func TestPathTableIsBounded(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		at := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}) }
		for i := range maxPaths + 10 {
			p.s.learnPath(at(i), 1300)
		}
		if len(p.s.paths) != maxPaths || p.s.mtuTo(at(0)) != 1300 || p.s.mtuTo(at(maxPaths)) != 1500 {
			t.Fatalf("%d entries", len(p.s.paths))
		}
		p.s.learnPath(at(0), 1200) // a known one still changes
		if p.s.mtuTo(at(0)) != 1200 {
			t.Fatal("not updated")
		}
		time.Sleep(pathLife)
		p.s.learnPath(at(maxPaths), 1300)
		if len(p.s.paths) != 1 || p.s.mtuTo(at(maxPaths)) != 1300 {
			t.Fatalf("%d entries", len(p.s.paths))
		}
	})
}
