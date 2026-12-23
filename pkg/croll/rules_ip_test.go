package croll

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// the compiler holds these: what crossloom and other users are built on
var (
	_ interface {
		net.Conn
		CloseWrite() error
		CloseRead() error
	} = (*TCPConn)(nil)
	_ net.Conn                            = (*UDPConn)(nil)
	_ func(*TCPRequest) Flow              = (*TCPRequest).Flow
	_ func(*TCPRequest) (*TCPConn, error) = (*TCPRequest).Accept
	_ func(*TCPRequest)                   = (*TCPRequest).Reject
	_                                     = Offload{Headers: 0, CsumStart: 0, CsumOffset: 0, MSS: 0, IPv6: false}
	_                                     = Config{MTU: 0, RecvBuffer: 0, SendBuffer: 0, Congestion: "", TimeWait: 0, KeepAlive: 0, RxChecksumOffload: false}
)

func (p *peer) udpPacket(data []byte) []byte {
	u := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(u, p.src.Port())
	binary.BigEndian.PutUint16(u[2:], p.dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], data)
	binary.BigEndian.PutUint16(u[6:], ^uint16(refSum(refPseudo(p.src.Addr(), p.dst.Addr(), 17, len(u)), u)))
	return ipPacket(p.src.Addr(), p.dst.Addr(), 17, u)
}

func (p *peer) packet() (ipHeader, []byte) {
	p.t.Helper()
	synctest.Wait()
	select {
	case w := <-p.w.out:
		return parseIP(p.t, w.pkt), w.pkt
	default:
		p.t.Fatal("the stack sent nothing")
		return ipHeader{}, nil
	}
}

func families(t *testing.T, f func(t *testing.T, p *peer)) {
	for name, pair := range map[string][2]netip.AddrPort{"ipv4": {peerAddr, stackAddr}, "ipv6": {peer6, stack6}} {
		t.Run(name, func(t *testing.T) {
			script(t, func(t *testing.T, p *peer) {
				p.src, p.dst = pair[0], pair[1]
				f(t, p)
			})
		})
	}
}

func TestUDPFlow(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 2)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		p.inject(p.udpPacket([]byte("one")))
		p.inject(p.udpPacket([]byte("two")))
		c := <-flows
		if len(flows) != 0 {
			t.Fatal("one flow was opened twice")
		}
		if f := c.Flow(); f.Src != p.src || f.Dst != p.dst {
			t.Fatalf("flow %v", f)
		}
		b := make([]byte, 100)
		for _, want := range []string{"one", "two"} {
			if n, err := c.Read(b); err != nil || string(b[:n]) != want {
				t.Fatalf("%q %v", b[:n], err)
			}
		}
		c.Write([]byte("reply"))
		h, _ := p.packet()
		u := h.payload
		if h.proto != 17 || h.src != p.dst.Addr() || h.dst != p.src.Addr() ||
			binary.BigEndian.Uint16(u) != p.dst.Port() || binary.BigEndian.Uint16(u[2:]) != p.src.Port() ||
			string(u[8:]) != "reply" || refSum(refPseudo(h.src, h.dst, 17, len(u)), u) != 0xffff {
			t.Fatalf("bad reply %v", h)
		}
		c.Close()
		p.inject(p.udpPacket([]byte("three")))
		if len(flows) != 1 {
			t.Fatal("a closed flow did not start over")
		}
		(<-flows).Close()
	})
}

func TestUDPBadChecksumIsDropped(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 1)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		pkt := p.udpPacket([]byte("data"))
		pkt[len(pkt)-1] ^= 1
		p.inject(pkt)
		if len(flows) != 0 || p.s.Stats().Dropped != 1 {
			t.Fatal("taken")
		}
	})
}

func TestUDPPortUnreachable(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		in := p.udpPacket([]byte("anyone?"))
		p.inject(in)
		h, _ := p.packet()
		proto, typ, code, hl := uint8(1), byte(3), byte(3), 20
		if p.src.Addr().Is6() {
			proto, typ, code, hl = 58, 1, 4, 40
		}
		m := h.payload
		if h.proto != proto || m[0] != typ || m[1] != code {
			t.Fatalf("proto %d type %d code %d", h.proto, m[0], m[1])
		}
		// the quote lets the peer find its socket
		if !bytes.Equal(m[8:8+hl], in[:hl]) || !bytes.Equal(m[8+hl:8+hl+4], in[hl:hl+4]) {
			t.Fatalf("quote %x", m[8:])
		}
		acc := uint32(0)
		if proto == 58 {
			acc = refPseudo(h.src, h.dst, 58, len(m))
		}
		if refSum(acc, m) != 0xffff {
			t.Fatal("bad icmp checksum")
		}
	})
}

func TestPing(t *testing.T) {
	families(t, func(t *testing.T, p *peer) {
		proto, request, reply := uint8(1), byte(8), byte(0)
		if p.src.Addr().Is6() {
			proto, request, reply = 58, 128, 129
		}
		m := append([]byte{request, 0, 0, 0, 1, 2, 3, 4}, "ping"...)
		var acc uint32
		if proto == 58 {
			acc = refPseudo(p.src.Addr(), p.dst.Addr(), 58, len(m))
		}
		binary.BigEndian.PutUint16(m[2:], ^uint16(refSum(acc, m)))
		p.inject(ipPacket(p.src.Addr(), p.dst.Addr(), proto, m))
		h, _ := p.packet()
		r := h.payload
		if proto == 58 {
			acc = refPseudo(h.src, h.dst, 58, len(r))
		}
		if h.src != p.dst.Addr() || r[0] != reply || !bytes.Equal(r[4:], m[4:]) || refSum(acc, r) != 0xffff {
			t.Fatalf("bad reply %x", r)
		}
	})
}

// splits an ipv4 packet's payload into fragments of the given size
func fragments4(pkt []byte, size int) (l [][]byte) {
	data := pkt[20:]
	for off := 0; off < len(data); off += size {
		h := bytes.Clone(pkt[:20])
		part := data[off:min(off+size, len(data))]
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(part)))
		binary.BigEndian.PutUint16(h[4:], 42)
		f := uint16(off / 8)
		if off+size < len(data) {
			f |= 0x2000
		}
		binary.BigEndian.PutUint16(h[6:], f)
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:], ^uint16(refSum(0, h)))
		l = append(l, append(h, part...))
	}
	return
}

func TestUDPFragments(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		flows := make(chan *UDPConn, 1)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		data := random(4000)
		f := fragments4(p.udpPacket(data), 1480)
		for _, i := range []int{2, 0, 1} {
			p.inject(f[i])
		}
		c := <-flows
		b := make([]byte, 5000)
		if n, _ := c.Read(b); !bytes.Equal(b[:n], data) {
			t.Fatalf("read %d bytes", n)
		}
		// and out: larger than the mtu goes in pieces
		c.Write(data)
		var got []byte
		for i := range 3 {
			h, pkt := p.packet()
			field := binary.BigEndian.Uint16(pkt[6:])
			more := field&0x2000 != 0
			if len(pkt) > 1500 || int(field&0x1fff)*8 != len(got) || more != (i < 2) {
				t.Fatalf("fragment %d: len %d field %#x", i, len(pkt), field)
			}
			got = append(got, h.payload...)
		}
		if !bytes.Equal(got[8:], data) || refSum(refPseudo(p.dst.Addr(), p.src.Addr(), 17, len(got)), got) != 0xffff {
			t.Fatal("wrong datagram")
		}
		c.Close()
	})
}

func TestIPv6ExtensionHeaders(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.src, p.dst = peer6, stack6
		flows := make(chan *UDPConn, 1)
		p.s.cfg.UDP = func(c *UDPConn) { flows <- c }
		udp := p.udpPacket([]byte("deep"))[40:]
		ext := append([]byte{60, 0, 1, 4, 0, 0, 0, 0}, 17, 0, 1, 4, 0, 0, 0, 0) // hop by hop, destination
		p.inject(ipPacket(p.src.Addr(), p.dst.Addr(), 0, append(ext, udp...)))
		c := <-flows
		b := make([]byte, 10)
		if n, _ := c.Read(b); string(b[:n]) != "deep" {
			t.Fatalf("%q", b[:n])
		}
		c.Close()
	})
}

// what a tun device with offload is asked to do
func TestSegmentationOffload(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		req := make(chan *TCPRequest, 1)
		p.s.cfg.TCP = func(r *TCPRequest) { req <- r }
		p.window, p.ws = 5000, -1
		p.send(seg{flags: syn, mss: 1460, sackOK: true, ws: -1})
		res := make(chan *TCPConn, 1)
		go func() {
			c, _ := (<-req).Accept()
			res <- c
		}()
		p.recv() // the syn-ack goes without offload
		p.send(seg{seq: 1, ack: 1})
		c := <-res
		write(c, 10000)
		time.Sleep(time.Millisecond)
		w := <-p.off
		h := parseIP(t, w.pkt)
		want := Offload{Headers: 52, CsumStart: 20, CsumOffset: 16, MSS: mss}
		if w.off != want {
			t.Fatalf("got %+v, want %+v", w.off, want)
		}
		// the window takes 5000 bytes: whole segments only
		if n := len(h.payload) - 32; n != 3*mss {
			t.Fatalf("%d bytes", n)
		}
		// the checksum field holds the pseudo header sum, for the
		// device to finish
		if got := binary.BigEndian.Uint16(h.payload[16:]); got != uint16(refPseudo(h.src, h.dst, 6, len(h.payload))) {
			t.Fatalf("checksum field %04x", got)
		}
		// the last piece is a single segment: nothing to segment
		p.drainOffload(1 + 3*mss)
		write(c, 100)
		time.Sleep(time.Millisecond)
		var last written
		for len(p.off) > 0 {
			last = <-p.off
		}
		if last.off.MSS != 0 || last.off.Headers != 52 {
			t.Fatalf("single segment: %+v", last.off)
		}
	}, withOffload())
}

// acks offloaded data from sequence next until the writes end
func (p *peer) drainOffload(next uint32) {
	p.t.Helper()
	for {
		p.send(seg{seq: 1, ack: next})
		if len(p.off) == 0 {
			return
		}
		for len(p.off) > 0 {
			w := <-p.off
			next += uint32(len(w.pkt) - 52)
		}
	}
}

// the data path must not allocate per packet
func TestDataPathDoesNotAllocate(t *testing.T) {
	a, b := newPipe(chaos{})
	s, err := New(a, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = b
	c := s.newConn(Flow{peerAddr, stackAddr})
	c.state, c.mss, c.sndWnd, c.maxWnd = stateEstablished, mss, 1<<20, 1<<20
	c.cc.init(mss, true)
	c.queued = true // keep the writer out: the test drives output itself
	c.rcv.writeAt(0, make([]byte, 64<<10))
	c.snd.writeAt(0, make([]byte, 64<<10))
	buf := make([]byte, 1<<17)
	var parts [3][]byte
	data := make([]byte, mss)
	if n := testing.AllocsPerRun(100, func() {
		c.mu.Lock()
		g := segment{seq: c.rcvNxt, ack: c.sndUna, flags: flagACK, wnd: 0xffff, data: data}
		c.inputData(&g, 1)
		c.rcv.consume(c.rcv.n)
		c.snd.n, c.sndNxt, c.sndMax = mss, c.sndUna, c.sndUna
		c.mu.Unlock()
		if n, _, _ := c.output(buf, &parts); n == 0 {
			t.Fatal("no output")
		}
	}); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
	c.mu.Lock()
	c.timer.Stop()
	c.mu.Unlock()
}
