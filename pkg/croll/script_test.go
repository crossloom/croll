package croll

// a scripted peer: the test is the other end of the wire. it sends packets one
// by one and states what the stack must answer, and when. time is virtual
// (testing/synctest), so timers are exact and tests take no wall time
//
// the codec here is written apart from the stack's own on purpose: a mistake in
// wire.go must not be able to cancel itself out

import (
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

var (
	peerAddr  = netip.MustParseAddrPort("10.0.0.1:40000")
	stackAddr = netip.MustParseAddrPort("203.0.113.7:443")
	peer6     = netip.MustParseAddrPort("[fd00::1]:40000")
	stack6    = netip.MustParseAddrPort("[2001:db8::7]:443")
)

const (
	fin = 1
	syn = 2
	rst = 4
	psh = 8
	ack = 16
	ece = 64
	cwr = 128
)

// the ecn field of the ip header
const (
	ect0 = 2
	ce   = 3
)

// the device under the stack
type wire struct {
	in   chan []byte
	out  chan sent
	done chan struct{}
}

// a packet the stack wrote, and when
type sent struct {
	pkt []byte
	at  time.Time
}

func (w *wire) ReadPacket(b []byte) (int, error) {
	select {
	case p := <-w.in:
		return copy(b, p), nil
	case <-w.done:
		return 0, io.EOF
	}
}

func (w *wire) WritePacket(p []byte) error {
	select {
	case w.out <- sent{slices.Clone(p), time.Now()}:
	case <-w.done:
	}
	return nil
}

func (w *wire) Close() error {
	close(w.done)
	return nil
}

type written struct {
	pkt []byte
	off Offload
}

// a wire that takes offloaded packets and records what was asked for them
type offloadWire struct {
	*wire
	asked chan written
}

func (w offloadWire) WriteOffload(parts [][]byte, o Offload) error {
	w.asked <- written{slices.Concat(parts...), o}
	return nil
}

// ones' complement sum, two bytes at a time
func refSum(acc uint32, b []byte) uint32 {
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		acc += w
		acc = acc>>16 + acc&0xffff
	}
	return acc
}

func refPseudo(src, dst netip.Addr, proto uint8, n int) uint32 {
	return refSum(refSum(refSum(0, src.AsSlice()), dst.AsSlice()), []byte{0, proto, byte(n >> 8), byte(n)})
}

// builds an ip packet around a transport payload
func ipPacket(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	var h []byte
	if src.Is4() {
		h = make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
		copy(h[12:], src.AsSlice())
		copy(h[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(h[10:], ^uint16(refSum(0, h)))
	} else {
		h = make([]byte, 40)
		h[0], h[6], h[7] = 0x60, proto, 64
		binary.BigEndian.PutUint16(h[4:], uint16(len(payload)))
		copy(h[8:], src.AsSlice())
		copy(h[24:], dst.AsSlice())
	}
	return append(h, payload...)
}

// sets the ecn field of a packet
func withECN(p []byte, ecn uint8) []byte {
	if p[0]>>4 == 6 {
		p[1] |= ecn << 4
		return p
	}
	p[1] |= ecn
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], ^uint16(refSum(0, p[:20])))
	return p
}

type ipHeader struct {
	src, dst netip.Addr
	proto    uint8
	payload  []byte
}

// reads an ip packet the stack wrote and checks its header
func parseIP(t *testing.T, p []byte) ipHeader {
	t.Helper()
	switch p[0] >> 4 {
	case 4:
		if refSum(0, p[:20]) != 0xffff || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
			t.Fatalf("bad ipv4 header %x", p[:20])
		}
		return ipHeader{netip.AddrFrom4([4]byte(p[12:])), netip.AddrFrom4([4]byte(p[16:])), p[9], p[20:]}
	case 6:
		if int(binary.BigEndian.Uint16(p[4:]))+40 != len(p) {
			t.Fatalf("bad ipv6 length")
		}
		return ipHeader{netip.AddrFrom16([16]byte(p[8:])), netip.AddrFrom16([16]byte(p[24:])), p[6], p[40:]}
	}
	t.Fatalf("not ip: %x", p)
	return ipHeader{}
}

// a tcp segment as the test sees it. sequence numbers are relative to the
// initial one of the side that owns them, so 1 is the first data byte
type seg struct {
	flags    uint8
	seq, ack uint32
	wnd      int // the window field, unscaled
	data     []byte
	sack     [][2]uint32
	ecn      uint8 // of the ip header

	// options; on a syn
	mss          int
	ws           int // -1 none
	sackOK       bool
	ts           bool
	tsVal, tsEcr uint32
}

// one connection from the peer's side
type peer struct {
	t        *testing.T
	s        *Stack
	w        *wire
	off      chan written // set with offload
	src, dst netip.AddrPort
	iss      uint32 // ours
	irs      uint32 // the stack's
	// what our syn offers; changed before the handshake
	mss, ws int
	sackOK  bool
	ts      bool
	ecn     bool
	tsVal   uint32
	lastTS  uint32        // latest tsval from the stack
	window  int           // bytes we advertise
	mark    time.Time     // the last packet in either direction
	rtt     time.Duration // of the handshake
}

type option func(*setupOpts)

type setupOpts struct {
	cfg      Config
	iss      uint32
	stackISS uint32
	offload  bool
}

func withConfig(f func(*Config)) option { return func(o *setupOpts) { f(&o.cfg) } }

// initial sequence numbers of the peer and of the stack
func withISS(peer, stack uint32) option {
	return func(o *setupOpts) { o.iss, o.stackISS = peer, stack }
}

func withOffload() option { return func(o *setupOpts) { o.offload = true } }

// runs f against a fresh stack inside a time bubble
func script(t *testing.T, f func(t *testing.T, p *peer), opts ...option) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		o := setupOpts{cfg: testConfig(), iss: 1000, stackISS: 5000}
		for _, opt := range opts {
			opt(&o)
		}
		w := &wire{in: make(chan []byte), out: make(chan sent, 1024), done: make(chan struct{})}
		var dev Device = w
		var asked chan written
		if o.offload {
			asked = make(chan written, 1024)
			dev = offloadWire{w, asked}
		}
		s, err := New(dev, o.cfg)
		if err != nil {
			t.Fatal(err)
		}
		s.isn = func() uint32 { return o.stackISS }
		s.secret = 0
		defer func() {
			s.Close()
			synctest.Wait()
		}()
		f(t, &peer{
			t: t, s: s, w: w, off: asked, src: peerAddr, dst: stackAddr,
			iss: o.iss, irs: o.stackISS,
			mss: 1460, ws: 7, sackOK: true, ts: true, tsVal: 100, window: 1 << 20,
		})
	})
}

// hands one raw packet to the stack and lets it settle
func (p *peer) inject(pkt []byte) {
	p.mark = time.Now()
	p.w.in <- pkt
	synctest.Wait()
}

func (p *peer) encode(g seg) []byte {
	var o []byte
	if g.flags&syn != 0 {
		if g.mss != 0 {
			o = append(o, 2, 4, byte(g.mss>>8), byte(g.mss))
		}
		if g.sackOK {
			o = append(o, 4, 2)
		}
		if g.ws >= 0 {
			o = append(o, 3, 3, byte(g.ws))
		}
	}
	if g.ts {
		o = append(o, 8, 10)
		o = binary.BigEndian.AppendUint32(o, g.tsVal)
		o = binary.BigEndian.AppendUint32(o, g.tsEcr)
	}
	if len(g.sack) > 0 {
		o = append(o, 5, byte(2+8*len(g.sack)))
		for _, b := range g.sack {
			o = binary.BigEndian.AppendUint32(o, p.irs+b[0])
			o = binary.BigEndian.AppendUint32(o, p.irs+b[1])
		}
	}
	for len(o)%4 != 0 {
		o = append(o, 1)
	}
	h := make([]byte, 20)
	binary.BigEndian.PutUint16(h, p.src.Port())
	binary.BigEndian.PutUint16(h[2:], p.dst.Port())
	binary.BigEndian.PutUint32(h[4:], p.iss+g.seq)
	if g.flags&ack != 0 {
		binary.BigEndian.PutUint32(h[8:], p.irs+g.ack)
	}
	h[12], h[13] = byte((20+len(o))/4)<<4, g.flags
	binary.BigEndian.PutUint16(h[14:], uint16(g.wnd))
	t := slices.Concat(h, o, g.data)
	binary.BigEndian.PutUint16(t[16:], ^uint16(refSum(refPseudo(p.src.Addr(), p.dst.Addr(), 6, len(t)), t)))
	return withECN(ipPacket(p.src.Addr(), p.dst.Addr(), 6, t), g.ecn)
}

func (p *peer) decode(t []byte) seg {
	g := seg{
		seq:   binary.BigEndian.Uint32(t[4:]) - p.irs,
		flags: t[13],
		wnd:   int(binary.BigEndian.Uint16(t[14:])),
		ws:    -1,
	}
	if g.flags&ack != 0 {
		g.ack = binary.BigEndian.Uint32(t[8:]) - p.iss
	}
	off := int(t[12]>>4) * 4
	g.data = t[off:]
	for o := t[20:off]; len(o) > 0; {
		switch o[0] {
		case 1:
			o = o[1:]
			continue
		case 2:
			g.mss = int(binary.BigEndian.Uint16(o[2:]))
		case 3:
			g.ws = int(o[2])
		case 4:
			g.sackOK = true
		case 5:
			for v := o[2:o[1]]; len(v) >= 8; v = v[8:] {
				g.sack = append(g.sack, [2]uint32{binary.BigEndian.Uint32(v) - p.iss, binary.BigEndian.Uint32(v[4:]) - p.iss})
			}
		case 8:
			g.ts, g.tsVal, g.tsEcr = true, binary.BigEndian.Uint32(o[2:]), binary.BigEndian.Uint32(o[6:])
		}
		o = o[o[1]:]
	}
	return g
}

// sends a segment. ack is set unless the flags say syn or rst alone; window
// and timestamps come from the peer
func (p *peer) send(g seg) {
	p.t.Helper()
	if g.flags&(syn|rst) == 0 {
		g.flags |= ack
	}
	if g.wnd == 0 && g.flags&rst == 0 {
		g.wnd = min(p.window>>max(p.ws, 0), 0xffff)
		if g.flags&syn != 0 {
			g.wnd = min(p.window, 0xffff)
		}
	}
	if g.wnd < 0 {
		g.wnd = 0 // a zero window is asked for with -1
	}
	if p.ts && !g.ts {
		p.tsVal++
		g.ts, g.tsVal, g.tsEcr = true, p.tsVal, p.lastTS
	}
	p.inject(p.encode(g))
}

// the next tcp segment the stack has written, checked; false when there is none
func (p *peer) poll() (seg, bool) {
	p.t.Helper()
	synctest.Wait()
	select {
	case w := <-p.w.out:
		p.mark = w.at
		h := parseIP(p.t, w.pkt)
		if h.proto != 6 || h.src != p.dst.Addr() || h.dst != p.src.Addr() {
			p.t.Fatalf("unexpected packet %v -> %v proto %d", h.src, h.dst, h.proto)
		}
		if refSum(refPseudo(h.src, h.dst, 6, len(h.payload)), h.payload) != 0xffff {
			p.t.Fatalf("bad tcp checksum")
		}
		g := p.decode(h.payload)
		if g.ecn = w.pkt[1] & 3; w.pkt[0]>>4 == 6 {
			g.ecn = w.pkt[1] >> 4 & 3
		}
		if g.ts {
			p.lastTS = g.tsVal
		}
		return g, true
	default:
		return seg{}, false
	}
}

func (p *peer) recv() seg {
	p.t.Helper()
	g, ok := p.poll()
	if !ok {
		p.t.Fatal("the stack sent nothing")
	}
	return g
}

func (p *peer) quiet() {
	p.t.Helper()
	if g, ok := p.poll(); ok {
		p.t.Fatalf("the stack should be silent, sent %s", g)
	}
}

// everything written so far
func (p *peer) all() []seg {
	p.t.Helper()
	var l []seg
	for {
		g, ok := p.poll()
		if !ok {
			return l
		}
		l = append(l, g)
		if len(l) > 100_000 {
			p.t.Fatal("the stack does not stop sending")
		}
	}
}

func (g seg) String() string {
	s := ""
	for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"} {
		if g.flags&(1<<i) != 0 {
			s += n + " "
		}
	}
	return fmtSeg(s, g)
}

// the next segment must have these flags, ignoring psh, and these numbers
func (p *peer) expect(flags uint8, sq, ak uint32, n int) seg {
	p.t.Helper()
	g := p.recv()
	p.is(g, flags, sq, ak, n)
	return g
}

// the next segment, which must be written d after the last packet in either
// direction
func (p *peer) after(d time.Duration) seg {
	p.t.Helper()
	const slack = 2 * time.Millisecond
	since := p.mark
	for {
		if g, ok := p.poll(); ok {
			if got := p.mark.Sub(since); got < d-slack || got > d+slack {
				p.t.Fatalf("%s came after %v, want %v", g, got, d)
			}
			return g
		}
		if time.Since(since) > d+slack {
			p.t.Fatalf("nothing came after %v", d)
		}
		time.Sleep(time.Millisecond)
	}
}

// the segment must have these flags, ignoring psh, and these numbers
func (p *peer) is(g seg, flags uint8, sq, ak uint32, n int) {
	p.t.Helper()
	if g.flags&^psh != flags || g.seq != sq || g.ack != ak || len(g.data) != n {
		p.t.Fatalf("got %s, want flags %#x seq %d ack %d len %d", g, flags, sq, ak, n)
	}
}

// opens a connection from the peer and returns the stack's end of it. both
// sides are at sequence 1 afterwards
func (p *peer) open() *TCPConn {
	p.t.Helper()
	req := make(chan *TCPRequest, 1)
	p.s.cfg.TCP = func(r *TCPRequest) { req <- r }
	flags, answer := uint8(syn), uint8(syn|ack)
	if p.ecn {
		flags, answer = syn|ece|cwr, syn|ack|ece
	}
	p.send(seg{flags: flags, mss: p.mss, ws: p.ws, sackOK: p.sackOK})
	r := <-req
	res := make(chan *TCPConn, 1)
	go func() {
		c, err := r.Accept()
		if err != nil {
			p.t.Error(err)
		}
		res <- c
	}()
	g := p.recv()
	if g.flags != answer || g.ack != 1 || g.ecn != 0 {
		p.t.Fatalf("got %s, want syn-ack", g)
	}
	time.Sleep(p.rtt)
	p.send(seg{seq: 1, ack: 1})
	c := <-res
	synctest.Wait()
	return c
}

// the relative form of an absolute sequence number on the stack's side
func (p *peer) abs(n uint32) uint32 { return n - p.irs }

// acks everything the stack sends until it has no more; peerSeq is our next
// sequence number. returns the payload
func (p *peer) drain(peerSeq uint32) []byte {
	p.t.Helper()
	next := uint32(0)
	var got []byte
	for {
		l := p.all()
		if len(l) == 0 {
			return got
		}
		for _, g := range l {
			if next == 0 {
				next = g.seq
			}
			if g.seq != next {
				p.t.Fatalf("got %s, want seq %d", g, next)
			}
			next += uint32(len(g.data))
			got = append(got, g.data...)
		}
		p.send(seg{seq: peerSeq, ack: next})
	}
}

// looks at a connection's insides: timers change them on their own goroutine
func locked(c *TCPConn, f func()) {
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

// writes without blocking the script
func write(c *TCPConn, n int) {
	go c.Write(random(n))
	synctest.Wait()
}

// reads what is there
func readAll(t *testing.T, c *TCPConn) []byte {
	t.Helper()
	b := make([]byte, 1<<21)
	c.SetReadDeadline(time.Now().Add(time.Nanosecond))
	var got []byte
	for {
		n, err := c.Read(b)
		got = append(got, b[:n]...)
		if len(got) > 64<<20 {
			t.Fatal("the stream does not end")
		}
		if err != nil {
			c.SetReadDeadline(time.Time{})
			return got
		}
	}
}
