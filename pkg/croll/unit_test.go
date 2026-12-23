package croll

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"
)

// rfc 1071, two bytes at a time
func slowSum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		w := uint32(b[i]) << 8
		if i+1 < len(b) {
			w |= uint32(b[i+1])
		}
		s += w
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

func TestChecksum(t *testing.T) {
	b := random(4096)
	for n := range 300 {
		for off := range 8 {
			p := b[off : off+n]
			if got, want := fold(sum(p, 0)), slowSum(p); got != want {
				t.Fatalf("len %d: %04x, want %04x", n, got, want)
			}
		}
	}
	ff := bytes.Repeat([]byte{0xff}, 65535)
	if got, want := fold(sum(ff, 0)), slowSum(ff); got != want {
		t.Fatalf("all ones: %04x, want %04x", got, want)
	}
}

func TestSpans(t *testing.T) {
	const base = seq(0xffffff00) // across the wrap
	for range 2000 {
		var l spans
		var have [600]bool
		for range rand.IntN(20) {
			a := rand.IntN(590)
			b := a + 1 + rand.IntN(10)
			l.add(span{base + seq(a), base + seq(b)})
			for i := a; i < b; i++ {
				have[i] = true
			}
		}
		cut := rand.IntN(600)
		l.trim(base + seq(cut))
		var got [600]bool
		for i, s := range l {
			if i > 0 && !l[i-1].end.lt(s.start) || !s.start.lt(s.end) {
				t.Fatalf("unordered %v", l)
			}
			for q := s.start; q != s.end; q++ {
				got[q-base] = true
			}
		}
		for i := range cut {
			have[i] = false
		}
		if got != have {
			t.Fatalf("wrong cover %v", l)
		}
	}
}

func TestRing(t *testing.T) {
	r := ring{max: 20000}
	var want []byte
	for range 5000 {
		if rand.IntN(2) == 0 {
			p := random(rand.IntN(3000))
			want = append(want, p[:r.write(p)]...)
		} else {
			k := rand.IntN(r.n + 1)
			got := make([]byte, k)
			r.peek(0, got)
			if !bytes.Equal(got, want[:k]) {
				t.Fatal("wrong data")
			}
			r.consume(k)
			want = slices.Delete(want, 0, k)
		}
		if r.n != len(want) {
			t.Fatalf("length %d, want %d", r.n, len(want))
		}
	}
}

func TestReassembly(t *testing.T) {
	var r reassembly
	data := random(8800)
	k := fragKey{id: 1}
	for _, off := range []int{2960, 0, 7400, 1480, 4440, 5920} {
		end := min(off+1480, len(data))
		got := r.add(k, off, end < len(data), data[off:end])
		if off == 5920 {
			if !bytes.Equal(got, data) {
				t.Fatalf("got %d bytes", len(got))
			}
		} else if got != nil {
			t.Fatalf("complete too early at %d", off)
		}
	}
	r.add(k, 0, true, data[:16])
	if r.add(k, 8, true, data[:16]); len(r.m) != 0 {
		t.Fatal("overlap kept")
	}
	for id := range 1000 {
		r.add(fragKey{id: uint32(id)}, 0, true, data[:8])
	}
	if len(r.m) > maxReassembling {
		t.Fatalf("%d datagrams held", len(r.m))
	}
}

// packets from the device are untrusted: nothing may panic
func FuzzInput(f *testing.F) {
	dev, peer := newPipe(chaos{})
	cfg := testConfig()
	cfg.RxChecksumOffload = true
	cfg.TCP = func(r *TCPRequest) {
		if c, err := r.Accept(); err == nil {
			c.Close()
		}
	}
	cfg.UDP = func(c *UDPConn) { c.Close() }
	s, err := New(dev, cfg)
	if err != nil {
		f.Fatal(err)
	}
	_ = peer
	syn := make([]byte, 40)
	putTCP(syn[20:], 1000, 80, 1, 0, 20, flagSYN, 65535)
	putIP(syn, from4.Addr(), to4.Addr(), protoTCP, 20)
	ack := slices.Clone(syn)
	ack[33] = flagACK
	f.Add(syn, ack)
	f.Add(syn, syn)
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if len(a) > 65535 || len(b) > 65535 {
			return
		}
		// the reader goroutine is idle, so calling input here is safe
		s.input(a)
		s.input(b)
	})
}

// appends as much of p as fits, the way Write does
func (r *ring) write(p []byte) int {
	n := min(len(p), r.free())
	if n == 0 {
		return 0
	}
	a, b := r.space(n)
	copy(b, p[copy(a, p[:n]):n])
	r.n += n
	return n
}
