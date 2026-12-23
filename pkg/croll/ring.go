package croll

// a byte queue that grows on demand up to max. data is addressed by offset from
// the head; the receiver also writes past the end for out-of-order segments
type ring struct {
	buf  []byte // length is a power of two or max
	head int
	n    int // queued bytes
	max  int
	gone uint64 // bytes ever consumed
}

const minRing = 4 << 10

func (r *ring) free() int { return r.max - r.n }

// makes offsets below need addressable, keeping everything already written
func (r *ring) reserve(need int) {
	if need <= len(r.buf) {
		return
	}
	size := max(len(r.buf), minRing)
	for size < need {
		size *= 2
	}
	buf := make([]byte, min(size, r.max))
	if len(r.buf) > 0 {
		k := copy(buf, r.buf[r.head:])
		copy(buf[k:], r.buf[:r.head])
	}
	r.buf, r.head = buf, 0
}

func (r *ring) index(off int) int {
	i := r.head + off
	if i >= len(r.buf) {
		i -= len(r.buf)
	}
	return i
}

// copies p to offset off; off+len(p) must not exceed max
func (r *ring) writeAt(off int, p []byte) {
	if len(p) == 0 {
		return
	}
	r.reserve(off + len(p))
	k := copy(r.buf[r.index(off):], p)
	copy(r.buf, p[k:])
}

// room for k more bytes past the end, as at most two slices of the buffer. they
// count once n has grown
func (r *ring) space(k int) (a, b []byte) {
	r.reserve(r.n + k)
	return r.view(r.n, k)
}

// copies queued data starting at off into p
func (r *ring) peek(off int, p []byte) int {
	if off >= r.n {
		return 0
	}
	p = p[:min(len(p), r.n-off)]
	k := copy(p, r.buf[r.index(off):])
	copy(p[k:], r.buf)
	return len(p)
}

// n bytes at off as at most two slices of the buffer itself
func (r *ring) view(off, n int) (a, b []byte) {
	i := r.index(off)
	if i+n <= len(r.buf) {
		return r.buf[i : i+n], nil
	}
	return r.buf[i:], r.buf[:n-(len(r.buf)-i)]
}

// drops k bytes from the head
func (r *ring) consume(k int) {
	r.n -= k
	r.gone += uint64(k)
	if len(r.buf) > 0 {
		r.head = r.index(k)
	}
}
