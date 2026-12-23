package croll

import (
	"net/netip"
	"slices"
	"time"
)

// an incoming ip packet. everything is copied out of b before it returns
func (s *Stack) input(b []byte) {
	switch {
	case len(b) >= ipv4Len && b[0]>>4 == 4:
		s.input4(b)
	case len(b) >= ipv6Len && b[0]>>4 == 6:
		s.input6(b)
	default:
		s.dropped.Add(1)
	}
}

func (s *Stack) input4(b []byte) {
	hl := int(b[0]&0xf) * 4
	total := int(be.Uint16(b[2:]))
	if hl < ipv4Len || total < hl || total > len(b) || !s.cfg.RxChecksumOffload && checksum(b[:hl], 0) != 0 {
		s.dropped.Add(1)
		return
	}
	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	if src.IsMulticast() || src.IsUnspecified() || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return
	}
	proto, payload, ce := b[9], b[hl:total], congested(b)
	if f := be.Uint16(b[6:]); f&0x3fff != 0 {
		k := fragKey{src, dst, uint32(be.Uint16(b[4:])), proto}
		if payload = s.frags.add(k, int(f&0x1fff)*8, f&0x2000 != 0, payload); payload == nil {
			if ce {
				s.frags.mark(k)
			}
			return
		}
		ce = ce || s.frags.ce
	}
	s.deliver(src, dst, proto, payload, b[:hl], ce)
}

func (s *Stack) input6(b []byte) {
	n := int(be.Uint16(b[4:]))
	if ipv6Len+n > len(b) {
		s.dropped.Add(1)
		return
	}
	src := netip.AddrFrom16([16]byte(b[8:24]))
	dst := netip.AddrFrom16([16]byte(b[24:40]))
	if src.IsMulticast() || src.IsUnspecified() {
		return
	}
	next, payload, ce := b[6], b[ipv6Len:ipv6Len+n], congested(b)
	for {
		switch next {
		case 0, 43, 60: // hop by hop, routing, destination options
			if len(payload) < 8 || len(payload) < (int(payload[1])+1)*8 {
				s.dropped.Add(1)
				return
			}
			next, payload = payload[0], payload[(int(payload[1])+1)*8:]
		case 44: // fragment
			if len(payload) < 8 {
				s.dropped.Add(1)
				return
			}
			inner, f := payload[0], be.Uint16(payload[2:])
			k := fragKey{src, dst, be.Uint32(payload[4:]), inner}
			next, payload = inner, payload[8:]
			if f&0xfff9 != 0 {
				if payload = s.frags.add(k, int(f&0xfff8), f&1 != 0, payload); payload == nil {
					if ce {
						s.frags.mark(k)
					}
					return
				}
				ce = ce || s.frags.ce
			}
		default:
			s.deliver(src, dst, next, payload, b[:ipv6Len], ce)
			return
		}
	}
}

func (s *Stack) deliver(src, dst netip.Addr, proto uint8, p, header []byte, ce bool) {
	switch {
	case proto == protoTCP:
		if len(p) < tcpLen || dst.IsMulticast() {
			return
		}
		if !s.cfg.RxChecksumOffload && checksum(p, pseudo(src, dst, proto, len(p))) != 0 {
			s.dropped.Add(1)
			return
		}
		s.inputTCP(Flow{netip.AddrPortFrom(src, be.Uint16(p)), netip.AddrPortFrom(dst, be.Uint16(p[2:]))}, p, ce)
	case proto == protoUDP:
		if len(p) < udpLen {
			return
		}
		n := int(be.Uint16(p[4:]))
		if n < udpLen || n > len(p) {
			s.dropped.Add(1)
			return
		}
		p = p[:n]
		// a zero checksum means none, over ipv4 only
		if !s.cfg.RxChecksumOffload && !(src.Is4() && be.Uint16(p[6:]) == 0) && checksum(p, pseudo(src, dst, proto, n)) != 0 {
			s.dropped.Add(1)
			return
		}
		s.inputUDP(Flow{netip.AddrPortFrom(src, be.Uint16(p)), netip.AddrPortFrom(dst, be.Uint16(p[2:]))}, p[udpLen:], header)
	case proto == protoICMP && src.Is4():
		if len(p) >= 8 && p[0] == 3 && p[1] == 4 && checksum(p, 0) == 0 {
			s.tooBig(p, false)
			return
		}
		s.echo(src, dst, proto, p, 8, 0)
	case proto == protoICMPv6 && src.Is6():
		if len(p) >= 8 && p[0] == 2 && checksum(p, pseudo(src, dst, proto, len(p))) == 0 {
			s.tooBig(p, true)
			return
		}
		s.echo(src, dst, proto, p, 128, 129)
	}
}

// answers a ping to any address
func (s *Stack) echo(src, dst netip.Addr, proto uint8, p []byte, request, reply uint8) {
	if len(p) < 8 || p[0] != request || p[1] != 0 || dst.IsMulticast() {
		return
	}
	var acc uint64
	if proto == protoICMPv6 {
		acc = pseudo(dst, src, proto, len(p))
	}
	out := make([]byte, ipHeaderLen(src)+len(p))
	n := putIP(out, dst, src, proto, len(p))
	m := out[n:]
	copy(m, p)
	m[0], m[2], m[3] = reply, 0, 0
	be.PutUint16(m[2:], checksum(m, acc))
	if len(out) <= int(s.cfg.MTU) {
		s.control(out)
	}
}

// ip reassembly, rfc 815

const (
	maxReassembling = 64
	fragTimeout     = 30 * time.Second
)

type fragKey struct {
	src, dst netip.Addr
	id       uint32
	proto    uint8
}

type fragments struct {
	data  []byte
	have  spans
	total int  // 0 until the last fragment is seen
	ce    bool // one of them met congestion
	since time.Time
}

type reassembly struct {
	m  map[fragKey]*fragments
	ce bool // a fragment before the last one of the datagram just completed was marked
}

// takes one fragment and returns the whole payload once there is no hole. an
// overlap throws the datagram away, rfc 5722
func (r *reassembly) add(k fragKey, off int, more bool, p []byte) []byte {
	end := off + len(p)
	if len(p) == 0 || end > 0xffff || more && len(p)%8 != 0 {
		return nil
	}
	f := r.m[k]
	if f == nil {
		if r.m == nil {
			r.m = make(map[fragKey]*fragments)
		}
		r.evict()
		f = &fragments{since: time.Now()}
		r.m[k] = f
	}
	overlaps := slices.ContainsFunc(f.have, func(s span) bool { return int(s.start) < end && off < int(s.end) })
	if overlaps || f.total != 0 && end > f.total || !more && len(f.have) > 0 && end < int(f.have[len(f.have)-1].end) {
		delete(r.m, k)
		return nil
	}
	if !f.have.add(span{seq(off), seq(end)}) {
		delete(r.m, k)
		return nil
	}
	if end > len(f.data) {
		f.data = slices.Grow(f.data, end-len(f.data))[:end]
	}
	copy(f.data[off:], p)
	if !more {
		f.total = end
	}
	if f.total == 0 || len(f.have) != 1 || f.have[0].start != 0 || int(f.have[0].end) != f.total {
		return nil
	}
	delete(r.m, k)
	r.ce = f.ce
	return f.data
}

// notes that a fragment of k met congestion; that marks the whole datagram, rfc
// 3168 5.3
func (r *reassembly) mark(k fragKey) {
	if f := r.m[k]; f != nil {
		f.ce = true
	}
}

// drops stale datagrams, and the oldest when there are too many
func (r *reassembly) evict() {
	var oldest fragKey
	var since time.Time
	for k, f := range r.m {
		if time.Since(f.since) > fragTimeout {
			delete(r.m, k)
		} else if since.IsZero() || f.since.Before(since) {
			oldest, since = k, f.since
		}
	}
	if len(r.m) >= maxReassembling {
		delete(r.m, oldest)
	}
}
