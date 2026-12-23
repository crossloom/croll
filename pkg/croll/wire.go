package croll

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	ipv4Len = 20
	ipv6Len = 40
	tcpLen  = 20
	udpLen  = 8

	hopLimit = 64
)

const (
	flagFIN = 1 << iota
	flagSYN
	flagRST
	flagPSH
	flagACK
	flagURG
	flagECE
	flagCWR
)

// the ecn field of an ip header, rfc 3168
const (
	ecnECT0 = 2
	ecnCE   = 3
)

var be = binary.BigEndian

// ones' complement sum of b added to acc, not folded
func sum(b []byte, acc uint64) uint64 {
	var c uint64
	for len(b) >= 64 {
		acc, c = bits.Add64(acc, be.Uint64(b), 0)
		acc, c = bits.Add64(acc, be.Uint64(b[8:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[16:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[24:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[32:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[40:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[48:]), c)
		acc, c = bits.Add64(acc, be.Uint64(b[56:]), c)
		acc += c
		b = b[64:]
	}
	for len(b) >= 8 {
		acc, c = bits.Add64(acc, be.Uint64(b), 0)
		acc += c
		b = b[8:]
	}
	var tail uint64
	if len(b) >= 4 {
		tail = uint64(be.Uint32(b)) << 32
		b = b[4:]
		if len(b) >= 2 {
			tail |= uint64(be.Uint16(b)) << 16
			b = b[2:]
		}
		if len(b) == 1 {
			tail |= uint64(b[0]) << 8
		}
	} else {
		if len(b) >= 2 {
			tail = uint64(be.Uint16(b)) << 48
			b = b[2:]
			if len(b) == 1 {
				tail |= uint64(b[0]) << 40
			}
		} else if len(b) == 1 {
			tail = uint64(b[0]) << 56
		}
	}
	acc, c = bits.Add64(acc, tail, 0)
	return acc + c
}

func fold(acc uint64) uint16 {
	acc = acc>>32 + acc&0xffffffff
	acc = acc>>32 + acc&0xffffffff
	acc = acc>>16 + acc&0xffff
	acc = acc>>16 + acc&0xffff
	return uint16(acc)
}

func checksum(b []byte, acc uint64) uint16 { return ^fold(sum(b, acc)) }

// sum of the pseudo header for a transport segment of length n
func pseudo(src, dst netip.Addr, proto uint8, n int) uint64 {
	var acc uint64
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		acc = uint64(be.Uint32(s[:])) + uint64(be.Uint32(d[:]))
	} else {
		s, d := src.As16(), dst.As16()
		acc = sum(d[:], sum(s[:], 0))
		acc = uint64(fold(acc))
	}
	return acc + uint64(proto) + uint64(n)
}

func ipHeaderLen(a netip.Addr) int {
	if a.Is4() {
		return ipv4Len
	}
	return ipv6Len
}

// writes an ip header for n bytes of payload and returns its length
func putIP(b []byte, src, dst netip.Addr, proto uint8, n int) int {
	if src.Is4() {
		b[0], b[1] = 0x45, 0
		be.PutUint16(b[2:], uint16(ipv4Len+n))
		be.PutUint32(b[4:], 0x4000) // id 0, don't fragment
		b[8], b[9] = hopLimit, proto
		b[10], b[11] = 0, 0
		s, d := src.As4(), dst.As4()
		copy(b[12:], s[:])
		copy(b[16:], d[:])
		be.PutUint16(b[10:], checksum(b[:ipv4Len], 0))
		return ipv4Len
	}
	be.PutUint32(b, 6<<28)
	be.PutUint16(b[4:], uint16(n))
	b[6], b[7] = proto, hopLimit
	s, d := src.As16(), dst.As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	return ipv6Len
}

// marks a finished ip header as ecn-capable
func putECT(b []byte) {
	if b[0]>>4 == 6 {
		b[1] |= ecnECT0 << 4
		return
	}
	b[1] |= ecnECT0
	c := uint32(^be.Uint16(b[10:])) + ecnECT0
	be.PutUint16(b[10:], ^uint16(c+c>>16))
}

// whether a router has marked this packet instead of dropping it
func congested(header []byte) bool {
	if header[0]>>4 == 6 {
		return header[1]>>4&3 == ecnCE
	}
	return header[1]&3 == ecnCE
}

// sequence number arithmetic, rfc 9293 3.4
type seq uint32

func (a seq) lt(b seq) bool { return int32(a-b) < 0 }
func (a seq) le(b seq) bool { return int32(a-b) <= 0 }
func (a seq) gt(b seq) bool { return int32(a-b) > 0 }
func (a seq) ge(b seq) bool { return int32(a-b) >= 0 }

func seqMax(a, b seq) seq {
	if a.gt(b) {
		return a
	}
	return b
}

// a parsed tcp segment; data points into the packet
type segment struct {
	seq, ack seq
	flags    uint8
	wnd      uint16
	data     []byte
	ce       bool // congestion was met on the way, from the ip header

	mss          uint16 // 0 when absent
	wscale       int8   // -1 when absent
	sackOK       bool
	hasTS        bool
	tsVal, tsEcr uint32
	sack         [4]span
	nsack        int
}

func (g *segment) parse(b []byte) bool {
	if len(b) < tcpLen {
		return false
	}
	off := int(b[12]>>4) * 4
	if off < tcpLen || off > len(b) {
		return false
	}
	*g = segment{
		seq:    seq(be.Uint32(b[4:])),
		ack:    seq(be.Uint32(b[8:])),
		flags:  b[13],
		wnd:    be.Uint16(b[14:]),
		data:   b[off:],
		wscale: -1,
	}
	o := b[tcpLen:off]
	for len(o) > 0 {
		switch o[0] {
		case 0:
			return true
		case 1:
			o = o[1:]
			continue
		}
		if len(o) < 2 || o[1] < 2 || int(o[1]) > len(o) {
			return true // ignore what is left of broken options
		}
		v := o[2:o[1]]
		switch {
		case o[0] == 2 && len(v) == 2:
			g.mss = be.Uint16(v)
		case o[0] == 3 && len(v) == 1:
			g.wscale = int8(min(v[0], 14))
		case o[0] == 4 && len(v) == 0:
			g.sackOK = true
		case o[0] == 5 && len(v)%8 == 0:
			for ; len(v) >= 8 && g.nsack < len(g.sack); v = v[8:] {
				g.sack[g.nsack] = span{seq(be.Uint32(v)), seq(be.Uint32(v[4:]))}
				g.nsack++
			}
		case o[0] == 8 && len(v) == 8:
			g.hasTS, g.tsVal, g.tsEcr = true, be.Uint32(v), be.Uint32(v[4:])
		}
		o = o[o[1]:]
	}
	return true
}
