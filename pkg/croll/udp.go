package croll

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

// datagrams waiting to be read; more are dropped, as udp does
const udpQueue = 256

// UDPConn is one udp flow with a fixed source and destination. it is a
// net.Conn where one Read is one datagram, and it stays until Close
type UDPConn struct {
	s    *Stack
	key  Flow
	q    chan []byte
	done chan struct{}
	once sync.Once
	rdl  deadline
	wdl  deadline
}

func (s *Stack) inputUDP(key Flow, p, header []byte) {
	s.mu.RLock()
	c := s.udp[key]
	s.mu.RUnlock()
	if c == nil {
		if s.cfg.UDP == nil {
			s.unreachable(key, p, header)
			return
		}
		c = &UDPConn{s: s, key: key, q: make(chan []byte, udpQueue), done: make(chan struct{})}
		c.q <- slices.Clone(p)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.udp[key] = c
		s.mu.Unlock()
		go s.cfg.UDP(c)
		return
	}
	if len(c.q) < cap(c.q) {
		c.q <- slices.Clone(p) // the reader is the only sender
	}
}

// icmp port unreachable, quoting the start of the datagram
func (s *Stack) unreachable(key Flow, p, header []byte) {
	src, dst := key.Src.Addr(), key.Dst.Addr()
	if dst.IsMulticast() {
		return
	}
	var udp [udpLen]byte
	be.PutUint16(udp[:], key.Src.Port())
	be.PutUint16(udp[2:], key.Dst.Port())
	be.PutUint16(udp[4:], uint16(udpLen+len(p)))
	quote := slices.Concat(header, udp[:], p[:min(len(p), 512)])
	proto, typ, code := uint8(protoICMP), uint8(3), uint8(3)
	if src.Is6() {
		proto, typ, code = protoICMPv6, 1, 4
	}
	n := 8 + len(quote)
	out := make([]byte, ipHeaderLen(src)+n)
	m := out[putIP(out, dst, src, proto, n):]
	m[0], m[1] = typ, code
	copy(m[8:], quote)
	var acc uint64
	if src.Is6() {
		acc = pseudo(dst, src, proto, n)
	}
	be.PutUint16(m[2:], checksum(m, acc))
	s.control(out)
}

func (c *UDPConn) Flow() Flow { return c.key }

func (c *UDPConn) Read(p []byte) (int, error) {
	switch {
	case closed(c.done):
		return 0, c.opError("read", net.ErrClosed)
	case c.rdl.expired():
		return 0, c.opError("read", os.ErrDeadlineExceeded)
	}
	select {
	case d := <-c.q:
		return copy(p, d), nil
	case <-c.done:
		return 0, c.opError("read", net.ErrClosed)
	case <-c.rdl.wait():
		return 0, c.opError("read", os.ErrDeadlineExceeded)
	}
}

var udpBuffers = sync.Pool{New: func() any { return new([1<<16 + ipv6Len]byte) }}

// sends one datagram back to the peer, from the address it sent to.
// fragmented when it does not fit the mtu of the device or of the path
func (c *UDPConn) Write(p []byte) (int, error) {
	switch {
	case closed(c.done):
		return 0, c.opError("write", net.ErrClosed)
	case c.wdl.expired():
		return 0, c.opError("write", os.ErrDeadlineExceeded)
	}
	src, dst := c.key.Dst, c.key.Src
	ipl := ipHeaderLen(src.Addr())
	l := udpLen + len(p)
	if l > 0xffff-ipv4Len || src.Addr().Is6() && l > 0xffff {
		return 0, c.opError("write", syscall.EMSGSIZE)
	}
	buf := udpBuffers.Get().(*[1<<16 + ipv6Len]byte)
	defer udpBuffers.Put(buf)
	u := buf[ipl : ipl+l]
	be.PutUint16(u, src.Port())
	be.PutUint16(u[2:], dst.Port())
	be.PutUint16(u[4:], uint16(l))
	be.PutUint16(u[6:], 0)
	copy(u[udpLen:], p)
	acc := pseudo(src.Addr(), dst.Addr(), protoUDP, l)

	s := c.s
	mtu := s.mtuTo(dst.Addr())
	fits := ipl+l <= mtu
	offload := fits && s.off != nil
	if offload {
		be.PutUint16(u[6:], fold(acc))
	} else {
		sum := checksum(u, acc)
		if sum == 0 {
			sum = 0xffff
		}
		be.PutUint16(u[6:], sum)
	}
	var err error
	s.txMu.Lock()
	defer s.txMu.Unlock()
	switch {
	case offload:
		putIP(buf[:], src.Addr(), dst.Addr(), protoUDP, l)
		parts := [1][]byte{buf[:ipl+l]}
		err = s.off.WriteOffload(parts[:], Offload{
			Headers:    uint16(ipl + udpLen),
			CsumStart:  uint16(ipl),
			CsumOffset: 6,
			IPv6:       ipl == ipv6Len,
		})
	case fits:
		putIP(buf[:], src.Addr(), dst.Addr(), protoUDP, l)
		err = s.dev.WritePacket(buf[:ipl+l])
	default:
		err = s.fragment(src.Addr(), dst.Addr(), protoUDP, u, mtu)
	}
	if err != nil {
		return 0, c.opError("write", err)
	}
	return len(p), nil
}

// sends p as ip fragments; txMu is held
func (s *Stack) fragment(src, dst netip.Addr, proto uint8, p []byte, mtu int) error {
	id := rand.Uint32()
	hdr := ipv4Len
	if src.Is6() {
		hdr = ipv6Len + 8
	}
	size := (mtu - hdr) &^ 7
	out := make([]byte, hdr+size)
	for off := 0; off < len(p); off += size {
		part := p[off:min(off+size, len(p))]
		more := off+len(part) < len(p)
		if src.Is4() {
			putIP(out, src, dst, proto, len(part))
			be.PutUint16(out[4:], uint16(id))
			f := uint16(off / 8)
			if more {
				f |= 0x2000
			}
			be.PutUint16(out[6:], f)
			out[10], out[11] = 0, 0
			be.PutUint16(out[10:], checksum(out[:ipv4Len], 0))
		} else {
			putIP(out, src, dst, 44, 8+len(part))
			f := uint16(off)
			if more {
				f |= 1
			}
			out[ipv6Len], out[ipv6Len+1] = proto, 0
			be.PutUint16(out[ipv6Len+2:], f)
			be.PutUint32(out[ipv6Len+4:], id)
		}
		copy(out[hdr:], part)
		if err := s.dev.WritePacket(out[:hdr+len(part)]); err != nil {
			return err
		}
	}
	return nil
}

func (c *UDPConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.s.mu.Lock()
		if c.s.udp[c.key] == c {
			delete(c.s.udp, c.key)
		}
		c.s.mu.Unlock()
	})
	return nil
}

func (c *UDPConn) opError(op string, err error) error {
	return &net.OpError{Op: op, Net: "udp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

func (c *UDPConn) LocalAddr() net.Addr  { return net.UDPAddrFromAddrPort(c.key.Dst) }
func (c *UDPConn) RemoteAddr() net.Addr { return net.UDPAddrFromAddrPort(c.key.Src) }

func (c *UDPConn) SetDeadline(t time.Time) error {
	c.rdl.set(t)
	c.wdl.set(t)
	return nil
}

func (c *UDPConn) SetReadDeadline(t time.Time) error {
	c.rdl.set(t)
	return nil
}

func (c *UDPConn) SetWriteDeadline(t time.Time) error {
	c.wdl.set(t)
	return nil
}
