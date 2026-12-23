package croll

import "time"

// the largest packet handed to a device with offload
const maxPacket = 1<<16 - 1

// builds the next segment of this connection into buf. 0 means there is
// nothing to send, an offload without headers a finished packet
func (c *TCPConn) output(buf []byte, parts *[3][]byte) (int, Offload) {
	*parts = [3][]byte{}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.state {
	case stateClosed, statePending:
		return 0, Offload{}
	case stateSynSent, stateSynRcvd:
		if !c.needSyn {
			return 0, Offload{}
		}
		return c.outputSyn(buf)
	}
	now := c.s.now()
	sq, length, fin, ok := seq(0), 0, false, false
	probe := c.sendTail
	// an ack reporting a hole goes on its own: data segments carry no sack
	if !(c.ackNow && len(c.ooo) > 0) && c.state != stateTimeWait {
		sq, length, fin, ok = c.nextData()
	}
	var flags uint8 = flagACK
	switch {
	case ok:
	case c.sendProbe:
		sq = c.sndUna - 1
	case c.ackNow:
		sq = c.ackSeq()
	default:
		return 0, Offload{}
	}
	c.sendProbe = false
	if fin {
		flags |= flagFIN
	}
	if length > 0 && sq+seq(length) == c.sndUna+seq(c.snd.n) {
		flags |= flagPSH
	}
	if c.echo {
		flags |= flagECE
	}
	// rfc 3168 6.1.4 to 6.1.6: only new data is marked as ecn-capable
	fresh := c.ecn && length > 0 && sq.ge(c.sndMax)
	if fresh && c.cwrDue {
		flags |= flagCWR
		c.cwrDue = false
	}
	n, off := c.build(buf, parts, flags, sq, length, now)
	if fresh {
		putECT(buf)
	}
	if ok {
		if probe {
			c.rtoAt = 0 // the timer starts over from a probe, rfc 8985 7.3
		}
		c.sent(sq, length, fin, now)
	}
	// more may be waiting; the queue gives other connections their turn
	c.s.push(c)
	c.arm()
	return n, off
}

// the sequence number of a segment without data. sndNxt will not do: a timeout
// moves it back, and the peer ignores the ack in a segment older than what it
// has. a number past a window that was taken back is ignored too
func (c *TCPConn) ackSeq() seq {
	if end := c.sndUna + seq(c.sndWnd); end.lt(c.sndMax) {
		return end
	}
	return c.sndMax
}

// bytes of holes not yet sent again
func (c *TCPConn) lost() int {
	n, p := 0, c.rtxNxt
	for _, s := range c.sacked {
		if s.end.le(p) {
			continue
		}
		if s.start.gt(p) {
			n += int(s.start - p)
		}
		p = s.end
	}
	return n
}

// bytes believed to be in the network, rfc 6675
func (c *TCPConn) pipe() int {
	n := int(c.sndNxt - c.sndUna)
	switch {
	case c.sackOK:
		n -= c.sacked.size()
		if c.recovering {
			n -= c.lost()
		}
	case c.recovering:
		n -= c.dupAcks * c.mss
	}
	return max(n, 0)
}

// the longest payload of one packet
func (c *TCPConn) maxSegment() int {
	// cwr belongs on one segment, not on each that the system cuts
	if c.s.off == nil || c.cwrDue {
		return c.mss
	}
	return max((maxPacket-ipv6Len-tcpLen-40)/c.mss*c.mss, c.mss)
}

// picks what to send next: a hole during recovery, then new data, then the fin
func (c *TCPConn) nextData() (sq seq, length int, fin, ok bool) {
	if c.persistAt != 0 {
		return
	}
	dataEnd := c.sndUna + seq(c.snd.n)
	if c.finAcked {
		return
	}
	if c.sendTail {
		c.sendTail = false
		return c.tailSegment(dataEnd)
	}
	if c.recovering {
		p := c.rtxNxt
		s, held := c.sacked.next(p)
		if held && s.start.le(p) {
			p = s.end
			s, held = c.sacked.next(p)
		}
		// without a sacked span above it, only the first segment is
		// known to be missing
		end, hole := p+seq(c.mss), c.rtxNxt == c.sndUna
		if held {
			end, hole = s.start, true
		}
		if hole && end.gt(p) && (c.rtxNxt == c.sndUna || c.pipe() < c.cc.cwnd) {
			if end.gt(c.sndMax) {
				end = c.sndMax
			}
			length = min(int(end-p), c.maxSegment(), max(int(dataEnd-p), 0))
			fin = c.finQueued && p+seq(length) == dataEnd && end.gt(dataEnd)
			if length > 0 || fin {
				return p, length, fin, true
			}
		}
	}

	sq = c.sndNxt
	if !c.recovering && sq.lt(c.sndMax) {
		if s, held := c.sacked.next(sq); held && s.start.le(sq) {
			sq = s.end
			c.sndNxt = sq
		}
	}
	avail := int(int32(dataEnd - sq))
	if avail < 0 || avail == 0 && !c.finQueued {
		return sq, 0, false, false
	}
	pipe := c.pipe()
	allow := c.cc.cwnd - pipe
	window := int(int32(c.sndUna + seq(c.sndWnd) - sq))
	if c.sndWnd == 0 && c.sndMax == c.sndUna {
		c.persistAt = c.s.now() + c.rto
		c.arm()
		return sq, 0, false, false
	}
	if allow <= 0 || window < 0 {
		return sq, 0, false, false
	}
	length = min(avail, window, allow, c.maxSegment())
	if s, held := c.sacked.next(sq); held && s.start.gt(sq) {
		length = min(length, int(s.start-sq))
	}
	// no tiny segments while the window is the limit
	if length < c.mss && length < avail && pipe > 0 {
		return sq, 0, false, false
	}
	if length > c.mss && length < avail {
		length -= length % c.mss
	}
	fin = c.finQueued && length == avail && window > length
	return sq, length, fin, length > 0 || fin
}

// the tail loss probe: new data if there is some, else the last segment again,
// so the peer's answer shows what is missing
func (c *TCPConn) tailSegment(dataEnd seq) (seq, int, bool, bool) {
	sq := c.sndNxt
	if n := int(int32(dataEnd - sq)); n > 0 && int(int32(c.sndUna+seq(c.sndWnd)-sq)) > 0 {
		n = min(n, c.mss, int(c.sndUna+seq(c.sndWnd)-sq))
		return sq, n, false, true
	}
	end := c.sndMax
	fin := false
	if c.finQueued && end == dataEnd+1 {
		end, fin = dataEnd, true
	}
	n := min(c.mss, int(end-c.sndUna))
	return end - seq(n), n, fin, n > 0 || fin
}

// accounts for a sent segment and starts the timers
func (c *TCPConn) sent(sq seq, length int, fin bool, now int64) {
	end := sq + seq(length)
	if fin {
		end++
	}
	if sq.lt(c.sndMax) {
		c.s.retransmits.Add(1)
		c.rttAt = 0
	} else if c.rttAt == 0 {
		c.rttAt, c.rttSeq = now, end
	}
	if c.recovering && sq == c.sndUna {
		c.rtxAt = now
	}
	if c.recovering && sq.lt(c.sndMax) {
		c.rtxNxt = seqMax(c.rtxNxt, end)
	}
	// a hole resent below sndNxt leaves it where it is
	c.sndNxt = seqMax(c.sndNxt, end)
	c.sndMax = seqMax(c.sndMax, end)
	if c.rtoAt == 0 {
		c.rtoAt = now + c.rto
	}
	if !c.recovering {
		c.armTail(now)
	}
}

// rfc 8985 7: probe the tail after two round trips rather than wait for the
// retransmission timer
func (c *TCPConn) armTail(now int64) {
	if !c.sackOK || c.tailProbed || c.srtt == 0 || c.recovering {
		return
	}
	d := max(2*c.srtt, int64(10*time.Millisecond))
	if int(c.sndMax-c.sndUna) <= c.mss {
		d += delayedAck // a single segment may sit in the peer's delayed ack
	}
	if d < c.rto {
		c.tailAt = now + d
	}
}

func (c *TCPConn) tsNow(now int64) uint32 { return uint32(now/int64(time.Millisecond)) + c.s.secret }

func (c *TCPConn) outputSyn(buf []byte) (int, Offload) {
	c.needSyn = false
	now := c.s.now()
	var flags uint8 = flagSYN
	answer := c.state == stateSynRcvd
	if answer {
		flags |= flagACK
		if c.ecn {
			flags |= flagECE
		}
	} else if c.retries == 0 {
		// a syn that got no answer is repeated without, in case
		// something on the way dislikes it
		flags |= flagECE | flagCWR
	}
	src, dst := c.key.Dst, c.key.Src
	ipl := ipHeaderLen(src.Addr())
	t := buf[ipl:]
	o := t[tcpLen:]
	mss := int(c.s.cfg.MTU) - ipl - tcpLen
	o[0], o[1] = 2, 4
	be.PutUint16(o[2:], uint16(min(mss, 0xffff)))
	n := 4
	if !answer || c.sackOK {
		o[n], o[n+1], o[n+2], o[n+3] = 1, 1, 4, 2
		n += 4
	}
	if !answer || c.wsOK {
		shift := c.rcvScale
		if !answer {
			for c.rcv.max>>shift > 0xffff {
				shift++
			}
		}
		o[n], o[n+1], o[n+2], o[n+3] = 1, 3, 3, shift
		n += 4
	}
	if !answer || c.ts {
		o[n], o[n+1], o[n+2], o[n+3] = 1, 1, 8, 10
		be.PutUint32(o[n+4:], c.tsNow(now))
		be.PutUint32(o[n+8:], c.tsRecent)
		n += 12
	}
	wnd := min(c.rcv.max, 0xffff)
	ack := seq(0)
	if answer {
		ack = c.rcvNxt
		c.rcvAdv = ack + seq(wnd)
		c.lastAckSent = ack
	}
	l := tcpLen + n
	putTCP(t, src.Port(), dst.Port(), c.iss, ack, l, flags, uint16(wnd))
	putIP(buf, src.Addr(), dst.Addr(), protoTCP, l)
	be.PutUint16(t[16:], checksum(t[:l], pseudo(src.Addr(), dst.Addr(), protoTCP, l)))
	if c.sndNxt == c.iss {
		c.sndNxt = c.iss + 1
	}
	if c.sndMax == c.iss {
		c.sndMax = c.iss + 1
		c.rttAt, c.rttSeq = now, c.iss+1
	} else {
		c.rttAt = 0
		c.s.retransmits.Add(1)
	}
	if c.rtoAt == 0 {
		c.rtoAt = now + c.rto
	}
	c.arm()
	return ipl + l, Offload{}
}

func putTCP(b []byte, src, dst uint16, sq, ack seq, hdr int, flags uint8, wnd uint16) {
	be.PutUint16(b, src)
	be.PutUint16(b[2:], dst)
	be.PutUint32(b[4:], uint32(sq))
	be.PutUint32(b[8:], uint32(ack))
	b[12], b[13] = uint8(hdr/4)<<4, flags
	be.PutUint16(b[14:], wnd)
	be.PutUint32(b[16:], 0) // checksum, urgent pointer
}

// the receive window to advertise, scaled; the right edge never moves back
func (c *TCPConn) window() uint16 {
	right := seqMax(c.rcvNxt+seq(c.rcv.free()), c.rcvAdv)
	w := min(int(right-c.rcvNxt)>>c.rcvScale, 0xffff)
	// what the scale rounds off was offered before and still counts
	c.rcvAdv = seqMax(c.rcvAdv, c.rcvNxt+seq(w<<c.rcvScale))
	return uint16(w)
}

// writes a segment with an ack; length bytes of payload come from the send
// buffer at sq. with offload the payload is not copied: parts points into the
// buffer, which stays pinned until unpin
func (c *TCPConn) build(buf []byte, parts *[3][]byte, flags uint8, sq seq, length int, now int64) (int, Offload) {
	src, dst := c.key.Dst, c.key.Src
	ipl := ipHeaderLen(src.Addr())
	t := buf[ipl:]
	o := t[tcpLen:]
	n := 0
	if c.ts {
		o[0], o[1], o[2], o[3] = 1, 1, 8, 10
		be.PutUint32(o[4:], c.tsNow(now))
		be.PutUint32(o[8:], c.tsRecent)
		n = 12
	}
	if length == 0 && len(c.ooo) > 0 && c.sackOK {
		n += c.putSack(o[n:], (40-n-2)/8)
	}
	l := tcpLen + n
	if length > 0 {
		at := int(sq - c.sndUna)
		if c.s.off == nil {
			c.snd.peek(at, t[l:l+length])
		} else {
			parts[1], parts[2] = c.snd.view(at, length)
			c.pin.Store(c.snd.gone + uint64(at) + 1)
		}
		l += length
	}
	putTCP(t, src.Port(), dst.Port(), sq, c.rcvNxt, tcpLen+n, flags, c.window())
	putIP(buf, src.Addr(), dst.Addr(), protoTCP, l)

	c.ackNow, c.ackAt, c.unacked = false, 0, 0
	c.lastAckSent = c.rcvNxt

	acc := pseudo(src.Addr(), dst.Addr(), protoTCP, l)
	if c.s.off == nil {
		be.PutUint16(t[16:], checksum(t[:l], acc))
		return ipl + l, Offload{}
	}
	be.PutUint16(t[16:], fold(acc))
	parts[0] = buf[:ipl+tcpLen+n]
	off := Offload{
		Headers:    uint16(ipl + tcpLen + n),
		CsumStart:  uint16(ipl),
		CsumOffset: 16,
		IPv6:       ipl == ipv6Len,
	}
	if length > c.mss {
		off.MSS = uint16(c.mss)
	}
	return ipl + l, off
}

// the block with the newest data goes first, rfc 2018 4
func (c *TCPConn) putSack(b []byte, limit int) int {
	k := 0
	put := func(s span) {
		be.PutUint32(b[4+8*k:], uint32(s.start))
		be.PutUint32(b[8+8*k:], uint32(s.end))
		k++
	}
	first := -1
	for i, s := range c.ooo {
		if s.start.le(c.lastOOO) && c.lastOOO.lt(s.end) {
			first = i
			put(s)
			break
		}
	}
	for i, s := range c.ooo {
		if k == limit {
			break
		}
		if i != first {
			put(s)
		}
	}
	b[0], b[1], b[2], b[3] = 1, 1, 5, uint8(2+8*k)
	return 4 + 8*k
}

// a bare ack as a separate packet, for when the connection is about to go
func (c *TCPConn) ackPacket() []byte {
	buf := make([]byte, ipv6Len+tcpLen+40)
	src, dst := c.key.Dst, c.key.Src
	ipl := ipHeaderLen(src.Addr())
	t := buf[ipl:]
	flags := uint8(flagACK)
	if c.echo {
		flags |= flagECE
	}
	putTCP(t, src.Port(), dst.Port(), c.ackSeq(), c.rcvNxt, tcpLen, flags, c.window())
	l := tcpLen
	if c.ts {
		o := t[tcpLen:]
		o[0], o[1], o[2], o[3] = 1, 1, 8, 10
		be.PutUint32(o[4:], c.tsNow(c.s.now()))
		be.PutUint32(o[8:], c.tsRecent)
		l += 12
		t[12] = uint8(l/4) << 4
	}
	putIP(buf, src.Addr(), dst.Addr(), protoTCP, l)
	be.PutUint16(t[16:], checksum(t[:l], pseudo(src.Addr(), dst.Addr(), protoTCP, l)))
	c.ackNow, c.ackAt = false, 0
	return buf[:ipl+l]
}

func (s *Stack) sendReset(key Flow, sq, ack seq, flags uint8) {
	src, dst := key.Dst, key.Src
	ipl := ipHeaderLen(src.Addr())
	buf := make([]byte, ipl+tcpLen)
	t := buf[ipl:]
	putTCP(t, src.Port(), dst.Port(), sq, ack, tcpLen, flags, 0)
	putIP(buf, src.Addr(), dst.Addr(), protoTCP, tcpLen)
	be.PutUint16(t[16:], checksum(t, pseudo(src.Addr(), dst.Addr(), protoTCP, tcpLen)))
	s.control(buf)
}
