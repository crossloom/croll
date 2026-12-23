package croll

import (
	"slices"
	"syscall"
	"time"
)

const (
	initialRTO = int64(time.Second)
	minRTO     = int64(200 * time.Millisecond)
	maxRTO     = int64(60 * time.Second)
	delayedAck = int64(40 * time.Millisecond)
	// how long a fully closed connection waits for the peer's fin
	finWait2Timeout = int64(60 * time.Second)

	maxRetries    = 15
	maxSynRetries = 6
	maxKeepProbes = 9
	// a connection quiet for this long gives back buffers bigger than
	// idleKeep
	idleRelease = int64(5 * time.Second)
	idleKeep    = 16 << 10
	// acks sent at once at the start, while the peer's window is small
	initialQuickAcks = 16
)

func (s *Stack) inputTCP(key Flow, b []byte, ce bool) {
	var g segment
	if !g.parse(b) {
		s.dropped.Add(1)
		return
	}
	g.ce = ce
	s.mu.RLock()
	c := s.tcp[key]
	s.mu.RUnlock()
	if c != nil {
		c.mu.Lock()
		again := c.input(&g)
		c.mu.Unlock()
		if !again {
			return
		}
	}
	s.unknown(key, &g)
}

// a segment for no connection: a syn opens one, the rest gets a reset
func (s *Stack) unknown(key Flow, g *segment) {
	switch {
	case g.flags&flagRST != 0:
	case g.flags&(flagSYN|flagACK) == flagSYN && s.cfg.TCP != nil:
		c := s.newConn(key)
		c.irs, c.rcvNxt = g.seq, g.seq+1
		c.options(g)
		c.ecn = g.flags&(flagECE|flagCWR) == flagECE|flagCWR
		c.sndWnd = int(g.wnd)
		c.wl1 = g.seq
		s.mu.Lock()
		if s.closed || s.tcp[key] != nil {
			s.mu.Unlock()
			return
		}
		s.tcp[key] = c
		s.mu.Unlock()
		go s.cfg.TCP(&TCPRequest{c})
	case g.flags&flagACK != 0:
		s.sendReset(key, g.ack, 0, flagRST)
	default:
		n := seq(len(g.data))
		if g.flags&flagSYN != 0 {
			n++
		}
		if g.flags&flagFIN != 0 {
			n++
		}
		s.sendReset(key, 0, g.seq+n, flagRST|flagACK)
	}
}

// takes the peer's options from its syn or syn-ack
func (c *TCPConn) options(g *segment) {
	ip := ipHeaderLen(c.key.Src.Addr())
	peer := int(g.mss)
	if peer == 0 {
		peer = 536
		if ip == ipv6Len {
			peer = 1220
		}
	}
	c.mss = min(peer, c.s.mtuTo(c.key.Src.Addr())-ip-tcpLen)
	c.sackOK = g.sackOK
	c.wsOK = g.wscale >= 0
	if c.wsOK {
		c.sndScale = uint8(g.wscale)
		for c.rcv.max>>c.rcvScale > 0xffff {
			c.rcvScale++
		}
	}
	if c.ts = g.hasTS; c.ts {
		c.tsRecent = g.tsVal
		c.mss -= 12
	}
	c.mss = max(c.mss, 48)
}

func (c *TCPConn) established() {
	c.state = stateEstablished
	c.cc.init(c.mss, c.s.cfg.Congestion == Cubic)
	c.quickAcks = initialQuickAcks
	c.retries, c.rtoAt = 0, 0
	if c.s.cfg.KeepAlive > 0 {
		c.keepAt = c.s.now() + int64(c.s.cfg.KeepAlive)
	}
	close(c.est)
}

// handles one segment; true means the connection is over and the segment
// should be looked at as a new one
func (c *TCPConn) input(g *segment) (again bool) {
	switch c.state {
	case stateClosed:
		return true
	case statePending:
		// repeated syns wait for the application's answer
		if g.flags&flagRST != 0 && g.seq == c.rcvNxt {
			c.terminate(syscall.ECONNRESET)
		}
		return false
	case stateSynSent:
		c.inputSynSent(g)
		c.arm()
		return false
	case stateTimeWait:
		if g.flags&(flagSYN|flagACK|flagRST) == flagSYN && g.seq.gt(c.rcvNxt) {
			c.terminate(nil) // the peer reuses the port
			return true
		}
	}

	if !c.acceptable(g) {
		if g.flags&flagRST == 0 {
			if c.state == stateSynRcvd && g.flags&flagSYN != 0 && g.seq == c.irs {
				c.needSyn = true // the syn-ack was lost
			} else {
				c.ackNow = true
			}
			c.s.push(c)
		}
		c.ackOutside(g)
		return false
	}
	if g.flags&flagRST != 0 {
		if g.seq == c.rcvNxt {
			c.terminate(syscall.ECONNRESET)
		} else {
			c.ackNow = true // rfc 5961 challenge
			c.s.push(c)
		}
		return false
	}
	if c.ts && g.hasTS {
		if int32(g.tsVal-c.tsRecent) < 0 {
			c.ackNow = true
			c.s.push(c)
			return false
		}
		if g.seq.le(c.lastAckSent) {
			c.tsRecent = g.tsVal
		}
	}
	if g.flags&flagSYN != 0 {
		c.ackNow = true
		c.s.push(c)
		return false
	}
	if g.flags&flagACK == 0 {
		return false
	}

	if c.state == stateSynRcvd {
		if g.ack != c.iss+1 {
			c.s.sendReset(c.key, g.ack, 0, flagRST)
			return false
		}
		c.sndUna = g.ack
		c.sndWnd = int(g.wnd) << c.sndScale
		c.maxWnd, c.wl1, c.wl2 = c.sndWnd, g.seq, g.ack
		c.sample()
		c.established()
	}

	now := c.s.now()
	c.probes = 0
	if c.s.cfg.KeepAlive > 0 {
		c.keepAt = now + int64(c.s.cfg.KeepAlive)
	}
	if !c.inputAck(g, now) {
		return false
	}
	c.inputData(g, now)
	if c.state != stateClosed {
		c.watchIdle()
		if c.ackNow || c.snd.n > 0 || c.finQueued {
			c.s.push(c)
		}
		c.arm()
	}
	return false
}

// a segment outside the window is dropped, but the ack that came with it counts:
// past a closed window by rfc 9293 3.10.7.4, on data sent again as bsd and linux
// do. a peer may have nothing else to put it on. not from anywhere, though:
// within one buffer of the window
func (c *TCPConn) ackOutside(g *segment) {
	right := seqMax(c.rcvAdv, c.rcvNxt)
	switch {
	case c.state == stateSynRcvd || c.state == stateTimeWait:
	case g.flags&(flagRST|flagSYN|flagACK) != flagACK:
	case g.seq.lt(c.rcvNxt-seq(c.rcv.max)) || g.seq.ge(right+seq(c.rcv.max)):
	case c.ts && g.hasTS && int32(g.tsVal-c.tsRecent) < 0:
	default:
		// a number ahead of ours would keep later window updates out,
		// and one behind this one, though a new ack makes it news. an old
		// copy with nothing new must not bring back an old window
		if g.seq.gt(c.rcvNxt) || g.ack.gt(c.sndUna) {
			g.seq = c.rcvNxt
		}
		c.probes = 0
		if c.inputAck(g, c.s.now()) {
			c.arm()
		}
	}
}

func (c *TCPConn) acceptable(g *segment) bool {
	if g.seq == c.rcvNxt {
		return true
	}
	right := seqMax(c.rcvAdv, c.rcvNxt)
	n := seq(len(g.data))
	if g.flags&flagFIN != 0 {
		n++
	}
	if n == 0 {
		// a sender that has used up the window acks from its very edge
		return g.seq.ge(c.rcvNxt) && g.seq.le(right)
	}
	return g.seq.lt(right) && (g.seq + n).gt(c.rcvNxt)
}

func (c *TCPConn) inputSynSent(g *segment) {
	ackOK := g.flags&flagACK != 0 && g.ack == c.iss+1
	switch {
	case g.flags&flagACK != 0 && !ackOK:
		if g.flags&flagRST == 0 {
			c.s.sendReset(c.key, g.ack, 0, flagRST)
		}
	case g.flags&flagRST != 0:
		if ackOK {
			c.terminate(syscall.ECONNREFUSED)
		}
	case g.flags&flagSYN != 0 && ackOK:
		c.irs, c.rcvNxt = g.seq, g.seq+1
		c.rcvAdv = c.rcvNxt
		c.options(g)
		c.ecn = g.flags&(flagECE|flagCWR) == flagECE
		c.sndUna = g.ack
		c.sndWnd = int(g.wnd) // a syn is never scaled
		c.maxWnd, c.wl1, c.wl2 = c.sndWnd, g.seq, g.ack
		c.sample()
		c.established()
		c.ackNow = true
		c.s.push(c)
	}
}

// takes a round trip sample if the timed segment has been acked
func (c *TCPConn) sample() {
	if c.rttAt == 0 || c.sndUna.lt(c.rttSeq) {
		return
	}
	r := max(c.s.now()-c.rttAt, 1)
	c.rttAt = 0
	// rfc 6298
	if c.srtt == 0 {
		c.srtt, c.rttvar = r, r/2
	} else {
		d := c.srtt - r
		c.rttvar += (max(d, -d) - c.rttvar) / 4
		c.srtt += (r - c.srtt) / 8
	}
	c.resetRTO()
}

func (c *TCPConn) resetRTO() {
	if c.srtt == 0 {
		c.rto = initialRTO
		return
	}
	c.rto = min(max(c.srtt+4*c.rttvar, c.srtt+minRTO), maxRTO)
}

// sequence number of the fin, valid while it is unacked
func (c *TCPConn) finAt() seq { return c.sndUna + seq(c.snd.n) }

func (c *TCPConn) inputAck(g *segment, now int64) bool {
	ack := g.ack
	if ack.gt(c.sndMax) {
		c.ackNow = true
		c.s.push(c)
		return false
	}
	if ack.lt(c.sndUna - seq(c.maxWnd)) {
		return false
	}

	flight := int(c.sndMax - c.sndUna)
	// news of congestion, once per window: the peer stops repeating it when
	// something sent after cwrEnd, with cwr on it, has arrived
	marked := c.ecn && g.flags&flagECE != 0 && ack.ge(c.sndUna) && flight > 0 &&
		!c.recovering && !c.cwrDue && ack.gt(c.cwrEnd)
	newSack := false
	if c.sackOK {
		for _, b := range g.sack[:g.nsack] {
			if b.start.lt(b.end) && b.start.gt(ack) && b.start.gt(c.sndUna) && b.end.le(c.sndMax) {
				before := c.sacked.size()
				c.sacked.add(b)
				newSack = newSack || c.sacked.size() > before
			}
		}
	}

	wnd := int(g.wnd) << c.sndScale
	switch {
	case ack.gt(c.sndUna):
		acked := int(ack - c.sndUna)
		if c.finQueued && !c.finAcked && ack == c.finAt()+1 {
			c.finAcked = true
			acked--
		}
		c.snd.consume(min(acked, c.snd.n))
		c.sndUna = ack
		c.sndNxt = seqMax(c.sndNxt, ack)
		c.rtxNxt = seqMax(c.rtxNxt, ack)
		c.recover = seqMax(c.recover, ack-1<<30) // keep it comparable
		c.cwrEnd = seqMax(c.cwrEnd, ack-1<<30)
		c.sacked.trim(ack)
		c.rtxAt = 0 // it was about the previous first hole
		c.sample()
		c.retries, c.dupAcks, c.tailProbed = 0, 0, false
		c.resetRTO()
		switch {
		case !c.recovering:
			// grow only a window that is in use, and not one just
			// reduced for a mark
			if flight >= c.cc.cwnd/2 && !marked && (ack.gt(c.cwrEnd) || c.cc.cwnd < c.cc.ssthresh) {
				c.cc.ack(acked, now, c.srtt)
			}
		case ack.ge(c.recover):
			c.recovering = false
			c.cc.cwnd = c.cc.ssthresh
			if !c.sackOK {
				// rfc 6582: the inflated window must not burst
				c.cc.cwnd = min(c.cc.cwnd, max(int(c.sndNxt-c.sndUna), c.mss)+c.mss)
			}
		case !c.sackOK:
			c.rtxNxt = ack // newreno: the next hole starts here
		}
		c.rtoAt, c.tailAt = 0, 0
		if c.sndMax != c.sndUna {
			c.rtoAt = now + c.rto
			c.armTail(now)
		}
		if c.snd.free() >= c.snd.max/4 {
			signal(c.wsig)
		}
	case ack == c.sndUna && c.sndMax != c.sndUna && len(g.data) == 0 && g.flags&flagFIN == 0 &&
		(newSack || !c.sackOK && wnd == c.sndWnd && wnd > 0):
		c.dupAcks++
	}

	if c.wl1.lt(g.seq) || c.wl1 == g.seq && c.wl2.le(ack) {
		c.sndWnd, c.wl1, c.wl2 = wnd, g.seq, ack
		c.maxWnd = max(c.maxWnd, wnd)
		if wnd > 0 && c.persistAt != 0 {
			c.persistAt = 0
			c.resetRTO()
			if c.sndMax != c.sndUna {
				c.rtoAt = now + c.rto
			}
		}
	}

	// later data keeps arriving two round trips after the first hole was
	// sent again: that copy is lost too, send the holes once more
	if c.recovering && newSack && c.rtxAt != 0 && now-c.rtxAt > max(2*c.srtt, int64(time.Millisecond)) {
		c.rtxNxt, c.rtxAt = c.sndUna, 0
	}

	if marked {
		c.reduced()
		c.cc.loss(flight)
	}

	if !c.recovering && c.sndMax != c.sndUna && c.sndUna.ge(c.recover) {
		sacked := c.sacked.size()
		// with less than four segments out there will not be three
		// duplicates; rfc 5827
		early := sacked > 0 && int(c.sndMax-c.sndUna) < 4*c.mss && int(c.sndMax-c.sndUna) >= c.snd.n
		if c.dupAcks >= 3 || sacked > 2*c.mss || early {
			c.recovering = true
			c.recover = c.sndMax
			c.rtxNxt = c.sndUna
			c.rttAt, c.tailAt, c.rtxAt = 0, 0, 0
			if c.sndUna.ge(c.cwrEnd) { // else a mark has reduced this window
				c.reduced()
				c.cc.loss(int(c.sndMax - c.sndUna))
			}
		}
	}

	switch {
	case c.finAcked && c.state == stateFinWait1:
		c.state = stateFinWait2
		if c.closed {
			c.lifeAt = now + finWait2Timeout
		}
	case c.finAcked && c.state == stateClosing:
		c.timeWait(now)
	case c.finAcked && c.state == stateLastAck:
		c.terminate(nil)
		return false
	}
	return c.state != stateClosed
}

// notes that what is out now has had its reduction
func (c *TCPConn) reduced() {
	c.cwrEnd, c.cwrDue = c.sndMax, c.ecn
}

func (c *TCPConn) inputData(g *segment, now int64) {
	data, sq := g.data, g.seq
	if c.ecn && len(data) > 0 {
		if g.flags&flagCWR != 0 {
			c.echo = false
		}
		if g.ce {
			c.echo, c.ackNow = true, c.ackNow || !c.echo
		}
	}
	fin := g.flags&flagFIN != 0
	if len(data) == 0 && !fin {
		return
	}
	switch c.state {
	case stateEstablished, stateFinWait1, stateFinWait2:
	default:
		c.ackNow = true // a retransmission of what we have
		return
	}
	if fin && !c.finSeen {
		c.finSeen, c.finSeq = true, sq+seq(len(data))
	}
	if sq.lt(c.rcvNxt) {
		c.ackNow = true
		data = data[min(int(c.rcvNxt-sq), len(data)):]
		sq = c.rcvNxt
	}
	if len(data) > 0 {
		if c.readClosed {
			c.reset(syscall.ECONNRESET)
			return
		}
		off := int(sq - c.rcvNxt)
		if room := c.rcv.free() - off; len(data) > room {
			data = data[:max(room, 0)]
			c.ackNow = true
		}
		switch {
		case len(data) == 0:
		case off == 0:
			c.rcv.writeAt(c.rcv.n, data)
			c.rcv.n += len(data)
			c.rcvNxt += seq(len(data))
			c.unacked += len(data)
			if len(c.ooo) > 0 {
				// a hole is filling up: say so at once
				c.ackNow = true
				for len(c.ooo) > 0 && c.ooo[0].start.le(c.rcvNxt) {
					if end := c.ooo[0].end; end.gt(c.rcvNxt) {
						c.rcv.n += int(end - c.rcvNxt)
						c.rcvNxt = end
					}
					c.ooo = slices.Delete(c.ooo, 0, 1)
				}
			}
			switch {
			case c.quickAcks > 0:
				c.quickAcks--
				c.ackNow = true
			case c.unacked >= 2*c.mss:
				c.ackNow = true
			case c.ackAt == 0:
				c.ackAt = now + delayedAck
			}
			signal(c.rsig)
		default:
			c.ackNow = true
			if c.ooo.add(span{sq, sq + seq(len(data))}) {
				c.rcv.writeAt(c.rcv.n+off, data)
				c.lastOOO = sq
			}
		}
	}
	if c.finSeen && !c.eof && c.rcvNxt == c.finSeq {
		c.rcvNxt++
		c.eof, c.ackNow = true, true
		signal(c.rsig)
		switch c.state {
		case stateEstablished:
			c.state = stateCloseWait
		case stateFinWait1:
			c.state = stateClosing
		case stateFinWait2:
			c.timeWait(now)
		}
	}
}

func (c *TCPConn) timeWait(now int64) {
	if c.s.cfg.TimeWait == 0 {
		// no writer turn will come once the connection is forgotten
		c.s.control(c.ackPacket())
		c.terminate(nil)
		return
	}
	c.state = stateTimeWait
	c.rtoAt, c.tailAt, c.persistAt, c.keepAt = 0, 0, 0, 0
	c.lifeAt = now + int64(c.s.cfg.TimeWait)
	c.ackNow = true
	c.s.push(c)
}

// notes activity and, once there is something worth releasing, starts looking
// for a quiet spell
func (c *TCPConn) watchIdle() {
	c.active = true
	if c.idleAt == 0 && max(len(c.snd.buf), len(c.rcv.buf)) > idleKeep {
		c.idleAt = c.s.now() + idleRelease
		c.arm()
	}
}

// drops buffers that are empty
func (c *TCPConn) release() {
	if c.snd.n == 0 && !c.filling {
		c.snd.buf, c.snd.head = nil, 0
	}
	if c.rcv.n == 0 && len(c.ooo) == 0 {
		c.rcv.buf, c.rcv.head = nil, 0
	}
}

// sets the timer to the earliest deadline. a deadline that moved later is left
// alone: the timer fires early and arms again
func (c *TCPConn) arm() {
	var next int64
	for _, t := range [...]int64{c.rtoAt, c.tailAt, c.persistAt, c.ackAt, c.keepAt, c.lifeAt, c.idleAt} {
		if t != 0 && (next == 0 || t < next) {
			next = t
		}
	}
	if next == 0 || c.timerAt != 0 && c.timerAt <= next {
		return
	}
	c.timerAt = next
	d := time.Duration(next - c.s.now())
	if c.timer == nil {
		c.timer = time.AfterFunc(d, c.tick)
	} else {
		c.timer.Reset(d)
	}
}

func (c *TCPConn) tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == stateClosed {
		return
	}
	now := c.s.now()
	c.timerAt = 0
	due := func(t *int64) bool {
		if *t == 0 || *t > now {
			return false
		}
		*t = 0
		return true
	}
	if due(&c.lifeAt) {
		if c.state == stateTimeWait {
			c.terminate(nil)
		} else {
			c.reset(syscall.ETIMEDOUT)
		}
		return
	}
	if due(&c.idleAt) {
		switch {
		case !c.active:
			c.release()
		default:
			c.active = false
			c.idleAt = now + idleRelease
		}
	}
	if due(&c.ackAt) {
		c.ackNow = true
	}
	if due(&c.tailAt) && !c.recovering && c.sndMax != c.sndUna {
		c.sendTail, c.tailProbed = true, true
	}
	if due(&c.rtoAt) {
		c.retransmitTimeout(now)
	}
	if due(&c.persistAt) {
		c.probes++
		c.sendProbe = true
		c.rto = min(c.rto*2, maxRTO)
		c.persistAt = now + c.rto
	}
	if due(&c.keepAt) {
		c.probes++
		c.sendProbe = true
		c.keepAt = now + min(int64(c.s.cfg.KeepAlive), 75*int64(time.Second))
	}
	if c.state == stateClosed {
		return
	}
	if c.probes > max(maxRetries, maxKeepProbes) || c.probes > maxKeepProbes && c.persistAt == 0 {
		c.reset(syscall.ETIMEDOUT)
		return
	}
	c.s.push(c)
	c.arm()
}

func (c *TCPConn) retransmitTimeout(now int64) {
	handshake := c.state == stateSynSent || c.state == stateSynRcvd
	if !handshake && c.sndMax == c.sndUna {
		return
	}
	if !handshake && c.sndWnd == 0 {
		c.sndNxt = c.sndUna // the window closed on data in flight: probe it
		c.persistAt = now + c.rto
		return
	}
	c.retries++
	limit := maxRetries
	if handshake {
		limit = maxSynRetries
	}
	if c.retries > limit {
		c.reset(syscall.ETIMEDOUT)
		return
	}
	c.s.timeouts.Add(1)
	c.rto = min(c.rto*2, maxRTO)
	c.rtoAt = now + c.rto
	c.tailAt, c.rttAt = 0, 0
	if handshake {
		c.needSyn = true
		return
	}
	c.cc.timeout(int(c.sndMax-c.sndUna), c.retries == 1)
	c.reduced()
	c.recovering, c.dupAcks, c.tailProbed = false, 0, true
	c.recover = c.sndMax
	c.sndNxt = c.sndUna // send again from the start, past what is sacked
	if c.retries > 1 {
		c.sacked = c.sacked[:0] // the peer may have dropped what it sacked
	}
}
