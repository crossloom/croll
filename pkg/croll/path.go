package croll

import (
	"net/netip"
	"time"
)

// path mtu discovery, rfc 1191 and 8201: everything is sent with don't
// fragment, and a router that cannot pass a packet on says what would fit

const (
	// smaller reports are taken for this much: a forged one must not make
	// packets tiny
	minPath4 = 552
	minPath6 = 1280
	// how long a report is believed before a new flow tries the full size
	pathLife = 10 * time.Minute
	maxPaths = 1024
)

type path struct {
	mtu   int
	until int64
}

// sizes of common links, for routers that do not name theirs, rfc 1191 7
var plateaus = [...]int{32000, 17914, 8166, 4352, 2002, 1492, 1006, minPath4}

// the largest packet that reaches a peer, as far as is known
func (s *Stack) mtuTo(a netip.Addr) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.paths[a]; ok && s.now() < p.until {
		return p.mtu
	}
	return int(s.cfg.MTU)
}

func (s *Stack) learnPath(a netip.Addr, mtu int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.paths == nil {
		s.paths = make(map[netip.Addr]path)
	}
	if _, ok := s.paths[a]; !ok && len(s.paths) >= maxPaths {
		for k, p := range s.paths {
			if now >= p.until {
				delete(s.paths, k)
			}
		}
		if len(s.paths) >= maxPaths {
			return
		}
	}
	s.paths[a] = path{mtu, now + int64(pathLife)}
}

// an icmp message p saying that a packet of ours was too big. it quotes the
// start of that packet, and only a quote of something really sent counts
func (s *Stack) tooBig(p []byte, v6 bool) {
	q := p[8:]
	hl, floor := ipv4Len, minPath4
	if v6 {
		hl, floor = ipv6Len, minPath6
	}
	if len(q) < hl+8 {
		return
	}
	var mtu, size int
	var proto uint8
	var from, to netip.Addr // of the packet that did not pass
	if v6 {
		mtu, size = int(min(be.Uint32(p[4:]), maxMTU)), ipv6Len+int(be.Uint16(q[4:]))
		from, to = netip.AddrFrom16([16]byte(q[8:24])), netip.AddrFrom16([16]byte(q[24:40]))
		if proto = q[6]; proto == 44 {
			if proto = q[hl]; be.Uint16(q[hl+2:])&0xfff8 != 0 {
				return // ports are in the first fragment only
			}
			hl += 8
		}
	} else {
		mtu, size = int(be.Uint16(p[6:])), int(be.Uint16(q[2:]))
		from, to = netip.AddrFrom4([4]byte(q[12:16])), netip.AddrFrom4([4]byte(q[16:20]))
		proto = q[9]
		// ours have no options
		if q[0] != 0x45 || be.Uint16(q[6:])&0x1fff != 0 {
			return
		}
		if mtu == 0 {
			for _, mtu = range plateaus {
				if mtu < size {
					break
				}
			}
		}
	}
	if len(q) < hl+8 {
		return
	}
	// a known limit still matters to a flow older than it
	known := s.mtuTo(to)
	mtu = min(max(mtu, floor), known)
	key := Flow{netip.AddrPortFrom(to, be.Uint16(q[hl+2:])), netip.AddrPortFrom(from, be.Uint16(q[hl:]))}
	s.mu.RLock()
	c, u := s.tcp[key], s.udp[key]
	s.mu.RUnlock()
	switch {
	case proto == protoTCP && c != nil:
		c.mu.Lock()
		ok := c.shrink(seq(be.Uint32(q[hl+4:])), mtu)
		c.mu.Unlock()
		if !ok {
			return
		}
	case proto == protoUDP && u != nil:
	default:
		return
	}
	if mtu < known {
		s.learnPath(to, mtu)
	}
}

// the packet that started at sq does not fit the path. false when no such
// packet is out
func (c *TCPConn) shrink(sq seq, mtu int) bool {
	switch c.state {
	case stateClosed, statePending, stateSynSent, stateSynRcvd, stateTimeWait:
		return false
	}
	if sq.lt(c.sndUna) || sq.ge(c.sndMax) {
		return false
	}
	mss := mtu - ipHeaderLen(c.key.Src.Addr()) - tcpLen
	if c.ts {
		mss -= 12
	}
	if mss >= c.mss {
		return true // one of many reports about the same window
	}
	c.mss = mss
	c.cc.resize(mss)
	// nothing was lost to congestion: the window stays, and what is out goes
	// again in smaller pieces
	c.recovering, c.dupAcks = false, 0
	c.recover = c.sndMax
	c.sndNxt = c.sndUna
	c.rttAt, c.tailAt = 0, 0
	c.rtoAt = c.s.now() + c.rto
	c.s.push(c)
	c.arm()
	return true
}
