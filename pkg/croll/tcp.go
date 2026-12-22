package croll

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type state uint8

const (
	statePending state = iota // a syn waits for Accept or Reject
	stateSynSent
	stateSynRcvd
	stateEstablished
	stateFinWait1
	stateFinWait2
	stateCloseWait
	stateClosing
	stateLastAck
	stateTimeWait
	stateClosed
)

// TCPConn is one tcp connection. it is a net.Conn; LocalAddr is the address
// the peer talks to and RemoteAddr is the peer
type TCPConn struct {
	s   *Stack
	key Flow

	next   *TCPConn // writer queue, under Stack.qmu
	queued bool

	mu      sync.Mutex
	state   state
	err     error // why the connection broke; nil after an orderly end
	timer   *time.Timer
	timerAt int64
	est     chan struct{} // closed when the handshake ends either way

	// sending. snd holds the bytes from sndUna on
	iss, sndUna    seq
	sndNxt, sndMax seq
	sndWnd, maxWnd int
	wl1, wl2       seq
	sndScale       uint8
	mss            int // payload of one segment
	snd            ring
	// while the device reads payload straight from snd: the position of its
	// first byte plus one, so Write does not reuse that memory
	pin       atomic.Uint64
	blocked   atomic.Bool // a Write waits for room
	finQueued bool
	finAcked  bool
	cc        congestion

	// loss recovery
	sacked     spans
	dupAcks    int
	recovering bool
	recover    seq   // recovery ends once this is acked
	rtxNxt     seq   // holes below are already sent again
	rtxAt      int64 // when the first hole was sent again, 0 unknown
	retries    int
	probes     int // window or keepalive probes without an answer
	tailProbed bool

	// round trip time, nanoseconds; one segment is timed at a time
	srtt, rttvar, rto int64
	rttSeq            seq
	rttAt             int64

	// deadlines, 0 when unset
	rtoAt, tailAt, persistAt, ackAt, keepAt, lifeAt int64

	// buffers grown past idleKeep are given back after a quiet spell
	idleAt int64
	active bool

	// what output owes the peer
	needSyn, ackNow, sendTail, sendProbe bool

	// receiving. rcv holds data not yet read, ooo what arrived past a hole
	irs, rcvNxt, rcvAdv seq
	rcv                 ring
	ooo                 spans
	lastOOO             seq
	rcvScale            uint8
	finSeq              seq
	finSeen, eof        bool
	unacked             int // bytes received since the last ack sent
	quickAcks           int

	// negotiated options
	ts, sackOK, wsOK bool
	tsRecent         uint32
	lastAckSent      seq

	// application side
	closed, readClosed bool
	rsig, wsig         chan struct{}
	rdl, wdl           deadline
}

func (s *Stack) newConn(key Flow) *TCPConn {
	return &TCPConn{
		s:    s,
		key:  key,
		est:  make(chan struct{}),
		rsig: make(chan struct{}, 1),
		wsig: make(chan struct{}, 1),
		rcv:  ring{max: s.cfg.RecvBuffer},
		snd:  ring{max: s.cfg.SendBuffer},
		rto:  initialRTO,
	}
}

func (c *TCPConn) opError(op string, err error) error {
	if err == nil || err == io.EOF {
		return err
	}
	return &net.OpError{Op: op, Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: err}
}

func (c *TCPConn) Read(p []byte) (int, error) {
	for {
		if c.rdl.expired() {
			return 0, c.opError("read", os.ErrDeadlineExceeded)
		}
		c.mu.Lock()
		switch {
		case c.closed:
			c.mu.Unlock()
			signal(c.rsig)
			return 0, c.opError("read", net.ErrClosed)
		case c.readClosed:
			c.mu.Unlock()
			signal(c.rsig)
			return 0, io.EOF
		case c.rcv.n > 0:
			n := c.rcv.peek(0, p)
			c.rcv.consume(n)
			if c.rcv.n > 0 {
				signal(c.rsig)
			}
			c.openWindow()
			c.mu.Unlock()
			return n, nil
		case c.err != nil || c.eof || c.state == stateClosed:
			err := c.err
			c.mu.Unlock()
			signal(c.rsig) // for other readers
			if err == nil {
				return 0, io.EOF
			}
			return 0, c.opError("read", err)
		}
		c.mu.Unlock()
		if len(p) == 0 {
			return 0, nil
		}
		select {
		case <-c.rsig:
		case <-c.rdl.wait():
		}
	}
}

// tells the peer about a window that reading has opened again
func (c *TCPConn) openWindow() {
	switch c.state {
	case stateEstablished, stateFinWait1, stateFinWait2:
	default:
		return
	}
	adv := int(c.rcvAdv - c.rcvNxt)
	if adv < c.rcv.max/2 && c.rcv.free()-adv >= min(c.rcv.max/4, 2*c.mss) {
		c.ackNow = true
		c.s.push(c)
	}
}

func (c *TCPConn) Write(p []byte) (int, error) {
	total := 0
	for {
		if c.wdl.expired() {
			return total, c.opError("write", os.ErrDeadlineExceeded)
		}
		c.mu.Lock()
		var err error
		switch {
		case c.closed:
			err = net.ErrClosed
		case c.err != nil:
			err = c.err
		case c.finQueued || c.state == stateClosed:
			err = syscall.EPIPE
		}
		if err != nil {
			c.mu.Unlock()
			signal(c.wsig)
			return total, c.opError("write", err)
		}
		c.blocked.Store(true)
		n := c.snd.write(p[:min(len(p), c.writable())])
		c.watchIdle()
		p, total = p[n:], total+n
		if n > 0 {
			c.s.push(c)
		}
		room := c.writable() > 0
		if len(p) == 0 {
			c.blocked.Store(false)
		}
		c.mu.Unlock()
		if len(p) == 0 {
			if room {
				signal(c.wsig)
			}
			return total, nil
		}
		select {
		case <-c.wsig:
		case <-c.wdl.wait():
		}
	}
}

// room in the send buffer that a segment on its way out does not hold
func (c *TCPConn) writable() int {
	n := c.snd.free()
	if at := c.pin.Load(); at != 0 {
		// free space ends where the pinned bytes start, once around
		n = min(n, int(int64(at-1+uint64(len(c.snd.buf))-c.snd.gone))-c.snd.n)
	}
	return max(n, 0)
}

// the device is done with the segment
func (c *TCPConn) unpin() {
	c.pin.Store(0)
	if c.blocked.Swap(false) {
		signal(c.wsig)
	}
}

// closes both directions. queued data is still delivered, followed by a fin;
// unread data makes it a reset
func (c *TCPConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	defer signal(c.rsig)
	defer signal(c.wsig)
	if c.state == stateClosed {
		c.rcv = ring{}
		return nil
	}
	if c.rcv.n > 0 || len(c.ooo) > 0 {
		c.reset(net.ErrClosed)
		return nil
	}
	c.readClosed = true
	c.shutdown()
	if c.state == stateFinWait2 {
		c.lifeAt = c.s.now() + finWait2Timeout
		c.arm()
	}
	return nil
}

// sends a fin after the queued data; reading goes on
func (c *TCPConn) CloseWrite() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.opError("close", net.ErrClosed)
	}
	if c.err != nil {
		return c.opError("close", c.err)
	}
	c.shutdown()
	signal(c.wsig)
	return nil
}

// stops reading; data arriving later resets the connection
func (c *TCPConn) CloseRead() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.opError("close", net.ErrClosed)
	}
	c.readClosed = true
	c.rcv.consume(c.rcv.n)
	signal(c.rsig)
	return nil
}

func (c *TCPConn) shutdown() {
	if c.finQueued {
		return
	}
	switch c.state {
	case stateEstablished:
		c.state = stateFinWait1
	case stateCloseWait:
		c.state = stateLastAck
	default:
		return
	}
	c.finQueued = true
	c.s.push(c)
}

// drops the connection with a reset
func (c *TCPConn) abort() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != stateClosed {
		c.reset(net.ErrClosed)
	}
}

func (c *TCPConn) reset(err error) {
	switch c.state {
	case stateSynSent, stateTimeWait, stateClosed:
	case statePending:
		c.s.sendReset(c.key, 0, c.irs+1, flagRST|flagACK)
	default:
		c.s.sendReset(c.key, c.sndMax, c.rcvNxt, flagRST|flagACK)
	}
	c.terminate(err)
}

// ends the connection and forgets it. unread data stays readable after an
// orderly end
func (c *TCPConn) terminate(err error) {
	if c.state == stateClosed {
		return
	}
	c.state = stateClosed
	c.err = err
	if c.timer != nil {
		c.timer.Stop()
	}
	c.rtoAt, c.tailAt, c.persistAt, c.ackAt, c.keepAt, c.lifeAt, c.idleAt = 0, 0, 0, 0, 0, 0, 0
	c.snd, c.sacked, c.ooo = ring{}, nil, nil
	if err != nil || c.closed {
		c.rcv = ring{}
	}
	s := c.s
	s.mu.Lock()
	if s.tcp[c.key] == c {
		delete(s.tcp, c.key)
	}
	s.mu.Unlock()
	if !closed(c.est) {
		close(c.est)
	}
	signal(c.rsig)
	signal(c.wsig)
}

func (c *TCPConn) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(c.key.Dst) }
func (c *TCPConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.key.Src) }

func (c *TCPConn) SetDeadline(t time.Time) error {
	c.rdl.set(t)
	c.wdl.set(t)
	return nil
}

func (c *TCPConn) SetReadDeadline(t time.Time) error {
	c.rdl.set(t)
	return nil
}

func (c *TCPConn) SetWriteDeadline(t time.Time) error {
	c.wdl.set(t)
	return nil
}

// TCPRequest is a syn waiting for an answer. the peer gets the syn-ack only
// from Accept, so a destination that cannot be reached is refused with a reset.
// call one of Accept or Reject
type TCPRequest struct{ c *TCPConn }

func (r *TCPRequest) Flow() Flow { return r.c.key }

var errAnswered = errors.New("croll: request already answered or gone")

// completes the handshake
func (r *TCPRequest) Accept() (*TCPConn, error) {
	c := r.c
	c.mu.Lock()
	if c.state != statePending {
		err := c.err
		c.mu.Unlock()
		if err == nil {
			err = errAnswered
		}
		return nil, c.opError("accept", err)
	}
	c.state = stateSynRcvd
	c.start()
	c.mu.Unlock()
	<-c.est
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.opError("accept", c.err)
	}
	return c, nil
}

// refuses with a reset
func (r *TCPRequest) Reject() {
	c := r.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == statePending {
		c.reset(syscall.ECONNREFUSED)
	}
}

// picks the initial sequence number and queues the syn
func (c *TCPConn) start() {
	c.iss = seq(c.s.isn())
	c.sndUna, c.sndNxt, c.sndMax = c.iss, c.iss, c.iss
	c.recover, c.rtxNxt = c.iss, c.iss
	c.needSyn = true
	c.s.push(c)
}

// Dial opens a connection from src, an address the peer behind the device can
// reach, to dst behind the device. a zero source port picks a free one
func (s *Stack) Dial(ctx context.Context, src, dst netip.AddrPort) (*TCPConn, error) {
	if !src.Addr().IsValid() || !dst.Addr().IsValid() || src.Addr().Is4() != dst.Addr().Is4() || dst.Port() == 0 {
		return nil, errors.New("croll: dial needs two addresses of one family and a destination port")
	}
	key := Flow{Src: dst, Dst: src}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if src.Port() == 0 {
		for range 100 {
			key.Dst = netip.AddrPortFrom(src.Addr(), uint16(32768+rand.IntN(28232)))
			if s.tcp[key] == nil {
				break
			}
		}
	}
	if s.tcp[key] != nil {
		s.mu.Unlock()
		return nil, syscall.EADDRINUSE
	}
	c := s.newConn(key)
	c.state = stateSynSent
	s.tcp[key] = c
	s.mu.Unlock()

	c.mu.Lock()
	if c.state == stateSynSent {
		c.start()
	}
	c.mu.Unlock()
	select {
	case <-c.est:
	case <-ctx.Done():
		c.mu.Lock()
		c.terminate(ctx.Err())
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.opError("dial", c.err)
	}
	return c, nil
}
