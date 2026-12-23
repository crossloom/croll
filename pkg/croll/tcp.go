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

	// held while an application copies out of rcv or into snd, which happens
	// outside mu so that acks and segments do not wait for it. taken first
	rmu, wmu sync.Mutex
	filling  bool // a Write is copying into snd past its end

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

	// explicit congestion notification, rfc 3168
	ecn    bool // both ends do it
	echo   bool // a mark arrived: say so until the peer has reacted
	cwrDue bool // the window was reduced: tell the peer with the next new data
	cwrEnd seq  // marks below this belong to a window already reduced for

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
		if n, err, done := c.take(p); done {
			return n, err
		}
		select {
		case <-c.rsig:
		case <-c.rdl.wait():
		}
	}
}

// one attempt to read; not done means there is nothing yet
func (c *TCPConn) take(p []byte) (n int, err error, done bool) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		signal(c.rsig)
		return 0, c.opError("read", net.ErrClosed), true
	case c.readClosed:
		signal(c.rsig)
		return 0, io.EOF, true
	case c.rcv.n > 0 && len(p) > 0:
		n = min(len(p), c.rcv.n)
		a, b := c.rcv.view(0, n)
		at := c.rcv.gone
		c.mu.Unlock()
		copy(p[copy(p, a):], b)
		c.mu.Lock()
		// the connection may have broken or stopped reading meanwhile
		if c.rcv.gone == at && c.rcv.n >= n {
			c.rcv.consume(n)
		}
		if c.rcv.n > 0 {
			signal(c.rsig)
		}
		c.openWindow()
		return n, nil, true
	case c.rcv.n == 0 && (c.err != nil || c.eof || c.state == stateClosed):
		signal(c.rsig) // for other readers
		if c.err == nil {
			return 0, io.EOF, true
		}
		return 0, c.opError("read", c.err), true
	}
	return 0, nil, len(p) == 0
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

// the most copied into the send buffer before the writer gets to see it
const writeChunk = 64 << 10

func (c *TCPConn) Write(p []byte) (int, error) {
	total := 0
	for {
		if c.wdl.expired() {
			return total, c.opError("write", os.ErrDeadlineExceeded)
		}
		n, err := c.put(p)
		p, total = p[n:], total+n
		if err != nil {
			return total, c.opError("write", err)
		}
		if len(p) == 0 {
			return total, nil
		}
		if n > 0 {
			continue
		}
		select {
		case <-c.wsig:
		case <-c.wdl.wait():
		}
	}
}

// queues the start of p; 0 means there is no room
func (c *TCPConn) put(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.unwritable(); err != nil {
		signal(c.wsig)
		return 0, err
	}
	c.blocked.Store(true)
	n := min(len(p), c.writable(), writeChunk)
	if n > 0 {
		a, b := c.snd.space(n)
		c.filling = true
		c.mu.Unlock()
		copy(b, p[copy(a, p[:n]):n])
		c.mu.Lock()
		c.filling = false
		// a fin queued meanwhile has taken the place of these bytes
		if err := c.unwritable(); err != nil {
			signal(c.wsig)
			return 0, err
		}
		c.snd.n += n
		c.watchIdle()
		c.s.push(c)
	}
	if n == len(p) {
		c.blocked.Store(false)
		if c.writable() > 0 {
			signal(c.wsig) // for other writers
		}
	}
	return n, nil
}

func (c *TCPConn) unwritable() error {
	switch {
	case c.closed:
		return net.ErrClosed
	case c.err != nil:
		return c.err
	case c.finQueued || c.state == stateClosed:
		return syscall.EPIPE
	}
	return nil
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
	c.recover, c.rtxNxt, c.cwrEnd = c.iss, c.iss, c.iss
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
