// package croll is a userspace tcp/ip stack for tun devices. it takes ip
// packets from a device, terminates tcp and udp for any destination and hands
// every flow to the application as a net.Conn
package croll

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// one ip packet per call, no framing. writes are never concurrent with each
// other, reads are never concurrent with each other
type Device interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	Close() error
}

// a device that leaves tcp segmentation and checksums to the system: a packet
// read from it may hold many segments and has an unfinished checksum, and
// WriteOffload writes one like that
type Offloader interface {
	WriteOffload(parts [][]byte, o Offload) error
}

// how the system finishes a written packet
type Offload struct {
	Headers    uint16 // length of the ip and transport headers
	CsumStart  uint16 // where the checksummed part starts
	CsumOffset uint16 // where in that part the checksum is stored
	MSS        uint16 // payload of one tcp segment; 0 when the packet is one
	IPv6       bool
}

const (
	Cubic = "cubic"
	Reno  = "reno"
)

type Config struct {
	// largest ip packet the device takes. required
	MTU uint32
	// limits of the per-connection tcp buffers, in bytes. memory is taken
	// as data arrives, not up front. required
	RecvBuffer int
	SendBuffer int
	// cubic or reno. required
	Congestion string
	// how long a closed connection waits for late segments; 0 does not
	// wait, which suits a peer that is the local system
	TimeWait time.Duration
	// idle time before a keepalive probe; 0 sends none
	KeepAlive time.Duration
	// the device does not fill in or has already verified checksums, as
	// with a local system and offload
	RxChecksumOffload bool

	// called in its own goroutine for every new incoming tcp connection;
	// nil refuses them all
	TCP func(*TCPRequest)
	// called in its own goroutine for every new incoming udp flow; nil
	// answers with port unreachable
	UDP func(*UDPConn)
}

const (
	minMTU    = 576
	maxMTU    = 65535
	minBuffer = 4 << 10
	maxBuffer = 1 << 30
	// prebuilt packets (rst, icmp, last ack) waiting for the writer; more
	// are dropped
	controlQueue = 1024
)

func (c *Config) check() error {
	switch {
	case c.MTU < minMTU || c.MTU > maxMTU:
		return fmt.Errorf("croll: mtu must be between %d and %d", minMTU, maxMTU)
	case c.RecvBuffer < minBuffer || c.RecvBuffer > maxBuffer:
		return fmt.Errorf("croll: recv buffer must be between %d and %d", minBuffer, maxBuffer)
	case c.SendBuffer < minBuffer || c.SendBuffer > maxBuffer:
		return fmt.Errorf("croll: send buffer must be between %d and %d", minBuffer, maxBuffer)
	case c.Congestion != Cubic && c.Congestion != Reno:
		return errors.New("croll: congestion must be cubic or reno")
	case c.TimeWait < 0 || c.KeepAlive < 0:
		return errors.New("croll: durations must not be negative")
	}
	return nil
}

// a flow as the stack sees it: Src is the peer behind the device, Dst the
// address it talks to
type Flow struct {
	Src, Dst netip.AddrPort
}

// counters since New
type Stats struct {
	Retransmits uint64 // tcp segments sent again
	Timeouts    uint64 // retransmission timeouts
	Dropped     uint64 // incoming packets thrown away as malformed
}

type Stack struct {
	dev    Device
	off    Offloader // nil without offload
	cfg    Config
	start  time.Time
	secret uint32
	isn    func() uint32 // initial sequence numbers; tests fix them

	mu     sync.RWMutex
	tcp    map[Flow]*TCPConn
	udp    map[Flow]*UDPConn
	paths  map[netip.Addr]path // only peers with less than the device mtu
	closed bool

	txMu sync.Mutex // serialises device writes

	qmu     sync.Mutex
	queue   fifo          // connections with something to send
	wake    chan struct{} // the writer has work
	ctrl    chan []byte
	done    chan struct{}
	flushed chan struct{}
	wg      sync.WaitGroup

	frags reassembly // owned by the reader

	retransmits, timeouts, dropped atomic.Uint64
}

// takes over the device: Close closes it
func New(dev Device, cfg Config) (*Stack, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	s := &Stack{
		dev:     dev,
		cfg:     cfg,
		start:   time.Now(),
		secret:  rand.Uint32(),
		isn:     rand.Uint32,
		tcp:     make(map[Flow]*TCPConn),
		udp:     make(map[Flow]*UDPConn),
		wake:    make(chan struct{}, 1),
		ctrl:    make(chan []byte, controlQueue),
		done:    make(chan struct{}),
		flushed: make(chan struct{}),
	}
	s.off, _ = dev.(Offloader)
	s.wg.Go(s.read)
	s.wg.Go(s.write)
	return s, nil
}

// resets every connection, closes the device and waits for the stack's own
// goroutines
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	tcp := make([]*TCPConn, 0, len(s.tcp))
	for _, c := range s.tcp {
		tcp = append(tcp, c)
	}
	udp := make([]*UDPConn, 0, len(s.udp))
	for _, c := range s.udp {
		udp = append(udp, c)
	}
	s.mu.Unlock()
	for _, c := range tcp {
		c.abort()
	}
	for _, c := range udp {
		c.Close()
	}
	// the writer sends the resets before the device goes away
	close(s.done)
	<-s.flushed
	err := s.dev.Close()
	s.wg.Wait()
	return err
}

func (s *Stack) Stats() Stats {
	return Stats{s.retransmits.Load(), s.timeouts.Load(), s.dropped.Load()}
}

// monotonic nanoseconds since New; never 0, which means unset
func (s *Stack) now() int64 { return int64(time.Since(s.start)) + 1 }

func (s *Stack) read() {
	buf := make([]byte, 1<<16)
	for {
		n, err := s.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		if n > 0 {
			s.input(buf[:n])
		}
	}
}

// packets built before any of them is written, to a device without offload.
// written back to back they find the receiver still awake, and waking it is the
// larger part of a write
const burst = 16

// the only sender of tcp segments: it takes one segment at a time from each
// connection in turn, so a slow device holds the senders back and nothing is
// dropped on the way out
func (s *Stack) write() {
	defer close(s.flushed)
	slot, slots := 1<<16+128, 1
	if s.off == nil {
		slot, slots = int(s.cfg.MTU), burst
	}
	buf := make([]byte, slot*slots)
	var lens [burst]int
	var parts [3][]byte
	for {
		select {
		case p := <-s.ctrl:
			s.transmit(p)
			continue
		default:
		}
		c := s.pop()
		if closed(s.done) {
			c = nil
		}
		if c == nil {
			select {
			case <-s.wake:
			case p := <-s.ctrl:
				s.transmit(p)
			case <-s.done:
				for {
					select {
					case p := <-s.ctrl:
						s.transmit(p)
					default:
						return
					}
				}
			}
			continue
		}
		if s.off != nil {
			if n, off := c.output(buf, &parts); n > 0 {
				s.send(c, buf[:n], &parts, off)
			}
			continue
		}
		k := 0
		for ; c != nil; c = s.pop() {
			if n, _ := c.output(buf[k*slot:(k+1)*slot], &parts); n > 0 {
				lens[k] = n
				if k++; k == slots {
					break
				}
			}
		}
		s.txMu.Lock()
		for i, n := range lens[:k] {
			s.dev.WritePacket(buf[i*slot:][:n])
		}
		s.txMu.Unlock()
	}
}

// writes one segment to a device with offload
func (s *Stack) send(c *TCPConn, pkt []byte, parts *[3][]byte, off Offload) {
	s.txMu.Lock()
	switch {
	case off.Headers == 0:
		s.dev.WritePacket(pkt)
	case len(parts[1]) == 0:
		s.off.WriteOffload(parts[:1], off)
	case len(parts[2]) == 0:
		s.off.WriteOffload(parts[:2], off)
	default:
		s.off.WriteOffload(parts[:], off)
	}
	s.txMu.Unlock()
	if len(parts[1]) > 0 {
		c.unpin()
	}
}

func (s *Stack) transmit(p []byte) {
	s.txMu.Lock()
	s.dev.WritePacket(p)
	s.txMu.Unlock()
}

// queues a prebuilt packet, dropping it when the queue is full
func (s *Stack) control(p []byte) {
	select {
	case s.ctrl <- p:
	default:
	}
}

func (s *Stack) push(c *TCPConn) {
	s.qmu.Lock()
	if c.queued {
		s.qmu.Unlock()
		return
	}
	c.queued = true
	s.queue.push(c)
	s.qmu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Stack) pop() *TCPConn {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	c := s.queue.pop()
	if c != nil {
		c.queued = false
	}
	return c
}

type fifo struct{ head, tail *TCPConn }

func (q *fifo) push(c *TCPConn) {
	if q.tail == nil {
		q.head, q.tail = c, c
		return
	}
	q.tail.next, q.tail = c, c
}

func (q *fifo) pop() *TCPConn {
	c := q.head
	if c == nil {
		return nil
	}
	if q.head = c.next; q.head == nil {
		q.tail = nil
	}
	c.next = nil
	return c
}
