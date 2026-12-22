// package croll is a userspace tcp/ip stack for tun devices. it takes ip
// packets from a device, terminates tcp and udp for any destination and hands
// every flow to the application as a net.Conn
package croll

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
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

type Config struct {
	// largest ip packet the device takes. required
	MTU uint32
	// the device does not fill in or has already verified checksums, as
	// with a local system and offload
	RxChecksumOffload bool

	// called in its own goroutine for every new incoming udp flow; nil
	// answers with port unreachable
	UDP func(*UDPConn)
}

const (
	minMTU = 576
	maxMTU = 65535
	// prebuilt packets waiting for the writer; more are dropped
	controlQueue = 1024
)

func (c *Config) check() error {
	if c.MTU < minMTU || c.MTU > maxMTU {
		return fmt.Errorf("croll: mtu must be between %d and %d", minMTU, maxMTU)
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
	Dropped uint64 // incoming packets thrown away as malformed
}

type Stack struct {
	dev Device
	off Offloader // nil without offload
	cfg Config

	mu     sync.RWMutex
	udp    map[Flow]*UDPConn
	closed bool

	txMu sync.Mutex // serialises device writes

	ctrl    chan []byte
	done    chan struct{}
	flushed chan struct{}
	wg      sync.WaitGroup

	frags reassembly // owned by the reader

	dropped atomic.Uint64
}

// takes over the device: Close closes it
func New(dev Device, cfg Config) (*Stack, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	s := &Stack{
		dev:     dev,
		cfg:     cfg,
		udp:     make(map[Flow]*UDPConn),
		ctrl:    make(chan []byte, controlQueue),
		done:    make(chan struct{}),
		flushed: make(chan struct{}),
	}
	s.off, _ = dev.(Offloader)
	s.wg.Go(s.read)
	s.wg.Go(s.write)
	return s, nil
}

// ends every flow, closes the device and waits for the stack's own
// goroutines
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	udp := make([]*UDPConn, 0, len(s.udp))
	for _, c := range s.udp {
		udp = append(udp, c)
	}
	s.mu.Unlock()
	for _, c := range udp {
		c.Close()
	}
	// the writer sends what is queued before the device goes away
	close(s.done)
	<-s.flushed
	err := s.dev.Close()
	s.wg.Wait()
	return err
}

func (s *Stack) Stats() Stats {
	return Stats{s.dropped.Load()}
}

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

// sends the prebuilt packets
func (s *Stack) write() {
	defer close(s.flushed)
	for {
		select {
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
