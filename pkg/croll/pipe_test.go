package croll

import (
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// how a link between two stacks mistreats packets
type chaos struct {
	loss, dup, reorder float64
}

// one end of an in-memory link
type pipeEnd struct {
	in    chan []byte
	peer  *pipeEnd
	done  chan struct{}
	once  sync.Once
	chaos chaos
	cut   atomic.Bool // drop everything from now on
}

func newPipe(c chaos) (*pipeEnd, *pipeEnd) {
	a := &pipeEnd{in: make(chan []byte, 4096), done: make(chan struct{}), chaos: c}
	b := &pipeEnd{in: make(chan []byte, 4096), done: make(chan struct{}), chaos: c}
	a.peer, b.peer = b, a
	return a, b
}

func (p *pipeEnd) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-p.in:
		return copy(buf, pkt), nil
	case <-p.done:
		return 0, io.EOF
	}
}

func (p *pipeEnd) send(pkt []byte) {
	select {
	case p.peer.in <- pkt:
	case <-p.peer.done:
	default: // a full queue drops, like a router
	}
}

func (p *pipeEnd) WritePacket(pkt []byte) error {
	pkt = slices.Clone(pkt)
	if p.cut.Load() || rand.Float64() < p.chaos.loss {
		return nil
	}
	if rand.Float64() < p.chaos.dup {
		p.send(slices.Clone(pkt))
	}
	if rand.Float64() < p.chaos.reorder {
		time.AfterFunc(time.Duration(rand.IntN(2000))*time.Microsecond, func() { p.send(pkt) })
		return nil
	}
	p.send(pkt)
	return nil
}

func (p *pipeEnd) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

// a link that takes packets in parts and finishes their checksum, like a tun
// device with offload
type offloadEnd struct{ *pipeEnd }

func (p offloadEnd) WriteOffload(parts [][]byte, o Offload) error {
	pkt := slices.Concat(parts...)
	at := int(o.CsumStart) + int(o.CsumOffset)
	be.PutUint16(pkt[at:], checksum(pkt[o.CsumStart:], 0))
	return p.WritePacket(pkt)
}

func testConfig() Config {
	return Config{MTU: 1500, RecvBuffer: 256 << 10, SendBuffer: 256 << 10, Congestion: Cubic}
}

// two stacks joined by a link; setup edits the config of the accepting one
func pair(t testing.TB, c chaos, mtu uint32, setup func(*Config)) (client, server *Stack) {
	t.Helper()
	a, b := newPipe(c)
	cfg := testConfig()
	cfg.MTU = mtu
	client, err := New(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(&cfg)
	}
	server, err = New(b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}
