package croll

import (
	"fmt"
	"io"
	"sync"
	"testing"
)

func BenchmarkChecksum(b *testing.B) {
	for _, n := range []int{40, 1460, 65535} {
		p := random(n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				checksum(p, 0)
			}
		})
	}
}

// a link that reuses its packets, so the benchmark measures the stack
type benchEnd struct {
	in, out chan *[]byte
	done    chan struct{}
	once    sync.Once
}

var packets = sync.Pool{New: func() any { return new([]byte) }}

func (e *benchEnd) ReadPacket(buf []byte) (int, error) {
	select {
	case b := <-e.in:
		n := copy(buf, *b)
		packets.Put(b)
		return n, nil
	case <-e.done:
		return 0, io.EOF
	}
}

func (e *benchEnd) WritePacket(pkt []byte) error {
	b := packets.Get().(*[]byte)
	*b = append((*b)[:0], pkt...)
	select {
	case e.out <- b:
	case <-e.done:
	}
	return nil
}

func (e *benchEnd) Close() error {
	e.once.Do(func() { close(e.done) })
	return nil
}

// two stacks over an in-memory link: the cost of the stack itself, both ends
func BenchmarkTransfer(b *testing.B) {
	for _, mtu := range []uint32{1500, 65535} {
		b.Run(fmt.Sprint(mtu), func(b *testing.B) {
			done := make(chan int64)
			up, down := make(chan *[]byte, 1024), make(chan *[]byte, 1024)
			cfg := testConfig()
			cfg.MTU = mtu
			client, err := New(&benchEnd{in: down, out: up, done: make(chan struct{})}, cfg)
			if err != nil {
				b.Fatal(err)
			}
			defer client.Close()
			serve(func(c *TCPConn) {
				n, _ := io.Copy(io.Discard, c)
				done <- n
				c.Close()
			})(&cfg)
			server, err := New(&benchEnd{in: up, out: down, done: make(chan struct{})}, cfg)
			if err != nil {
				b.Fatal(err)
			}
			defer server.Close()
			c := dial(b, client, from4, to4)
			defer c.Close()
			buf := make([]byte, 64<<10)
			b.SetBytes(int64(len(buf)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
			c.CloseWrite()
			<-done
		})
	}
}
