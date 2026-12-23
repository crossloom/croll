package croll

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func accepting(p *peer) (conn chan *TCPConn, errc chan error) {
	conn, errc = make(chan *TCPConn, 1), make(chan error, 1)
	p.s.cfg.TCP = func(r *TCPRequest) {
		c, err := r.Accept()
		conn <- c
		errc <- err
	}
	return
}

func TestSynAckOffersWhatWasOffered(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		accepting(p)
		p.send(seg{flags: syn, mss: 1460, ws: 7, sackOK: true})
		g := p.expect(syn|ack, 0, 1, 0)
		// 256 KiB needs a shift of 3 to fit sixteen bits
		if g.mss != 1460 || g.ws != 3 || !g.sackOK || !g.ts || g.tsEcr != 101 || g.wnd != 0xffff {
			t.Fatalf("mss %d ws %d sack %v ts %v ecr %d wnd %d", g.mss, g.ws, g.sackOK, g.ts, g.tsEcr, g.wnd)
		}
	})
}

func TestSynAckLeavesOutWhatWasNotOffered(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.ts = false
		accepting(p)
		p.send(seg{flags: syn, mss: 1460, ws: -1})
		g := p.expect(syn|ack, 0, 1, 0)
		if g.ws != -1 || g.sackOK || g.ts {
			t.Fatalf("ws %d sack %v ts %v", g.ws, g.sackOK, g.ts)
		}
	})
}

func TestSynAckMSSOverIPv6(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.src, p.dst = peer6, stack6
		accepting(p)
		p.send(seg{flags: syn, mss: 1440, ws: 7})
		if g := p.expect(syn|ack, 0, 1, 0); g.mss != 1440 {
			t.Fatalf("mss %d", g.mss)
		}
	})
}

func TestNoSynAckBeforeAccept(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		req := make(chan *TCPRequest, 2)
		p.s.cfg.TCP = func(r *TCPRequest) { req <- r }
		p.send(seg{flags: syn, ws: 7})
		time.Sleep(10 * time.Second)
		p.send(seg{flags: syn, ws: 7}) // the peer tries again
		p.quiet()
		if len(req) != 1 {
			t.Fatalf("%d requests for one connection", len(req))
		}
		(<-req).Reject()
		p.expect(rst|ack, p.abs(0), 1, 0)
		p.quiet()
	})
}

func TestRstCancelsPendingRequest(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		req := make(chan *TCPRequest, 1)
		p.s.cfg.TCP = func(r *TCPRequest) { req <- r }
		p.send(seg{flags: syn, ws: 7})
		r := <-req
		p.send(seg{flags: rst, seq: 1})
		if _, err := r.Accept(); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("got %v", err)
		}
		p.quiet()
	})
}

func TestSynAckRetransmitsWithBackoffThenGivesUp(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		_, errc := accepting(p)
		p.send(seg{flags: syn, ws: 7})
		p.expect(syn|ack, 0, 1, 0)
		for _, wait := range []time.Duration{1, 2, 4, 8, 16, 32} {
			p.is(p.after(wait*time.Second), syn|ack, 0, 1, 0)
		}
		time.Sleep(61 * time.Second)
		if err := <-errc; !errors.Is(err, syscall.ETIMEDOUT) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestRepeatedSynGetsSynAckAgain(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		accepting(p)
		p.send(seg{flags: syn, ws: 7})
		p.expect(syn|ack, 0, 1, 0)
		p.send(seg{flags: syn, ws: 7})
		p.expect(syn|ack, 0, 1, 0)
	})
}

func TestWrongAckDuringHandshake(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		conn, _ := accepting(p)
		p.send(seg{flags: syn, ws: 7})
		p.expect(syn|ack, 0, 1, 0)
		p.send(seg{seq: 1, ack: 999})
		if g := p.recv(); g.flags != rst || g.seq != 999 {
			t.Fatalf("got %s, want rst with the offending ack as seq", g)
		}
		if len(conn) != 0 {
			t.Fatal("accepted on a wrong ack")
		}
		p.send(seg{seq: 1, ack: 1})
		if c := <-conn; c == nil {
			t.Fatal("the right ack did not open it")
		}
	})
}

// dial runs the active side: the script answers the stack's syn
func dialing(p *peer) (chan error, seg) {
	p.t.Helper()
	res := make(chan error, 1)
	go func() {
		_, err := p.s.Dial(context.Background(), stackAddr, peerAddr)
		res <- err
	}()
	p.src, p.dst = peerAddr, stackAddr
	return res, p.recv()
}

func TestDialSyn(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		res, g := dialing(p)
		if g.flags != syn|ece|cwr || g.seq != 0 || g.mss != 1460 || g.ws != 3 || !g.sackOK || !g.ts {
			t.Fatalf("got %s mss %d ws %d", g, g.mss, g.ws)
		}
		p.send(seg{flags: syn | ack, ack: 1, mss: 1460, ws: 7, sackOK: true})
		p.expect(ack, 1, 1, 0)
		if err := <-res; err != nil {
			t.Fatal(err)
		}
	})
}

func TestDialRefused(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		res, _ := dialing(p)
		p.send(seg{flags: rst | ack, ack: 1})
		var op *net.OpError
		if err := <-res; !errors.Is(err, syscall.ECONNREFUSED) || !errors.As(err, &op) {
			t.Fatalf("got %v", err)
		}
	})
}

// an rst that does not ack our syn is not for us, rfc 9293 3.10.7.3
func TestDialIgnoresBlindReset(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		res, _ := dialing(p)
		p.send(seg{flags: rst | ack, ack: 77})
		p.send(seg{flags: rst})
		synctest.Wait()
		if len(res) != 0 {
			t.Fatalf("dial ended: %v", <-res)
		}
		p.send(seg{flags: syn | ack, ack: 77})
		if g := p.recv(); g.flags != rst || g.seq != 77 {
			t.Fatalf("got %s", g)
		}
	})
}

func TestStrayPackets(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.send(seg{seq: 5, ack: 9})
		if g := p.recv(); g.flags != rst || g.seq != 9 {
			t.Fatalf("stray ack: got %s", g)
		}
		p.inject(p.encode(seg{flags: fin, seq: 5, ws: -1, data: []byte("abc")}))
		p.expect(rst|ack, p.abs(0), 9, 0) // seq + data + fin
		p.send(seg{flags: rst, seq: 5})
		p.quiet()
		// no handler: a syn is refused
		p.send(seg{flags: syn, seq: 0, ws: 7})
		p.expect(rst|ack, p.abs(0), 1, 0)
	})
}

func TestBadPacketsAreDropped(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		good := p.encode(seg{flags: ack, seq: 1, ack: 1, ws: -1, data: []byte("x")})
		for _, at := range []int{8, len(good) - 1} { // ip ttl, tcp payload
			bad := append([]byte(nil), good...)
			bad[at] ^= 1
			p.inject(bad)
		}
		p.quiet()
		if d := p.s.Stats().Dropped; d != 2 {
			t.Fatalf("dropped %d", d)
		}
		p.inject(good)
		p.recv()
	})
}
