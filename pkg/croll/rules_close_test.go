package croll

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// the connection is forgotten
func gone(t *testing.T, p *peer) {
	t.Helper()
	synctest.Wait()
	p.s.mu.RLock()
	defer p.s.mu.RUnlock()
	if n := len(p.s.tcp); n != 0 {
		t.Fatalf("%d connections left", n)
	}
}

func alive(t *testing.T, p *peer) {
	t.Helper()
	p.s.mu.RLock()
	defer p.s.mu.RUnlock()
	if len(p.s.tcp) != 1 {
		t.Fatal("connection is gone")
	}
}

func TestActiveClose(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		c.Close()
		p.expect(fin|ack, 1, 1, 0)
		p.send(seg{seq: 1, ack: 2})
		p.quiet()
		alive(t, p) // fin-wait-2
		p.send(seg{flags: fin, seq: 1, ack: 2})
		p.expect(ack, 2, 2, 0)
		gone(t, p)
	})
}

func TestPassiveClose(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{flags: fin, seq: 1, ack: 1})
		p.expect(ack, 1, 2, 0)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("got %v", err)
		}
		// half closed: we can still send
		write(c, 10)
		p.expect(ack, 1, 2, 10)
		p.send(seg{seq: 2, ack: 11})
		c.Close()
		p.expect(fin|ack, 11, 2, 0)
		alive(t, p)
		p.send(seg{seq: 2, ack: 12})
		gone(t, p)
		p.quiet()
	})
}

func TestSimultaneousClose(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		c.CloseWrite()
		p.expect(fin|ack, 1, 1, 0)
		p.send(seg{flags: fin, seq: 1, ack: 1}) // crossed
		p.expect(ack, 2, 2, 0)
		alive(t, p)
		p.send(seg{seq: 2, ack: 2})
		gone(t, p)
	})
}

func TestFinRidesOnTheLastData(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.window, p.ws = 100, -1
		c := p.open()
		write(c, 100)
		p.expect(ack, 1, 1, 100)
		c.CloseWrite()
		p.quiet() // no room for the fin
		p.send(seg{seq: 1, ack: 101, wnd: 100})
		p.expect(fin|ack, 101, 1, 0)
		if _, err := c.Write([]byte("x")); !errors.Is(err, syscall.EPIPE) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestLostFinIsRetransmitted(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.sackOK = false // no tail loss probe in the way
		c := p.open()
		c.Close()
		p.expect(fin|ack, 1, 1, 0)
		p.is(p.after(200*time.Millisecond), fin|ack, 1, 1, 0)
	})
}

func TestOutOfOrderFin(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{flags: fin, seq: 4, ack: 1, data: []byte("def")})
		p.expect(ack, 1, 1, 0)
		p.send(seg{seq: 1, ack: 1, data: []byte("abc")})
		p.expect(ack, 1, 8, 0)
		if b, err := io.ReadAll(c); err != nil || string(b) != "abcdef" {
			t.Fatalf("%q %v", b, err)
		}
	})
}

func TestFinWait2Expires(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		c.Close()
		p.expect(fin|ack, 1, 1, 0)
		p.send(seg{seq: 1, ack: 2})
		time.Sleep(59 * time.Second)
		alive(t, p)
		time.Sleep(2 * time.Second)
		p.expect(rst|ack, 2, 1, 0)
		gone(t, p)
	})
}

func timeWaited(f func(t *testing.T, p *peer, c *TCPConn)) func(*testing.T) {
	return func(t *testing.T) {
		script(t, func(t *testing.T, p *peer) {
			c := p.open()
			c.Close()
			p.expect(fin|ack, 1, 1, 0)
			p.send(seg{flags: fin, seq: 1, ack: 2})
			p.expect(ack, 2, 2, 0)
			f(t, p, c)
		}, withConfig(func(c *Config) { c.TimeWait = 30 * time.Second }))
	}
}

func TestTimeWaitState(t *testing.T) {
	t.Run("answers a repeated fin", timeWaited(func(t *testing.T, p *peer, _ *TCPConn) {
		p.send(seg{flags: fin, seq: 1, ack: 2})
		p.expect(ack, 2, 2, 0)
	}))
	t.Run("expires", timeWaited(func(t *testing.T, p *peer, _ *TCPConn) {
		time.Sleep(29 * time.Second)
		alive(t, p)
		time.Sleep(2 * time.Second)
		gone(t, p)
	}))
	// rfc 6191: the peer may reuse the port before the wait is over
	t.Run("gives way to a new syn", timeWaited(func(t *testing.T, p *peer, _ *TCPConn) {
		req := make(chan *TCPRequest, 1)
		p.s.cfg.TCP = func(r *TCPRequest) { req <- r }
		p.send(seg{flags: syn, seq: 5000, ws: 7})
		synctest.Wait()
		if len(req) != 1 {
			t.Fatal("the new syn was not taken")
		}
		(<-req).Reject()
	}))
}

func TestCloseWithUnreadDataResets(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 1, data: []byte("unread")})
		p.recv()
		c.Close()
		p.expect(rst|ack, 1, 7, 0)
		gone(t, p)
	})
}

func TestDataAfterCloseResets(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		c.Close()
		p.expect(fin|ack, 1, 1, 0)
		p.send(seg{seq: 1, ack: 2, data: []byte("too late")})
		if g := p.recv(); g.flags&rst == 0 {
			t.Fatalf("got %s", g)
		}
		gone(t, p)
	})
}

// rfc 5961: only the exact sequence number resets; a near miss is challenged
func TestResetNeedsExactSequence(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{flags: rst, seq: 100}) // in the window
		p.expect(ack, 1, 1, 0)
		p.send(seg{flags: rst, seq: 1 << 30}) // outside: ignored
		p.quiet()
		p.send(seg{flags: syn, seq: 100, ws: 7}) // a syn is challenged too
		p.expect(ack, 1, 1, 0)
		alive(t, p)
		p.send(seg{flags: rst, seq: 1})
		p.quiet()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("got %v", err)
		}
		gone(t, p)
	})
}

func TestAckOfUnsentDataIsIgnored(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 500, data: []byte("x")})
		p.expect(ack, 1, 1, 0)
		if len(readAll(t, c)) != 0 {
			t.Fatal("took data with it")
		}
	})
}

// rfc 7323 5: an old duplicate with an old timestamp is thrown away
func TestPAWS(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.send(seg{seq: 1, ack: 1, ts: true, tsVal: 5, data: []byte("old")})
		p.expect(ack, 1, 1, 0)
		if len(readAll(t, c)) != 0 {
			t.Fatal("delivered")
		}
		p.send(seg{seq: 1, ack: 1, data: []byte("new")})
		p.expect(ack, 1, 4, 0)
	})
}

func TestLocalAbortAndClosedErrors(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		c := p.open()
		p.s.Close()
		p.expect(rst|ack, 1, 1, 0)
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read %v", err)
		}
		if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write %v", err)
		}
	})
}
