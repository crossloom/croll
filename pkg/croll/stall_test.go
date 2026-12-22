package croll

import (
	"io"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// a link with a delay, so that a window is in flight at any time
type farEnd struct{ *pipeEnd }

func (f farEnd) WritePacket(p []byte) error {
	p = slices.Clone(p)
	time.AfterFunc(time.Millisecond, func() { f.pipeEnd.WritePacket(p) })
	return nil
}

// both directions full and loss: two ends that each wait for the other to take
// an ack used to stop for good, about once in a hundred transfers of this size.
// so there are many, in virtual time, and all have to end
func TestTransfersDoNotStall(t *testing.T) {
	const size = 4 << 20
	transfers := 100
	if testing.Short() { // under the race detector, which is slow
		transfers = 10
	}
	for name, loss := range map[string][2]float64{
		"both ways":   {0.05, 0.05},
		"one way":     {0, 0.05},
		"very lossy":  {0.15, 0.15},
		"nearly none": {0.002, 0.002},
	} {
		t.Run(name, func(t *testing.T) {
			for range transfers {
				t.Run("", func(t *testing.T) {
					t.Parallel()
					synctest.Test(t, func(t *testing.T) { transfer(t, loss, size) })
				})
			}
		})
	}
}

func transfer(t *testing.T, loss [2]float64, size int) {
	a, b := newPipe(chaos{})
	a.chaos.loss, b.chaos.loss = loss[0], loss[1]
	if loss[0] > 0.1 {
		size /= 32
	}
	cfg := testConfig()
	cfg.RecvBuffer, cfg.SendBuffer = 1<<20, 1<<20
	client, err := New(farEnd{a}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serve(echo)(&cfg)
	server, err := New(farEnd{b}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c := dial(t, client, from4, to4)
	c.SetDeadline(time.Now().Add(5 * time.Minute))
	go func() {
		c.Write(random(size))
		c.CloseWrite()
	}()
	if n, err := io.Copy(io.Discard, c); err != nil || n != int64(size) {
		t.Fatalf("%d of %d bytes, %v; client %+v, server %+v", n, size, err, client.Stats(), server.Stats())
	}
}
