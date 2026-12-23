package croll

import (
	"math"
	"testing"
	"time"
)

// window arithmetic on its own, against the formulas of rfc 5681 and 9438

const m = 1000 // mss

func avoiding(cubic bool, segments int) *congestion {
	c := new(congestion)
	c.init(m, cubic)
	c.cwnd, c.ssthresh = segments*m, segments*m
	return c
}

func TestSlowStart(t *testing.T) {
	c := new(congestion)
	c.init(m, true)
	if c.cwnd != 10*m {
		t.Fatalf("initial window %d", c.cwnd)
	}
	c.ack(3*m, 1, 0)
	if c.cwnd != 13*m {
		t.Fatalf("window %d: slow start adds what was acked", c.cwnd)
	}
}

// reno adds one segment per window acked, carrying the remainder
func TestRenoAvoidance(t *testing.T) {
	c := avoiding(false, 10)
	for i, want := range []int{10, 10, 10, 11, 11, 11, 12} {
		c.ack(3*m, int64(i), 0)
		if c.cwnd != want*m {
			t.Fatalf("after %d acks of 3 segments: %d, want %d segments", i+1, c.cwnd, want)
		}
	}
}

func TestLossReduction(t *testing.T) {
	for _, tc := range []struct {
		cubic        bool
		cwnd, flight int
		want         int
	}{
		{false, 100, 100, 50},
		{true, 100, 100, 70},
		{true, 100, 60, 42}, // only what was in use counts
		{false, 100, 1, 2},  // never below two segments
		{true, 2, 2, 2},
	} {
		c := avoiding(tc.cubic, tc.cwnd)
		c.loss(tc.flight * m)
		if c.cwnd != tc.want*m || c.ssthresh != tc.want*m {
			t.Fatalf("%+v: cwnd %d ssthresh %d", tc, c.cwnd, c.ssthresh)
		}
	}
}

func TestTimeoutWindow(t *testing.T) {
	c := avoiding(true, 100)
	c.timeout(100*m, true)
	if c.cwnd != m || c.ssthresh != 70*m {
		t.Fatalf("cwnd %d ssthresh %d", c.cwnd, c.ssthresh)
	}
	c.timeout(m, false) // a repeated timeout keeps the threshold
	if c.cwnd != m || c.ssthresh != 70*m {
		t.Fatalf("cwnd %d ssthresh %d", c.cwnd, c.ssthresh)
	}
}

// rfc 9438 4.7: a loss below the previous peak lowers the peak further
func TestCubicFastConvergence(t *testing.T) {
	c := avoiding(true, 100)
	c.loss(100 * m)
	if c.wmax != 100 {
		t.Fatalf("wmax %v", c.wmax)
	}
	c.loss(70 * m) // at 70, under 100
	if math.Abs(c.wmax-70*(1+0.7)/2) > 1e-9 {
		t.Fatalf("wmax %v", c.wmax)
	}
}

// W(t) = 0.4 (t-K)^3 + Wmax: concave up to the old window at K, convex after
func TestCubicCurve(t *testing.T) {
	const rtt = int64(100 * time.Millisecond)
	for _, peak := range []int{400, 1000} {
		c := avoiding(true, peak)
		c.loss(peak * m)
		k := math.Cbrt(float64(peak) * 0.3 / 0.4)
		now := int64(time.Second)
		check := func(at float64) {
			t.Helper()
			for float64(now-int64(time.Second))/1e9 < at {
				// a window's worth of acks, one segment each
				for range c.cwnd / m {
					c.ack(m, now, rtt)
				}
				now += rtt
			}
			t1 := float64(now-int64(time.Second)) / 1e9
			want := 0.4*math.Pow(t1-k, 3) + float64(peak)
			if got := float64(c.cwnd / m); math.Abs(got-want) > 0.03*want {
				t.Fatalf("peak %d at %.1fs: %v segments, want %.0f", peak, t1, got, want)
			}
		}
		check(k / 2)
		check(k)
		check(k + 3)
	}
}

// with a small window and a long wait cubic is slower than reno, and then it
// must do as reno does, rfc 9438 4.3
func TestCubicRenoFriendly(t *testing.T) {
	c := avoiding(true, 10)
	c.loss(10 * m)
	now := int64(time.Second)
	for range 20 {
		for range c.cwnd / m {
			c.ack(m, now, int64(time.Millisecond))
		}
		now += int64(time.Millisecond)
	}
	// 3(1-b)/(1+b) = 0.53 segments per round trip from 7
	if got := c.cwnd / m; got < 15 || got > 18 {
		t.Fatalf("%d segments after 20 round trips", got)
	}
}

// rfc 6298
func TestRTTEstimator(t *testing.T) {
	script(t, func(t *testing.T, p *peer) {
		p.rtt = 400 * time.Millisecond
		c := p.open()
		check := func(srtt, rttvar, rto time.Duration) {
			t.Helper()
			locked(c, func() {
				if c.srtt != int64(srtt) || c.rttvar != int64(rttvar) || c.rto != int64(rto) {
					t.Fatalf("srtt %v rttvar %v rto %v", time.Duration(c.srtt), time.Duration(c.rttvar), time.Duration(c.rto))
				}
			})
		}
		check(400*time.Millisecond, 200*time.Millisecond, 1200*time.Millisecond)
		write(c, 10)
		p.recv()
		time.Sleep(800 * time.Millisecond)
		p.send(seg{seq: 1, ack: 11})
		// rttvar = 3/4 200 + 1/4 |400-800|, srtt = 7/8 400 + 1/8 800
		check(450*time.Millisecond, 250*time.Millisecond, 1450*time.Millisecond)
		// a retransmitted segment is not timed
		locked(c, func() { c.sackOK = false }) // no tail loss probe
		write(c, 10)
		p.recv()
		p.after(1450 * time.Millisecond)
		p.send(seg{seq: 1, ack: 21})
		locked(c, func() {
			if c.srtt != int64(450*time.Millisecond) {
				t.Fatalf("srtt %v", time.Duration(c.srtt))
			}
		})
	})
}

// smaller segments, the same window: in bytes nothing moves, and cubic, which
// counts in segments, aims for the same number of bytes as before
func TestResizeKeepsTheWindow(t *testing.T) {
	c := avoiding(true, 100)
	c.loss(100 * m)
	c.west, c.epoch = 70, 1
	c.resize(m / 2)
	if c.cwnd != 70*m || c.ssthresh != 70*m || c.mss != m/2 || c.wmax != 200 || c.west != 140 || c.epoch != 0 {
		t.Fatalf("%+v", c)
	}
	c = avoiding(true, 1)
	c.ssthresh = 1
	c.resize(2 * m) // never under one segment, the threshold never under two
	if c.cwnd != 2*m || c.ssthresh != 4*m {
		t.Fatalf("%+v", c)
	}
}
