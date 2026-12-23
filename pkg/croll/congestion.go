package croll

import "math"

// window in bytes. slow start and reno per rfc 5681, cubic per rfc 9438
type congestion struct {
	cwnd     int
	ssthresh int
	mss      int
	cubic    bool

	wmax   float64 // segments, before the last reduction
	west   float64 // segments, what reno would have
	k      float64 // seconds to get back to wmax
	epoch  int64   // start of this avoidance phase, 0 none
	credit int     // acked bytes not yet turned into window
}

const (
	cubicC    = 0.4
	cubicBeta = 0.7
	maxCwnd   = 1 << 30
	// rfc 6928
	initialSegments = 10
)

func (c *congestion) init(mss int, cubic bool) {
	*c = congestion{cwnd: initialSegments * mss, ssthresh: maxCwnd, mss: mss, cubic: cubic}
}

// acked new bytes outside recovery while the window was in use
func (c *congestion) ack(acked int, now, srtt int64) {
	if c.cwnd < c.ssthresh {
		c.cwnd = min(c.cwnd+acked, maxCwnd)
		return
	}
	c.credit += acked
	if !c.cubic {
		if c.credit >= c.cwnd {
			c.credit -= c.cwnd
			c.cwnd = min(c.cwnd+c.mss, maxCwnd)
		}
		return
	}
	w := float64(c.cwnd) / float64(c.mss)
	if c.epoch == 0 {
		c.epoch, c.west = now, w
		if c.wmax < w {
			c.wmax, c.k = w, 0
		} else {
			c.k = math.Cbrt((c.wmax - w) / cubicC)
		}
	}
	t := float64(now-c.epoch+srtt)/1e9 - c.k
	target := min(cubicC*t*t*t+c.wmax, 1.5*w)
	segs := float64(acked) / float64(c.mss)
	c.west += 3 * (1 - cubicBeta) / (1 + cubicBeta) * segs / w
	if target < c.west {
		target = c.west
	}
	// bytes of ack for one more segment of window
	need := 100 * c.cwnd
	if target > w {
		need = int(float64(c.cwnd) / (target - w))
	}
	need = max(need, c.mss)
	if c.credit >= need {
		c.cwnd = min(c.cwnd+c.credit/need*c.mss, maxCwnd)
		c.credit %= need
	}
}

// a loss was detected with flight bytes outstanding
func (c *congestion) loss(flight int) {
	beta := 0.5
	if c.cubic {
		beta = cubicBeta
		w := float64(c.cwnd) / float64(c.mss)
		if w < c.wmax {
			c.wmax = w * (1 + cubicBeta) / 2 // fast convergence
		} else {
			c.wmax = w
		}
		c.epoch = 0
	}
	c.ssthresh = max(int(float64(min(flight, c.cwnd))*beta), 2*c.mss)
	c.cwnd = c.ssthresh
	c.credit = 0
}

// segments became smaller; the window in bytes stays
func (c *congestion) resize(mss int) {
	f := float64(c.mss) / float64(mss)
	c.wmax, c.west = c.wmax*f, c.west*f
	c.mss = mss
	c.cwnd, c.ssthresh = max(c.cwnd, mss), max(c.ssthresh, 2*mss)
	c.epoch = 0
}

// the retransmission timer fired
func (c *congestion) timeout(flight int, first bool) {
	if first {
		c.loss(flight)
	}
	c.cwnd = c.mss
}
