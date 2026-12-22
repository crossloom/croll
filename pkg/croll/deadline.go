package croll

import (
	"sync"
	"time"
)

// a settable deadline as a channel that closes when it passes; the zero value
// has none
type deadline struct {
	mu    sync.Mutex
	timer *time.Timer
	ch    chan struct{}
}

func (d *deadline) wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ch == nil {
		d.ch = make(chan struct{})
	}
	return d.ch
}

func (d *deadline) expired() bool { return closed(d.wait()) }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ch == nil {
		d.ch = make(chan struct{})
	}
	if d.timer != nil && !d.timer.Stop() {
		<-d.ch // the callback is running: let it close the channel
	}
	d.timer = nil
	passed := closed(d.ch)
	if !t.IsZero() && time.Until(t) <= 0 {
		if !passed {
			close(d.ch)
		}
		return
	}
	if passed {
		d.ch = make(chan struct{})
	}
	if !t.IsZero() {
		ch := d.ch
		d.timer = time.AfterFunc(time.Until(t), func() { close(ch) })
	}
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
