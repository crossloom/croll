package croll

import "slices"

// [start, end) of sequence space
type span struct{ start, end seq }

// disjoint non-adjacent spans in order: the sack scoreboard of the sender and
// the out-of-order data of the receiver. both live within one window, so
// sequence comparison orders them
type spans []span

// more holes than this are not remembered
const maxSpans = 256

// merges p in; false when the list is full and p would add an entry
func (l *spans) add(p span) bool {
	s := *l
	i := 0
	for i < len(s) && s[i].end.lt(p.start) {
		i++
	}
	j := i
	for j < len(s) && s[j].start.le(p.end) {
		if s[j].start.lt(p.start) {
			p.start = s[j].start
		}
		p.end = seqMax(p.end, s[j].end)
		j++
	}
	if i == j {
		if len(s) >= maxSpans {
			return false
		}
		*l = slices.Insert(s, i, p)
		return true
	}
	s[i] = p
	*l = slices.Delete(s, i+1, j)
	return true
}

// forgets everything below q
func (l *spans) trim(q seq) {
	s := *l
	i := 0
	for i < len(s) && s[i].end.le(q) {
		i++
	}
	s = slices.Delete(s, 0, i)
	if len(s) > 0 && s[0].start.lt(q) {
		s[0].start = q
	}
	*l = s
}

// the span holding q, or else the first one after it
func (l spans) next(q seq) (span, bool) {
	for _, p := range l {
		if p.end.gt(q) {
			return p, true
		}
	}
	return span{}, false
}

// bytes covered
func (l spans) size() int {
	n := 0
	for _, p := range l {
		n += int(p.end - p.start)
	}
	return n
}
