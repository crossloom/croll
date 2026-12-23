package croll

import "fmt"

func fmtSeg(flags string, g seg) string {
	return fmt.Sprintf("%sseq %d ack %d len %d wnd %d sack %v", flags, g.seq, g.ack, len(g.data), g.wnd, g.sack)
}
