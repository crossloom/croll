package croll

import (
	"fmt"
	"os"
	"runtime/metrics"
	"testing"
	"time"
)

// far more than the tests need
const memoryLimit = 1 << 30

// broken code, which mutation testing makes on purpose, may send or deliver
// without end. the tests then have to fail before the system runs out of memory
// and kills something else
func TestMain(m *testing.M) {
	go func() {
		s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
		for range time.Tick(20 * time.Millisecond) {
			if metrics.Read(s); s[0].Value.Uint64() > memoryLimit {
				fmt.Fprintln(os.Stderr, "the tests use too much memory")
				os.Exit(2)
			}
		}
	}()
	os.Exit(m.Run())
}
