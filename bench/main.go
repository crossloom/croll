// compares croll with gvisor netstack as configured by crossloom. the kernel
// drives the stack under test through a tun device from a child process, so cpu
// time is that of the stack alone. needs its own network namespace:
//
//	go build -o /tmp/crollbench . && unshare -Urn /tmp/crollbench
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/crossloom/croll/pkg/croll"
	"github.com/crossloom/croll/tun"
)

const (
	target = "203.0.113.7:443"
	ifName = "bench0"
)

var (
	client   = flag.String("client", "", "internal: run a workload")
	parallel = flag.Int("parallel", 1, "internal: connections of the workload")
	duration = flag.Duration("duration", 3*time.Second, "length of one run")
	runs     = flag.Int("runs", 3, "runs of each case, the median is reported")
	stacks   = flag.String("stacks", "croll,gvisor", "stacks to run")
	offloads = flag.String("offload", "off,on", "device offload settings to run")
	cases    = flag.String("cases", "up1,up8,down1,down8,rr,crr,mem,membulk", "workloads to run")
	mtu      = flag.Int("mtu", 1500, "device mtu")
	netem    = flag.String("netem", "", "netem arguments for packets from the kernel")
	loss     = flag.Float64("loss", 0, "share of packets from the stack to drop")
	profile  = flag.String("cpuprofile", "", "write a cpu profile of the stack")
)

type result struct {
	Value, P99, CPU float64
}

func main() {
	flag.Parse()
	var err error
	switch {
	case *client != "":
		err = workload(*client)
	case os.Getenv("BENCH_STACK") != "":
		err = serveOne(os.Getenv("BENCH_STACK"), os.Getenv("BENCH_OFFLOAD") == "on", os.Getenv("BENCH_CASE"))
	default:
		err = matrix()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var workloads = map[string]struct {
	kind     string
	parallel int
	unit     string
}{
	"up1":   {"up", 1, "mbit/s"},
	"up8":   {"up", 8, "mbit/s"},
	"down1": {"down", 1, "mbit/s"},
	"down8": {"down", 8, "mbit/s"},
	"rr":    {"rr", 1, "p50 µs"},
	"crr":   {"crr", 8, "conn/s"},
	"mem":   {"mem", 1000, "KiB/conn"},
	// the same after 4 MB each way and 12 quiet seconds
	"membulk": {"membulk", 100, "KiB/conn"},
}

// every run is a fresh process, so one stack's heap and timers do not reach the
// next one
func matrix() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Println("| case | offload | stack | median | min–max | p99 µs | stack cpu |")
	fmt.Println("|---|---|---|---|---|---|---|")
	for _, name := range strings.Split(*cases, ",") {
		for _, off := range strings.Split(*offloads, ",") {
			results := map[string][]result{}
			// stacks take turns, so drift of the machine hits both
			for range *runs {
				for _, st := range strings.Split(*stacks, ",") {
					cmd := exec.Command(self, os.Args[1:]...)
					cmd.Env = append(os.Environ(), "BENCH_STACK="+st, "BENCH_OFFLOAD="+off, "BENCH_CASE="+name)
					cmd.Stderr = os.Stderr
					out, err := cmd.Output()
					if err != nil {
						return fmt.Errorf("%s %s %s: %w", name, off, st, err)
					}
					var r result
					if err := json.Unmarshal(out, &r); err != nil {
						return fmt.Errorf("%s %s %s: %q: %w", name, off, st, out, err)
					}
					results[st] = append(results[st], r)
				}
			}
			for _, st := range strings.Split(*stacks, ",") {
				rs := results[st]
				slices.SortFunc(rs, func(a, b result) int { return int(a.Value*1000) - int(b.Value*1000) })
				r := rs[len(rs)/2]
				p99, cpu := "", ""
				if r.P99 > 0 {
					p99 = fmt.Sprintf("%.0f", r.P99)
				}
				switch {
				case r.CPU == 0:
				case strings.HasPrefix(name, "up"), strings.HasPrefix(name, "down"):
					cpu = fmt.Sprintf("%.2f s/GB", r.CPU)
				default:
					cpu = fmt.Sprintf("%.0f µs/op", r.CPU)
				}
				spread := ""
				if len(rs) > 1 {
					spread = fmt.Sprintf("%.0f–%.0f", rs[0].Value, rs[len(rs)-1].Value)
				}
				fmt.Printf("| %s | %s | %s | %.0f %s | %s | %s | %s |\n", name, off, st, r.Value, workloads[name].unit, spread, p99, cpu)
			}
		}
	}
	return nil
}

type lossy struct{ croll.Device }

func (l lossy) WritePacket(p []byte) error {
	if rand.Float64() < *loss {
		return nil
	}
	return l.Device.WritePacket(p)
}

type lossyOffload struct{ lossy }

func (l lossyOffload) WriteOffload(p [][]byte, o croll.Offload) error {
	if rand.Float64() < *loss {
		return nil
	}
	return l.Device.(croll.Offloader).WriteOffload(p, o)
}

func sh(cmd string) error {
	f := strings.Fields(cmd)
	if out, err := exec.Command(f[0], f[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", cmd, err, out)
	}
	return nil
}

func cpuTime() time.Duration {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func memory() uint64 {
	for range 3 {
		runtime.GC()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc + m.StackInuse
}

// one stack, one workload
func serveOne(st string, offload bool, name string) error {
	dev, err := tun.Open(ifName, offload)
	if err != nil {
		return err
	}
	if *loss > 0 {
		if offload {
			dev = lossyOffload{lossy{dev}}
		} else {
			dev = lossy{dev}
		}
	}
	for _, c := range []string{
		"ip link set " + ifName + " up mtu " + fmt.Sprint(*mtu),
		"ip addr add 10.9.0.1/24 dev " + ifName,
		"ip route add 203.0.113.0/24 dev " + ifName,
	} {
		if err := sh(c); err != nil {
			return err
		}
	}
	if *netem != "" {
		if err := sh("tc qdisc add dev " + ifName + " root netem " + *netem); err != nil {
			return err
		}
	}
	start := startCroll
	if st == "gvisor" {
		start = startGvisor
	}
	for name, v := range map[string]string{"ip_local_port_range": "1024 65535", "tcp_tw_reuse": "1"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/"+name, []byte(v), 0o644); err != nil {
			return err
		}
	}
	if err := sh("ip link set lo up"); err != nil {
		return err
	}
	before := memory()
	if err := start(dev, uint32(*mtu), offload, serve); err != nil {
		return err
	}
	w := workloads[name]
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "-client", w.kind, "-parallel", fmt.Sprint(w.parallel), "-duration", duration.String())
	cmd.Env = slices.DeleteFunc(os.Environ(), func(s string) bool { return strings.HasPrefix(s, "BENCH_") })
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if *profile != "" {
		f, err := os.Create(*profile)
		if err != nil {
			return err
		}
		defer f.Close()
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}
	cpu := cpuTime()
	if err := cmd.Start(); err != nil {
		return err
	}
	var r struct {
		Value, P99, Work float64
	}
	if err := json.NewDecoder(out).Decode(&r); err != nil {
		return fmt.Errorf("workload: %w", err)
	}
	res := result{Value: r.Value, P99: r.P99}
	if strings.HasPrefix(name, "mem") {
		// the client holds its connections until stdin closes
		res.Value = float64(memory()-before) / 1024 / float64(w.parallel)
	} else if r.Work > 0 {
		used := cpuTime() - cpu
		if w.kind == "up" || w.kind == "down" {
			res.CPU = used.Seconds() / (r.Work / 1e9)
		} else {
			res.CPU = used.Seconds() * 1e6 / r.Work
		}
	}
	in.Close()
	if err := cmd.Wait(); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

// the first byte says what to do
func serve(c net.Conn) {
	defer c.Close()
	var cmd [1]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil {
		return
	}
	switch cmd[0] {
	case 'u': // count what arrives and report it
		n, _ := io.CopyBuffer(struct{ io.Writer }{io.Discard}, c, make([]byte, 64<<10))
		fmt.Fprint(c, n)
	case 'd':
		buf := make([]byte, 64<<10)
		for {
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	default: // echo, with a small buffer so memory is that of the stack
		io.CopyBuffer(struct{ io.Writer }{c}, struct{ io.Reader }{c}, make([]byte, 512))
	}
}

func connect(cmd byte) (*net.TCPConn, error) {
	c, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(*duration + 30*time.Second))
	if _, err := c.Write([]byte{cmd}); err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// the kernel side, in its own process
func workload(kind string) error {
	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		bytes int64
		times []float64
		first error
	)
	report := func(n int64, t []float64, err error) {
		mu.Lock()
		defer mu.Unlock()
		bytes += n
		times = append(times, t...)
		if first == nil {
			first = err
		}
	}
	begin := time.Now()
	end := begin.Add(*duration)
	var held []net.Conn
	for range *parallel {
		if kind == "mem" || kind == "membulk" {
			c, err := connect('e')
			if err != nil {
				return err
			}
			// some traffic, then idle
			b := make([]byte, 4096)
			if kind == "membulk" {
				b = make([]byte, 4<<20)
			}
			go c.Write(b)
			if _, err := io.ReadFull(c, make([]byte, len(b))); err != nil {
				return err
			}
			held = append(held, c)
			continue
		}
		wg.Go(func() {
			buf := make([]byte, 64<<10)
			switch kind {
			case "up":
				c, err := connect('u')
				if err != nil {
					report(0, nil, err)
					return
				}
				defer c.Close()
				for time.Now().Before(end) {
					if _, err := c.Write(buf); err != nil {
						report(0, nil, err)
						return
					}
				}
				c.CloseWrite()
				var n int64
				_, err = fmt.Fscan(c, &n)
				report(n, nil, err)
			case "down":
				c, err := connect('d')
				if err != nil {
					report(0, nil, err)
					return
				}
				defer c.Close()
				var total int64
				for time.Now().Before(end) {
					n, err := c.Read(buf)
					total += int64(n)
					if err != nil {
						report(total, nil, err)
						return
					}
				}
				report(total, nil, nil)
			case "rr":
				c, err := connect('e')
				if err != nil {
					report(0, nil, err)
					return
				}
				defer c.Close()
				var t []float64
				for time.Now().Before(end) {
					at := time.Now()
					c.Write(buf[:64])
					if _, err := io.ReadFull(c, buf[:64]); err != nil {
						report(0, t, err)
						return
					}
					t = append(t, float64(time.Since(at).Nanoseconds())/1e3)
				}
				report(0, t, nil)
			case "crr":
				var t []float64
				for time.Now().Before(end) {
					at := time.Now()
					c, err := connect('e')
					if err == nil {
						c.Write(buf[:64])
						_, err = io.ReadFull(c, buf[:64])
						c.Close()
					}
					if err != nil {
						report(0, t, err)
						return
					}
					t = append(t, float64(time.Since(at).Nanoseconds())/1e3)
				}
				report(0, t, nil)
			}
		})
	}
	if kind == "membulk" {
		time.Sleep(12 * time.Second)
	}
	wg.Wait()
	if first != nil {
		return first
	}
	elapsed := time.Since(begin).Seconds()
	var value, p99, work float64
	slices.Sort(times)
	switch kind {
	case "up", "down":
		value, work = float64(bytes)*8/1e6/elapsed, float64(bytes)
	case "rr":
		value, p99, work = times[len(times)/2], times[len(times)*99/100], float64(len(times))
	case "crr":
		value, p99, work = float64(len(times))/elapsed, times[len(times)*99/100], float64(len(times))
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]float64{"Value": value, "P99": p99, "Work": work}); err != nil {
		return err
	}
	io.Copy(io.Discard, os.Stdin)
	runtime.KeepAlive(held)
	return nil
}
