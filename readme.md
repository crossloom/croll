<div align="center">

<img src="asset/logo.svg" alt="croll logo" width="125">

<a href="https://count.owenewans.org/crossloom/croll?plain&notitle"><img src="https://count.owenewans.org/crossloom/croll?plain&notitle" alt="repository stats"></a>

</div>

## what

userspace tcp/ip stack for tun devices, the replacement for gvisor netstack in [crossloom](https://github.com/crossloom/crossloom). pure go, builds without cgo, ends tcp and udp over ipv4 and ipv6 for any destination and hands every flow over as a `net.Conn`. details in [man](man), numbers against gvisor in [bench/results.md](bench/results.md)

```go
dev, err := tun.Open("tun0", true)
if err != nil {
	return err
}
stack, err := croll.New(dev, croll.Config{
	MTU:               1500,
	RecvBuffer:        1 << 20,
	SendBuffer:        1 << 20,
	Congestion:        croll.Cubic,
	RxChecksumOffload: true,
	TCP: func(r *croll.TCPRequest) {
		upstream, err := net.Dial("tcp", r.Flow().Dst.String())
		if err != nil {
			r.Reject()
			return
		}
		defer upstream.Close()
		conn, err := r.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		go io.Copy(upstream, conn)
		io.Copy(conn, upstream)
	},
})
```

## road

- [x] tcp, udp, icmp echo over ipv4 and ipv6
- [x] tun on linux, macos, windows
- [x] faster download on a single connection
- [x] ecn, path mtu discovery
- [ ] port to bsd, illumos, [haiku](https://github.com/haikuports/haikuports/blob/master/dev-lang/golang/golang-1.27.5.recipe)
- [x] add to [crossloom](https://github.com/crossloom/crossloom) as an alternative to gvisor
- [ ] replace gvisor in crossloom

## license

[the unlicense](license)
