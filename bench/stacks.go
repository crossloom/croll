package main

import (
	"math"
	"net"

	"github.com/crossloom/croll/pkg/croll"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// both stacks get the same device and hand every accepted connection to serve

const bufferSize = 1 << 20

func startCroll(dev croll.Device, mtu uint32, offload bool, serve func(net.Conn)) error {
	_, err := croll.New(dev, croll.Config{
		MTU:               mtu,
		RecvBuffer:        bufferSize,
		SendBuffer:        bufferSize,
		Congestion:        croll.Cubic,
		RxChecksumOffload: offload,
		TCP: func(r *croll.TCPRequest) {
			if c, err := r.Accept(); err == nil {
				serve(c)
			}
		},
	})
	return err
}

// configured as in crossloom's inbound/tun
func startGvisor(dev croll.Device, mtu uint32, _ bool, serve func(net.Conn)) error {
	const nic = 1
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	ep := newLink(dev, mtu)
	if err := st.CreateNIC(nic, ep); err != nil {
		return errorOf(err)
	}
	if err := st.SetPromiscuousMode(nic, true); err != nil {
		return errorOf(err)
	}
	if err := st.SetSpoofing(nic, true); err != nil {
		return errorOf(err)
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nic},
		{Destination: header.IPv6EmptySubnet, NIC: nic},
	})
	sack := tcpip.TCPSACKEnabled(true)
	st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	rec := tcpip.TCPRecovery(0)
	st.SetTransportProtocolOption(tcp.ProtocolNumber, &rec)
	wait := tcpip.TCPTimeWaitTimeoutOption(0)
	st.SetTransportProtocolOption(tcp.ProtocolNumber, &wait)
	fwd := tcp.NewForwarder(st, 0, math.MaxInt32, func(r *tcp.ForwarderRequest) {
		var wq waiter.Queue
		e, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		go serve(gonet.NewTCPConn(&wq, e))
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)
	go ep.read()
	go ep.write()
	return nil
}

type gvisorError struct{ e tcpip.Error }

func (g gvisorError) Error() string { return g.e.String() }
func errorOf(e tcpip.Error) error   { return gvisorError{e} }
