// the link endpoint of the crossloom tun inbound, over a croll.Device
package main

import (
	"sync"

	"github.com/crossloom/croll/pkg/croll"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// largest tcp packet for a device with offload: the largest ip packet less the
// longest ip header
const maxOffload = 1<<16 - 1 - header.IPv4MaximumHeaderSize

// packets waiting for the device. senders wait when it is full, so a slow
// device holds the stack back and nothing is dropped
const queue = 1024

// joins the stack to the device: one goroutine reads it, one writes it
type link struct {
	dev  croll.Device
	off  croll.Offloader // nil without offload
	mtu  uint32
	out  chan *stack.PacketBuffer
	done chan struct{}

	mu   sync.RWMutex
	disp stack.NetworkDispatcher
}

func newLink(dev croll.Device, mtu uint32) *link {
	l := &link{dev: dev, mtu: mtu, out: make(chan *stack.PacketBuffer, queue), done: make(chan struct{})}
	l.off, _ = dev.(croll.Offloader)
	return l
}

// device to stack, until the device fails or closes
func (l *link) read() {
	buf := make([]byte, 1<<16)
	for {
		n, err := l.dev.ReadPacket(buf)
		if err != nil {
			return
		}
		var proto tcpip.NetworkProtocolNumber
		switch {
		case n >= header.IPv4MinimumSize && buf[0]>>4 == 4:
			proto = header.IPv4ProtocolNumber
		case n >= header.IPv6MinimumSize && buf[0]>>4 == 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		l.mu.RLock()
		disp := l.disp
		l.mu.RUnlock()
		if disp == nil {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(buf[:n]),
		})
		disp.DeliverNetworkPacket(proto, pkt)
		pkt.DecRef()
	}
}

// stack to device, until stop
func (l *link) write() {
	for {
		select {
		case pkt := <-l.out:
			l.writePacket(pkt)
			pkt.DecRef()
		case <-l.done:
			for {
				select {
				case pkt := <-l.out:
					pkt.DecRef()
				default:
					return
				}
			}
		}
	}
}

// ends write and frees the senders waiting on it
func (l *link) stop() { close(l.done) }

func (l *link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		pkt.IncRef()
		select {
		case l.out <- pkt:
			n++
		case <-l.done:
			pkt.DecRef()
			return n, &tcpip.ErrClosedForSend{}
		}
	}
	return n, nil
}

func (l *link) writePacket(pkt *stack.PacketBuffer) {
	if gso := pkt.GSOOptions; gso.Type != stack.GSONone && l.off != nil {
		o := croll.Offload{
			Headers:    uint16(pkt.HeaderSize()),
			CsumStart:  gso.L3HdrLen,
			CsumOffset: gso.CsumOffset,
			IPv6:       gso.Type == stack.GSOTCPv6,
		}
		if pkt.Data().Size() > int(gso.MSS) {
			o.MSS = gso.MSS
		}
		l.off.WriteOffload(pkt.AsSlices(), o)
		return
	}
	v := pkt.ToView()
	l.dev.WritePacket(v.AsSlice())
	v.Release()
}

func (l *link) Attach(d stack.NetworkDispatcher) {
	l.mu.Lock()
	l.disp = d
	l.mu.Unlock()
}

func (l *link) IsAttached() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.disp != nil
}

// no checksum verification on receive: packets come straight from the local
// system, and with offload the checksums are not even filled in
func (l *link) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

func (l *link) SupportedGSO() stack.SupportedGSO {
	if l.off != nil {
		return stack.HostGSOSupported
	}
	return stack.GSONotSupported
}

func (l *link) GSOMaxSize() uint32                      { return maxOffload }
func (l *link) MTU() uint32                             { return l.mtu }
func (l *link) SetMTU(uint32)                           {}
func (l *link) MaxHeaderLength() uint16                 { return 0 }
func (l *link) LinkAddress() tcpip.LinkAddress          { return "" }
func (l *link) SetLinkAddress(tcpip.LinkAddress)        {}
func (l *link) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (l *link) AddHeader(*stack.PacketBuffer)           {}
func (l *link) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (l *link) Wait()                                   {}
func (l *link) Close()                                  {}
func (l *link) SetOnCloseAction(func())                 {}
