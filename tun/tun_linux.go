package tun

import (
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"github.com/crossloom/croll/pkg/croll"
	"golang.org/x/sys/unix"
)

// attaches to the named device, creating it if needed; "%d" in the name picks
// a free number. offload asks the kernel to leave tcp segmentation and checksums
// to the two ends
func Open(name string, offload bool) (croll.Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if offload {
		flags |= unix.IFF_VNET_HDR
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, err
	}
	d, err := FromFD(fd)
	if err != nil {
		unix.Close(fd)
	}
	return d, err
}

// takes an already opened device. it must be opened with IFF_TUN and
// IFF_NO_PI; with IFF_VNET_HDR it also offloads, and the stack then needs
// croll.Config.RxChecksumOffload
func FromFD(fd int) (croll.Device, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return nil, err
	}
	vnet, name := false, ""
	if unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr) == nil {
		vnet, name = ifr.Uint16()&unix.IFF_VNET_HDR != 0, ifr.Name()
	}
	if !vnet {
		return rawDevice{os.NewFile(uintptr(fd), "tun"), name}, nil
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TUNSETVNETHDRSZ, vnetHdrLen); err != nil {
		return nil, fmt.Errorf("vnet header size: %w", err)
	}
	// no udp segmentation: a datagram is forwarded as it was sent
	if err := unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6); err != nil {
		return nil, fmt.Errorf("offload: %w", err)
	}
	f := os.NewFile(uintptr(fd), "tun")
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	return &vnetDevice{f: f, rc: rc, name: name}, nil
}

type rawDevice struct {
	f    *os.File
	name string
}

func (d rawDevice) Name() string                       { return d.name }
func (d rawDevice) ReadPacket(buf []byte) (int, error) { return d.f.Read(buf) }
func (d rawDevice) WritePacket(pkt []byte) error {
	_, err := d.f.Write(pkt)
	return err
}
func (d rawDevice) Close() error { return d.f.Close() }

// struct virtio_net_hdr, host byte order, before every packet:
//
//	flags:u8 gso_type:u8 hdr_len:u16 gso_size:u16 csum_start:u16 csum_offset:u16
const (
	vnetHdrLen    = 10
	vnetNeedsCsum = 1 // flags: the receiver finishes the transport checksum
	vnetTCPv4     = 1 // gso_type
	vnetTCPv6     = 4
	// a packet in more pieces than this is joined before writing
	maxParts = 16
)

// one packet per call like rawDevice, but a tcp packet may hold many segments:
// the system splits what is written and does not split what is read. one
// reader, one writer
type vnetDevice struct {
	f    *os.File
	name string
	rc   syscall.RawConn
	rhdr [vnetHdrLen]byte
	riov [2][]byte
	whdr [vnetHdrLen]byte
	wiov [][]byte
	flat []byte
}

// the header is ignored: a long packet goes on whole, and the stack does not
// verify checksums
func (d *vnetDevice) ReadPacket(buf []byte) (int, error) {
	d.riov[0], d.riov[1] = d.rhdr[:], buf
	var n int
	var rerr error
	err := d.rc.Read(func(fd uintptr) bool {
		for {
			n, rerr = unix.Readv(int(fd), d.riov[:])
			if rerr != unix.EINTR {
				return rerr != unix.EAGAIN
			}
		}
	})
	if err == nil {
		err = rerr
	}
	if err != nil {
		return 0, err
	}
	if n < vnetHdrLen {
		return 0, nil
	}
	return n - vnetHdrLen, nil
}

func (d *vnetDevice) WritePacket(pkt []byte) error {
	d.whdr = [vnetHdrLen]byte{}
	d.wiov = append(d.wiov[:0], d.whdr[:], pkt)
	return d.write()
}

func (d *vnetDevice) WriteOffload(parts [][]byte, o croll.Offload) error {
	d.whdr = [vnetHdrLen]byte{0: vnetNeedsCsum}
	binary.NativeEndian.PutUint16(d.whdr[2:], o.Headers)
	binary.NativeEndian.PutUint16(d.whdr[6:], o.CsumStart)
	binary.NativeEndian.PutUint16(d.whdr[8:], o.CsumOffset)
	if o.MSS > 0 {
		d.whdr[1] = vnetTCPv4
		if o.IPv6 {
			d.whdr[1] = vnetTCPv6
		}
		binary.NativeEndian.PutUint16(d.whdr[4:], o.MSS)
	}
	d.wiov = append(d.wiov[:0], d.whdr[:])
	if len(parts) > maxParts {
		d.flat = d.flat[:0]
		for _, p := range parts {
			d.flat = append(d.flat, p...)
		}
		d.wiov = append(d.wiov, d.flat)
	} else {
		d.wiov = append(d.wiov, parts...)
	}
	return d.write()
}

func (d *vnetDevice) write() error {
	var werr error
	err := d.rc.Write(func(fd uintptr) bool {
		for {
			_, werr = unix.Writev(int(fd), d.wiov)
			if werr != unix.EINTR {
				return werr != unix.EAGAIN
			}
		}
	})
	clear(d.wiov)
	if err == nil {
		err = werr
	}
	return err
}

func (d *vnetDevice) Name() string { return d.name }

func (d *vnetDevice) Close() error { return d.f.Close() }
