package tun

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/crossloom/croll/pkg/croll"
	"golang.org/x/sys/unix"
)

const (
	sysprotoControl = 2
	utunOptIfname   = 2
)

// creates a utun device. name is "utun" for the next free unit or "utunN" for
// unit N. macos has no offload, so the argument must be false
func Open(name string, offload bool) (croll.Device, error) {
	if offload {
		return nil, errors.New("tun: no offload on macos")
	}
	unit := uint32(0)
	if name != "utun" {
		n, err := strconv.ParseUint(strings.TrimPrefix(name, "utun"), 10, 31)
		if err != nil || !strings.HasPrefix(name, "utun") {
			return nil, errors.New(`tun: name must be "utun" or "utunN" on macos`)
		}
		unit = uint32(n) + 1
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	info := &unix.CtlInfo{}
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, info); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: info.Id, Unit: unit}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	d, err := FromFD(fd)
	if err != nil {
		unix.Close(fd)
	}
	return d, err
}

// takes an open utun socket, e.g. from a network extension
func FromFD(fd int) (croll.Device, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		return nil, err
	}
	return &utun{f: os.NewFile(uintptr(fd), "utun"), name: name}, nil
}

// utun prefixes every packet with a 4-byte address family
type utun struct {
	f    *os.File
	name string
	rbuf []byte
	mu   sync.Mutex
	wbuf []byte
}

func (d *utun) Name() string { return d.name }

func (d *utun) ReadPacket(buf []byte) (int, error) {
	if len(d.rbuf) < len(buf)+4 {
		d.rbuf = make([]byte, len(buf)+4)
	}
	for {
		n, err := d.f.Read(d.rbuf)
		if err != nil {
			return 0, err
		}
		if n > 4 {
			return copy(buf, d.rbuf[4:n]), nil
		}
	}
}

func (d *utun) WritePacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	af := uint32(unix.AF_INET)
	if pkt[0]>>4 == 6 {
		af = unix.AF_INET6
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wbuf = binary.BigEndian.AppendUint32(d.wbuf[:0], af)
	d.wbuf = append(d.wbuf, pkt...)
	_, err := d.f.Write(d.wbuf)
	return err
}

func (d *utun) Close() error { return d.f.Close() }
