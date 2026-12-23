package tun

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"unsafe"

	"github.com/crossloom/croll/pkg/croll"
	"golang.org/x/sys/windows"
)

// size of each wintun ring
const ringCapacity = 8 << 20

var (
	wintun            = windows.NewLazyDLL("wintun.dll")
	procCreateAdapter = wintun.NewProc("WintunCreateAdapter")
	procCloseAdapter  = wintun.NewProc("WintunCloseAdapter")
	procStartSession  = wintun.NewProc("WintunStartSession")
	procEndSession    = wintun.NewProc("WintunEndSession")
	procReadWaitEvent = wintun.NewProc("WintunGetReadWaitEvent")
	procReceivePacket = wintun.NewProc("WintunReceivePacket")
	procReleasePacket = wintun.NewProc("WintunReleaseReceivePacket")
	procAllocateSend  = wintun.NewProc("WintunAllocateSendPacket")
	procSendPacket    = wintun.NewProc("WintunSendPacket")
)

// creates a wintun adapter; wintun.dll must be next to the binary or on the dll
// search path. windows has no offload, so the argument must be false
func Open(name string, offload bool) (croll.Device, error) {
	if offload {
		return nil, errors.New("tun: no offload on windows")
	}
	if err := wintun.Load(); err != nil {
		return nil, fmt.Errorf("load wintun.dll: %w", err)
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	kind, _ := windows.UTF16PtrFromString("croll")
	adapter, _, err := procCreateAdapter.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(kind)), 0)
	if adapter == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter: %w", err)
	}
	session, _, err := procStartSession.Call(adapter, ringCapacity)
	if session == 0 {
		procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("WintunStartSession: %w", err)
	}
	evt, _, _ := procReadWaitEvent.Call(session)
	closed, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		procEndSession.Call(session)
		procCloseAdapter.Call(adapter)
		return nil, err
	}
	return &wintunDevice{name: name, adapter: adapter, session: session, readEvt: windows.Handle(evt), closedEvt: closed}, nil
}

type wintunDevice struct {
	name               string
	adapter, session   uintptr
	readEvt, closedEvt windows.Handle

	mu     sync.RWMutex // held shared while the session is in use
	closed bool
}

func (d *wintunDevice) Name() string { return d.name }

func (d *wintunDevice) ReadPacket(buf []byte) (int, error) {
	for {
		d.mu.RLock()
		if d.closed {
			d.mu.RUnlock()
			return 0, net.ErrClosed
		}
		var size uint32
		ptr, _, err := procReceivePacket.Call(d.session, uintptr(unsafe.Pointer(&size)))
		if ptr != 0 {
			n := copy(buf, unsafe.Slice(bytesAt(ptr), size))
			procReleasePacket.Call(d.session, ptr)
			d.mu.RUnlock()
			return n, nil
		}
		d.mu.RUnlock()
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return 0, err
		}
		if _, err := windows.WaitForMultipleObjects([]windows.Handle{d.readEvt, d.closedEvt}, false, windows.INFINITE); err != nil {
			return 0, err
		}
	}
}

// a packet is dropped when the ring is full
func (d *wintunDevice) WritePacket(pkt []byte) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return net.ErrClosed
	}
	ptr, _, err := procAllocateSend.Call(d.session, uintptr(len(pkt)))
	if ptr == 0 {
		return err
	}
	copy(unsafe.Slice(bytesAt(ptr), len(pkt)), pkt)
	procSendPacket.Call(d.session, ptr)
	return nil
}

func (d *wintunDevice) Close() error {
	d.mu.RLock()
	if !d.closed {
		windows.SetEvent(d.closedEvt) // wakes the reader
	}
	d.mu.RUnlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	procEndSession.Call(d.session)
	procCloseAdapter.Call(d.adapter)
	return windows.CloseHandle(d.closedEvt)
}

// memory owned by wintun.dll: outside the go heap, valid until released or
// sent
func bytesAt(p uintptr) *byte { return (*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&p))) }
