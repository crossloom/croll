//go:build !linux && !darwin && !windows

package tun

import (
	"errors"

	"github.com/crossloom/croll/pkg/croll"
)

// there is no tun support for this system: bring your own croll.Device
func Open(string, bool) (croll.Device, error) { return nil, errors.ErrUnsupported }
