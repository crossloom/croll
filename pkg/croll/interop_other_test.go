//go:build !linux && !darwin && !windows

package croll_test

import (
	"net"
	"syscall"
	"testing"
)

const (
	deviceName = ""
	hasOffload = false
	hasNetem   = false
)

var errRefused, errUnreachable error = syscall.ECONNREFUSED, syscall.ECONNREFUSED

func configure(*testing.T, string, setup) {}

func ping(*testing.T, string) {}

// a connected udp socket reports these on its own
func reportUnreachable(*testing.T, net.Conn) {}
