//go:build linux

package main

import (
	"errors"
	"log"
	"math"
	"net"
	"syscall"
	"time"
)

const (
	spliceSupported = true
	tcpUserTimeout  = 18 // Linux TCP_USER_TIMEOUT
)

func setTCPUserTimeout(tc *net.TCPConn, d time.Duration) {
	ms := d.Milliseconds()
	if ms <= 0 {
		return
	}
	if ms > math.MaxInt32 {
		ms = math.MaxInt32
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(ms)); err != nil {
			log.Printf("TCP_USER_TIMEOUT %s: %v", d, err)
		}
	})
}

func isBrokenPipe(err error) bool {
	return errors.Is(err, syscall.EPIPE)
}

func isConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
