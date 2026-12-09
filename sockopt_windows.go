//go:build windows

package main

import (
	"errors"
	"net"
	"syscall"
	"time"
)

const spliceSupported = false

func setTCPUserTimeout(*net.TCPConn, time.Duration) {}

func isBrokenPipe(error) bool { return false }

func isConnReset(err error) bool {
	return errors.Is(err, syscall.WSAECONNRESET) || errors.Is(err, syscall.ECONNRESET)
}
