//go:build !linux

package main

import (
	"net"
	"time"
)

const spliceSupported = false

func setTCPUserTimeout(*net.TCPConn, time.Duration) {}
