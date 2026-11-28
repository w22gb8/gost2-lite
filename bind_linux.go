//go:build linux

package main

import (
	"net"
	"syscall"
)

// bindInterface 通过 SO_BINDTODEVICE 把出站连接绑定到指定网卡(可能需要 root/CAP_NET_RAW)。
func bindInterface(d *net.Dialer, name string) error {
	d.Control = func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return serr
	}
	return nil
}
