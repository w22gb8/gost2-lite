//go:build !linux

package main

import (
	"fmt"
	"net"
)

func bindSocketOpts(d *net.Dialer, pb *parsedBind, hasV4, hasV6 bool) error {
	if pb.iface != "" {
		return fmt.Errorf("interface %q: only supported on Linux", pb.iface)
	}
	if pb.mark != 0 {
		return fmt.Errorf("mark %#x: only supported on Linux", uint32(pb.mark))
	}
	if hasV4 && hasV6 {
		return fmt.Errorf("dual-stack laddr (%s,%s): only supported on Linux", pb.v4, pb.v6)
	}
	// 非 Linux 平台不支持在 Control 中按协议族选择性 Bind, 单栈/单族目标回退到 Dialer.LocalAddr
	if hasV4 {
		d.LocalAddr = &net.TCPAddr{IP: pb.v4.AsSlice()}
	} else if hasV6 {
		d.LocalAddr = &net.TCPAddr{IP: pb.v6.AsSlice()}
	}
	return nil
}
