//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

const ipBindAddressNoPort = 24 // Linux 4.2+ IP_BIND_ADDRESS_NO_PORT

func setBindAddressNoPort(fd int) {
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipBindAddressNoPort, 1); err != nil &&
		!errors.Is(err, syscall.ENOPROTOOPT) && !errors.Is(err, syscall.EOPNOTSUPP) {
		debugf("IP_BIND_ADDRESS_NO_PORT: %v", err)
	}
}

// bindSocketOpts 通过 Dialer.Control 为出站连接在 connect(2) 之前按序设置:
//   SO_BINDTODEVICE -> SO_MARK -> 按协议族选择性 Bind(不带 IPv6 zone, 仅对已配置的 v4/v6 族绑定, 未配置的族走系统默认出口)
// 当外层再由 wrapBlacklistControl 包装时, 完整执行顺序为:
//   黑名单校验 -> SO_BINDTODEVICE -> SO_MARK -> 选择性 Bind -> connect(2)。
func bindSocketOpts(d *net.Dialer, pb *parsedBind, hasV4, hasV6 bool) error {
	iface := pb.iface
	mark := uint32(pb.mark)
	if iface == "" && mark == 0 && !hasV4 && !hasV6 {
		return nil
	}
	v4, v6 := pb.v4, pb.v6
	prev := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if iface != "" {
				if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface); err != nil {
					serr = err
					return
				}
			}
			if mark != 0 {
				if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(int32(mark))); err != nil {
					serr = err
					return
				}
			}
			switch network {
			case "tcp4":
				if hasV4 {
					setBindAddressNoPort(int(fd))
					serr = syscall.Bind(int(fd), &syscall.SockaddrInet4{
						Addr: v4.As4(),
					})
				}
			case "tcp6":
				if hasV6 {
					setBindAddressNoPort(int(fd))
					serr = syscall.Bind(int(fd), &syscall.SockaddrInet6{
						Addr: v6.As16(),
					})
				}
			default:
				if hasV4 || hasV6 {
					serr = fmt.Errorf("laddr bind: unsupported network %q", network)
				}
			}
		}); err != nil {
			return err
		}
		if serr != nil {
			return serr
		}
		if prev != nil {
			return prev(network, address, c)
		}
		return nil
	}
	return nil
}
