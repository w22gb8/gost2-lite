//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
)

func configureICMPSockFd(fd int, pb *parsedBind, ip netip.Addr) error {
	if pb == nil {
		return nil
	}
	if pb.iface != "" {
		if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, pb.iface); err != nil {
			return err
		}
	}
	if pb.mark != 0 {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(int32(pb.mark))); err != nil {
			return err
		}
	}
	if ip.Is4() {
		if pb.v4.IsValid() {
			return syscall.Bind(fd, &syscall.SockaddrInet4{Addr: pb.v4.As4()})
		}
	} else if pb.v6.IsValid() {
		return syscall.Bind(fd, &syscall.SockaddrInet6{Addr: pb.v6.As16()})
	}
	return nil
}

// dialICMPConn 优先尝试 Linux 非特权 SOCK_DGRAM ICMP 套接字(遵循 net.ipv4.ping_group_range，无需 CAP_NET_RAW)，
// 若创建失败则回退到 SOCK_RAW(ip4:icmp / ip6:ipv6-icmp)，并统一应用 interface/mark/laddr 出口绑定。
func dialICMPConn(ctx context.Context, pb *parsedBind, ip netip.Addr) (net.Conn, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	domain := syscall.AF_INET
	proto := syscall.IPPROTO_ICMP
	if ip.Is6() {
		domain = syscall.AF_INET6
		proto = syscall.IPPROTO_ICMPV6
	}
	fd, serr := syscall.Socket(domain, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, proto)
	if serr == nil {
		if err := configureICMPSockFd(fd, pb, ip); err != nil {
			_ = syscall.Close(fd)
			return nil, false, err
		}
		var cerr error
		if ip.Is4() {
			cerr = syscall.Connect(fd, &syscall.SockaddrInet4{Addr: ip.As4()})
		} else {
			cerr = syscall.Connect(fd, &syscall.SockaddrInet6{Addr: ip.As16()})
		}
		if cerr != nil {
			_ = syscall.Close(fd)
			return nil, false, cerr
		}
		f := os.NewFile(uintptr(fd), "icmp-dgram")
		c, ferr := net.FileConn(f)
		_ = f.Close()
		if ferr != nil {
			return nil, false, ferr
		}
		return c, false, nil
	}

	network := "ip4:icmp"
	if ip.Is6() {
		network = "ip6:ipv6-icmp"
	}
	d := &net.Dialer{}
	if pb != nil && (pb.iface != "" || pb.mark != 0 || (ip.Is4() && pb.v4.IsValid()) || (ip.Is6() && pb.v6.IsValid())) {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var cerr error
			if err := rc.Control(func(fd uintptr) {
				cerr = configureICMPSockFd(int(fd), pb, ip)
			}); err != nil {
				return err
			}
			return cerr
		}
	}
	c, rerr := d.DialContext(ctx, network, ip.String())
	if rerr != nil {
		return nil, true, fmt.Errorf("icmp socket failed (dgram: %v; raw: %w)", serr, rerr)
	}
	return c, true, nil
}
