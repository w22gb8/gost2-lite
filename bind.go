package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// BindOpts 指定出口:本机 IP(laddr)和/或出口网卡(interface)。
// 仅作用于本机主动发起的那条连接(直连目标,或链上第一跳)。
type BindOpts struct {
	Interface string // 网卡名,如 eth0。Linux 使用 SO_BINDTODEVICE;其他系统不支持
	LAddr     string // 本机 IP("1.2.3.4"、"::1"),也可写 "ip:port"(通常不要指定端口)
}

func (b BindOpts) laddr() (*net.TCPAddr, error) {
	if b.LAddr == "" {
		return nil, nil
	}
	host, port := b.LAddr, 0
	if h, p, err := net.SplitHostPort(b.LAddr); err == nil {
		host = h
		if port, err = strconv.Atoi(p); err != nil || port < 0 || port > 65535 {
			return nil, fmt.Errorf("laddr %q: bad port", b.LAddr)
		}
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("laddr %q: not an IP address", b.LAddr)
	}
	return &net.TCPAddr{IP: ip, Port: port}, nil
}

// configure 把出口设置写入 Dialer。
func (b BindOpts) configure(d *net.Dialer) error {
	la, err := b.laddr()
	if err != nil {
		return err
	}
	if la != nil {
		d.LocalAddr = la
	}
	if b.Interface != "" {
		return bindInterface(d, b.Interface)
	}
	return nil
}

// validate 在启动时尽早报错(网卡不存在、IP 不合法)。
func (b BindOpts) validate() error {
	if err := b.configure(&net.Dialer{}); err != nil {
		return err
	}
	if b.Interface != "" {
		if _, err := net.InterfaceByName(b.Interface); err != nil {
			return err
		}
	}
	return nil
}
