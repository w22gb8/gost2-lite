//go:build !linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

func dialICMPConn(ctx context.Context, pb *parsedBind, ip netip.Addr) (net.Conn, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	network := "ip4:icmp"
	if ip.Is6() {
		network = "ip6:ipv6-icmp"
	}
	d := &net.Dialer{}
	if pb != nil {
		if pb.iface != "" {
			return nil, true, fmt.Errorf("interface %q: only supported on Linux", pb.iface)
		}
		if pb.mark != 0 {
			return nil, true, fmt.Errorf("mark %#x: only supported on Linux", uint32(pb.mark))
		}
		if ip.Is4() && pb.v4.IsValid() {
			d.LocalAddr = &net.IPAddr{IP: pb.v4.AsSlice()}
		} else if ip.Is6() && pb.v6.IsValid() {
			d.LocalAddr = &net.IPAddr{IP: pb.v6.AsSlice()}
		}
	}
	c, err := d.DialContext(ctx, network, ip.String())
	if err != nil {
		return nil, true, err
	}
	return c, true, nil
}
