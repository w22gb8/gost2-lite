package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// SockMark 表示 Linux SO_MARK (iptables/netfilter fwmark), 0 表示不设置。
// 支持十进制(如 255)或十六进制(如 0xff); 空字符串按 0 处理。
type SockMark uint32

func (m *SockMark) String() string {
	if m == nil || *m == 0 {
		return "0"
	}
	return fmt.Sprintf("0x%x", uint32(*m))
}

func (m *SockMark) Set(v string) error {
	parsed, err := parseMark(v)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

func parseMark(s string) (SockMark, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid mark %q: %w", s, err)
	}
	return SockMark(v), nil
}

func joinParamValues(vals []string) string {
	var parts []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, ",")
}

// parseLAddrs 解析出口源 IP 配置(仅纯 IP,不带端口与 IPv6 zone),支持:
//   - 空值: 不绑定源 IP
//   - 单栈 IPv4 或 IPv6: "1.2.3.4"、"2001:db8::1"
//   - 双栈逗号分隔(最多各一个 IPv4 与 IPv6): "1.2.3.4,2001:db8::1"
func parseLAddrs(raw string) (v4, v6 netip.Addr, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, netip.Addr{}, nil
	}
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		ip, perr := parseStdIP(tok)
		if perr != nil {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: %w", tok, perr)
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: link-local IPv6 address is not supported", tok)
		}
		if ip.IsMulticast() {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: multicast address is not supported", tok)
		}
		if ip.Is4() {
			if v4.IsValid() {
				return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: duplicate IPv4 address", raw)
			}
			v4 = ip
		} else {
			if v6.IsValid() {
				return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: duplicate IPv6 address", raw)
			}
			v6 = ip
		}
	}
	if !v4.IsValid() && !v6.IsValid() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("laddr %q: not an IP address", raw)
	}
	return v4, v6, nil
}

// parsedBind 保存预解析并校验完成的不可变出口配置, 供并发拨号零重复解析直接复用。
type parsedBind struct {
	iface string
	laddr string
	mark  SockMark
	v4    netip.Addr
	v6    netip.Addr
}

// BindOpts 指定出口:本机源 IP(laddr)、出口网卡(interface)和/或 Linux SO_MARK(mark)。
// 仅作用于本机主动发起的那条连接(直连目标,或链上第一跳)。
type BindOpts struct {
	Interface string      // 网卡名,如 eth0。Linux 使用 SO_BINDTODEVICE;其他系统不支持
	LAddr     string      // 本机源 IP:单 IP("1.2.3.4"、"2001:db8::1")或双栈("1.2.3.4,2001:db8::1")
	Mark      SockMark    // Linux SO_MARK(iptables fwmark),0 表示不设置;其他系统不支持
	cached    *parsedBind // validate() 时解析并缓存的只读快照
}

func (b BindOpts) resolve() (*parsedBind, error) {
	if pb := b.cached; pb != nil && pb.iface == b.Interface && pb.laddr == b.LAddr && pb.mark == b.Mark {
		return pb, nil
	}
	v4, v6, err := parseLAddrs(b.LAddr)
	if err != nil {
		return nil, err
	}
	return &parsedBind{
		iface: b.Interface,
		laddr: b.LAddr,
		mark:  b.Mark,
		v4:    v4,
		v6:    v6,
	}, nil
}

// configureDialer 按目标地址类型与预解析的出口设置配置 Dialer, 并返回实际拨号网络("tcp" / "tcp4" / "tcp6"):
//   - 未配 laddr: 保持 "tcp"; 仅在配置了 interface/mark 时启用 Control;
//   - 纯 IP 与域名在 Linux 上统一通过 Dialer.Control 按协议族执行 Bind, 未配置的族走系统默认出口
//     (不想走默认族可用 blacklist 写 ::/0 或 0.0.0.0/0 拒绝); 非 Linux 单栈回退到 Dialer.LocalAddr。
// configureDialerNetwork 在 configureDialer 基础上支持强制协议族("tcp4" / "tcp6", 用于 ip-prefer=v4only/v6only)。
func (pb *parsedBind) configureDialerNetwork(d *net.Dialer, forceNet, target string) (string, error) {
	switch forceNet {
	case "tcp4":
		if err := bindSocketOpts(d, pb, pb.v4.IsValid(), false); err != nil {
			return "", err
		}
		return "tcp4", nil
	case "tcp6":
		if err := bindSocketOpts(d, pb, false, pb.v6.IsValid()); err != nil {
			return "", err
		}
		return "tcp6", nil
	}
	return pb.configureDialer(d, target)
}

func (pb *parsedBind) configureDialer(d *net.Dialer, target string) (string, error) {
	if !pb.v4.IsValid() && !pb.v6.IsValid() {
		if err := bindSocketOpts(d, pb, false, false); err != nil {
			return "", err
		}
		return "tcp", nil
	}

	if host, _, splitErr := net.SplitHostPort(target); splitErr == nil {
		if ip, ipErr := parseIPLiteral(host); ipErr == nil {
			if ip.WithZone("").Unmap().Is4() {
				if err := bindSocketOpts(d, pb, pb.v4.IsValid(), false); err != nil {
					return "", err
				}
				return "tcp4", nil
			}
			if err := bindSocketOpts(d, pb, false, pb.v6.IsValid()); err != nil {
				return "", err
			}
			return "tcp6", nil
		}
	}

	if err := bindSocketOpts(d, pb, pb.v4.IsValid(), pb.v6.IsValid()); err != nil {
		return "", err
	}
	return "tcp", nil
}

func (b BindOpts) configureDialer(d *net.Dialer, target string) (string, error) {
	pb, err := b.resolve()
	if err != nil {
		return "", err
	}
	return pb.configureDialer(d, target)
}

// validate 在启动时尽早报错(网卡不存在、IP 不合法或当前平台不支持 interface/mark/双栈 laddr),
// 并将解析结果缓存到 b.cached 供后续拨号直接复用。
func (b *BindOpts) validate() error {
	pb, err := b.resolve()
	if err != nil {
		return err
	}
	if _, err := pb.configureDialer(&net.Dialer{}, "example.com:80"); err != nil {
		return err
	}
	if b.Interface != "" {
		if _, err := net.InterfaceByName(b.Interface); err != nil {
			return err
		}
	}
	b.cached = pb
	return nil
}
