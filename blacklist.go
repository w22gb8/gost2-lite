package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode"
)

var errBlacklisted = errors.New("blocked by blacklist")

type ipRange struct {
	lo, hi netip.Addr
}

// IPBlacklist 保存已排序、合并并扣除 allow 例外后的 IPv4 / IPv6 禁止闭区间集合,
// 统一使用 netip.Addr 表示端点(IPv4 天然排在 IPv6 之前), 运行期匹配零分配且为 O(log N) 二分查找。
type IPBlacklist struct {
	ranges []ipRange
}

func (b *IPBlacklist) Empty() bool {
	return b == nil || len(b.ranges) == 0
}

// Contains 判断目标 IP 是否命中黑名单(自动去除 IPv6 zone 并将 ::ffff:x.x.x.x 还原为 IPv4)。
func (b *IPBlacklist) Contains(addr netip.Addr) bool {
	if b.Empty() || !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	lo, hi := 0, len(b.ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if b.ranges[mid].lo.Compare(addr) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo > 0 && addr.Compare(b.ranges[lo-1].hi) <= 0
}

func prefixToRange(p netip.Prefix) ipRange {
	p = p.Masked()
	lo := p.Addr()
	b := lo.AsSlice()
	bits := p.Bits()
	for i := bits / 8; i < len(b); i++ {
		if i == bits/8 {
			b[i] |= byte(0xff) >> (bits % 8)
		} else {
			b[i] = 0xff
		}
	}
	hi, _ := netip.AddrFromSlice(b)
	return ipRange{lo: lo, hi: hi}
}

func compactRanges(rs []ipRange) []ipRange {
	if len(rs) <= 1 {
		return rs
	}
	slices.SortFunc(rs, func(a, b ipRange) int {
		if c := a.lo.Compare(b.lo); c != 0 {
			return c
		}
		return a.hi.Compare(b.hi)
	})
	out := rs[:1]
	for _, r := range rs[1:] {
		last := &out[len(out)-1]
		next := last.hi.Next()
		if r.lo.Compare(last.hi) <= 0 || (next.IsValid() && r.lo == next) {
			if r.hi.Compare(last.hi) > 0 {
				last.hi = r.hi
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

// subtractRanges 计算已排序且互不重叠的闭区间差集 deny - allow (allow 始终优先)。
func subtractRanges(deny, allow []ipRange) []ipRange {
	if len(deny) == 0 || len(allow) == 0 {
		return deny
	}
	out := make([]ipRange, 0, len(deny))
	j := 0
	for _, d := range deny {
		curLo := d.lo
		hasCur := true
		for j < len(allow) && allow[j].hi.Compare(curLo) < 0 {
			j++
		}
		for k := j; k < len(allow) && allow[k].lo.Compare(d.hi) <= 0; k++ {
			a := allow[k]
			if curLo.Compare(a.lo) < 0 {
				out = append(out, ipRange{lo: curLo, hi: a.lo.Prev()})
			}
			if d.hi.Compare(a.hi) <= 0 {
				hasCur = false
				break
			}
			curLo = a.hi.Next()
		}
		if hasCur {
			out = append(out, ipRange{lo: curLo, hi: d.hi})
		}
	}
	return out
}

// parseStdIP 仅接受标准纯 IPv4 或 IPv6(不带 []、端口、zone 或 ::ffff: 映射)。
func parseStdIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return netip.Addr{}, fmt.Errorf("invalid IP %q", s)
	}
	return ip, nil
}

// parseStdCIDR 仅接受标准 IPv4/IPv6 CIDR(不带 [] 或 ::ffff: 映射)。
func parseStdCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
	}
	return p.Masked(), nil
}

func parseBlacklistToken(tok string) (netip.Prefix, error) {
	if strings.ContainsRune(tok, '/') {
		return parseStdCIDR(tok)
	}
	ip, err := parseStdIP(tok)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

// LoadIPBlacklist 从单个文件加载 IP/网段黑名单。
// 每行支持:
//   - deny <IP/CIDR> [IP/CIDR...]   禁止匹配的目标(无前缀时默认按 deny 处理)
//   - allow <IP/CIDR> [IP/CIDR...]  例外放行(allow 始终优先于 deny, 与书写顺序无关)
// 支持空格/逗号分隔多条、# 和 // 注释及空行。
func LoadIPBlacklist(path string) (*IPBlacklist, error) {
	return LoadIPBlacklistFiles(path)
}

// LoadIPBlacklistFiles 从一个或多个文件加载并合并 IP/网段规则(最终生效集合 = union(deny) - union(allow))。
func LoadIPBlacklistFiles(paths ...string) (*IPBlacklist, error) {
	var deny, allow []ipRange
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 4096), 256<<10)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if lineNo == 1 {
				line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			}
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			if i := strings.Index(line, "//"); i >= 0 {
				line = line[:i]
			}
			tokens := strings.FieldsFunc(line, func(r rune) bool {
				return r == ',' || unicode.IsSpace(r)
			})
			if len(tokens) == 0 {
				continue
			}

			isAllow := false
			switch {
			case strings.EqualFold(tokens[0], "allow"):
				isAllow = true
				tokens = tokens[1:]
				if len(tokens) == 0 {
					f.Close()
					return nil, fmt.Errorf("%s:%d: missing IP/CIDR after allow", path, lineNo)
				}
			case strings.EqualFold(tokens[0], "deny"):
				tokens = tokens[1:]
				if len(tokens) == 0 {
					f.Close()
					return nil, fmt.Errorf("%s:%d: missing IP/CIDR after deny", path, lineNo)
				}
			}

			for _, tok := range tokens {
				p, err := parseBlacklistToken(tok)
				if err != nil {
					f.Close()
					return nil, fmt.Errorf("%s:%d: invalid IP/CIDR %q: %w", path, lineNo, tok, err)
				}
				r := prefixToRange(p)
				if isAllow {
					allow = append(allow, r)
				} else {
					deny = append(deny, r)
				}
			}
		}
		scanErr := sc.Err()
		f.Close()
		if scanErr != nil {
			return nil, fmt.Errorf("%s: %w", path, scanErr)
		}
	}
	return &IPBlacklist{
		ranges: subtractRanges(compactRanges(deny), compactRanges(allow)),
	}, nil
}

// checkLiteralBlacklist 仅检查 addr 的 host 是否为命中黑名单的 IP 字面量，不触发任何 DNS 解析。
// 用于客户端/上游跳转发前防 DNS 泄露，以及直连前的零 FD 快速拦截。
func checkLiteralBlacklist(bl *IPBlacklist, addr string) error {
	if bl.Empty() {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip, ipErr := parseIPLiteral(host); ipErr == nil && bl.Contains(ip) {
		return fmt.Errorf("%w: %s", errBlacklisted, addr)
	}
	return nil
}

// wrapBlacklistControl 在 net.Dialer.Control 中接入黑名单校验(叠加在已有 Control 之前，兼容 bindInterface):
//   - 保留 Go 原生 RFC 6724 排序与 RFC 6555 Happy Eyeballs 并行竞速;
//   - 在每次内核 connect(2) 之前校验实际目标 IP，彻底消除 TOCTOU / DNS 重绑定;
//   - allowedTried 用于区分“全部解析 IP 均被拦截”与“允许 IP 曾尝试建连但失败”。
func wrapBlacklistControl(d *net.Dialer, bl *IPBlacklist, allowedTried *atomic.Bool) {
	if bl.Empty() {
		return
	}
	prev := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if bl.Contains(ip) {
			return fmt.Errorf("%w: %s", errBlacklisted, address)
		}
		if allowedTried != nil {
			allowedTried.Store(true)
		}
		if prev != nil {
			return prev(network, address, c)
		}
		return nil
	}
}
