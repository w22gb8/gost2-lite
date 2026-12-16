package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-gost/go-shadowsocks2/shadowaead"
	shadowaead2022 "github.com/go-gost/go-shadowsocks2/shadowaead_2022"
)

const (
	version          = "gost2-lite 0.2.0"
	defaultTimeout   = 5 * time.Second
	defaultReplayCap = 10000
	envReplayCap     = "SHADOWSOCKS_SF_CAPACITY"
)

// 定义默认端口列表（按需增减，支持范围如 {2200, 2210}）
var defaultNoWaitPorts = PortSet{
	{22, 22},     // SSH
	{25, 25},     // SMTP
	{110, 110},   // POP3
	{143, 143},   // IMAP
	{3306, 3306}, // MySQL
	{55555, 55555},
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var (
		listen, forward stringList
		cfgFile         string
		dbg, showVer    bool
		replayCap       = defaultReplayCap
		base            = RouteDefaults{
			Timeout:          defaultTimeout,
			Idle:             5 * time.Minute,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: time.Minute,
			FirstWriteWait:   defaultFirstWriteWait,
			Sock:           defaultSockOpts,
			Splice:         true,
			Backend:        defaultBackendOpts,
		}
	)
	flag.Var(&listen, "L", "listen address, can be repeated. e.g. socks5://:1080 http://:8080 ss://aes-256-gcm:pass@:8388 tcp://:8080/host:80")
	flag.Var(&forward, "F", "forward proxy, can be repeated to build a chain. e.g. socks5://user:pass@host:1080 http://host:8080 ss://2022-blake3-aes-256-gcm:pass@host:8388 tcp://host:9000")
	flag.StringVar(&cfgFile, "C", "", "path of a JSON config file")
	flag.IntVar(&base.Retries, "retries", base.Retries, "dial retry count on failure (0 = no retry)")
	flag.DurationVar(&base.Timeout, "timeout", base.Timeout, "total connection setup timeout, including inbound handshake and dial/chain retries (<=0 falls back to 5s)")
	flag.DurationVar(&base.Idle, "idle", base.Idle, "close both sides when there is no read/write in either direction for this long (0 = disable)")
	flag.DurationVar(&base.CloseUpTimeout, "close-up-timeout", base.CloseUpTimeout, "idle timeout waiting client to target close after target to client finished first (<=0 = force close)")
	flag.DurationVar(&base.CloseDownTimeout, "close-down-timeout", base.CloseDownTimeout, "idle timeout waiting target to client close after client to target finished first (<=0 = force close)")
	flag.BoolVar(&base.ErrorClose, "error-close", base.ErrorClose, "force close both sides immediately on any stream error without waiting")
	flag.DurationVar(&base.FirstWriteWait, "first-write-wait", base.FirstWriteWait, "max time to wait for client first packet to coalesce with SS header (0 = disable wait)")
	flag.Var(&base.NoWaitPorts, "nowait-ports", "target TCP ports that skip SS first-packet wait, comma-separated or repeatable (e.g. 22,25,3306 or 2200-2210) (default "+defaultNoWaitPorts.String()+", pass \"\" to clear)")
	flag.DurationVar(&base.Sock.KeepAliveIdle, "keepalive-idle", base.Sock.KeepAliveIdle, "TCP keepalive idle time before sending probes (<=0 = Go default and disable user-timeout, min 15s)")
	flag.DurationVar(&base.Sock.KeepAliveTime, "keepalive-time", base.Sock.KeepAliveTime, "TCP keepalive interval between probes (<=0 falls back to 30s, min 1s)")
	flag.IntVar(&base.Sock.KeepAliveCnt, "keepalive-cnt", base.Sock.KeepAliveCnt, "TCP keepalive max probe count (<=0 falls back to 6)")
	flag.BoolVar(&base.Sock.NoDelay, "tcp-nodelay", base.Sock.NoDelay, "set TCP_NODELAY (disable Nagle) on accepted and dialed connections")
	flag.DurationVar(&base.Sock.UserTimeout, "user-timeout", base.Sock.UserTimeout, "Linux TCP_USER_TIMEOUT for accepted and dialed connections (0 = auto keepalive-idle+keepalive-time*keepalive-cnt, <0 = kernel default)")
	flag.BoolVar(&base.Splice, "splice", base.Splice, "use Linux splice(2) zero-copy for non-SS TCP-to-TCP forwarding (disables -idle on spliced connections; relies on keepalive/user-timeout/close-up-timeout/close-down-timeout)")
	flag.StringVar(&base.Bind.Interface, "interface", "", "egress network interface for outgoing connections (e.g. eth0)")
	flag.StringVar(&base.Bind.LAddr, "laddr", "", "local IP used as source address for outgoing connections, single IP or dual-stack comma-separated (e.g. 1.2.3.4 or 1.2.3.4,2001:db8::1)")
	flag.Var(&base.Bind.Mark, "mark", "Linux SO_MARK (iptables fwmark) for outgoing connections, e.g. 255 or 0xff (0 = disable)")
	flag.StringVar(&base.Blacklist, "blacklist", "", "path to IP/CIDR blacklist config file (deny/allow prefixes; applies to direct egress dynamic proxy targets only, exempts -F chains and -L tcp:// static forwards; checks literal and resolved IPs via Dialer.Control)")
	flag.StringVar(&base.Backend.LB, "lb", base.Backend.LB, "multi-backend load balance strategy: failover (priority order, default), rr (round-robin online), random (random online)")
	flag.DurationVar(&base.Backend.ConnectTimeout, "connect-timeout", base.Backend.ConnectTimeout, "per-backend TCP connect timeout when trying multiple candidates (0 = disable sub-timeout, use remaining -timeout)")
	flag.StringVar(&base.Backend.CheckMode, "check-mode", base.Backend.CheckMode, "background health check protocol: tcp (default) or icmp")
	flag.DurationVar(&base.Backend.CheckInterval, "check-interval", base.Backend.CheckInterval, "background health check interval for multi-backend or domain backends (0 = disable check, treat all targets always UP)")
	flag.DurationVar(&base.Backend.CheckTimeout, "check-timeout", base.Backend.CheckTimeout, "background health check timeout")
	flag.IntVar(&base.Backend.CheckFall, "check-fall", base.Backend.CheckFall, "consecutive health check failures to mark backend DOWN")
	flag.IntVar(&base.Backend.CheckRise, "check-rise", base.Backend.CheckRise, "consecutive health check successes to mark backend UP")
	flag.BoolVar(&base.Backend.CheckRST, "check-rst", base.Backend.CheckRST, "terminate background TCP health check probe with RST (SO_LINGER=0) instead of FIN")
	flag.IntVar(&base.Backend.IPv6Rand, "ipv6-rand", base.Backend.IPv6Rand, "IPv6 CIDR target suffix randomization: 0 = random per connection (default), >0 = pre-generate N unique IPs at startup (max 65536)")
	flag.StringVar(&base.Backend.DNS, "dns", "", "custom DNS server(s) for backend domain resolution, e.g. 1.1.1.1 or 1.1.1.1:53,8.8.8.8:53 (empty = system resolver)")
	flag.StringVar(&base.Backend.DNSMode, "dns-mode", base.Backend.DNSMode, "multi-DNS parallel lookup mode: merge (default, wait and deduplicate all) or fastest (use first valid response)")
	flag.DurationVar(&base.Backend.DNSTimeout, "dns-timeout", base.Backend.DNSTimeout, "DNS lookup timeout for backend domain resolution")
	flag.DurationVar(&base.Backend.DNSTTL, "dns-ttl", base.Backend.DNSTTL, "DNS cache duration for background probe resolution (0 = re-resolve every check interval)")
	flag.StringVar(&base.Backend.IPPrefer, "ip-prefer", base.Backend.IPPrefer, "IP family preference for domain backends: auto (default), v4, v6, v4only, or v6only")
	flag.IntVar(&replayCap, "replay-cap", defaultReplayCap, "max entries per replay filter generation (<=0 = disable; falls back to SHADOWSOCKS_SF_CAPACITY env)")
	flag.BoolVar(&dbg, "D", false, "enable debug log")
	flag.BoolVar(&showVer, "V", false, "print version")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [-L scheme://...]... [-F scheme://...]... [-C config.json] [-D]\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if showVer {
		fmt.Println(version)
		return
	}
	flagSet := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		flagSet[f.Name] = true
	})
	if !flagSet["nowait-ports"] {
		base.NoWaitPorts = defaultNoWaitPorts
	}
	//log.SetFlags(log.LstdFlags)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetOutput(os.Stdout)
	replayCapExplicit := flagSet["replay-cap"]

	var routes []RouteConfig
	if cfgFile != "" {
		cfg, err := LoadConfig(cfgFile)
		if err != nil {
			log.Fatal(err)
		}
		if !flagSet["D"] {
			dbg = cfg.Debug
		}
		if !replayCapExplicit && cfg.ReplayCap != nil {
			replayCap = *cfg.ReplayCap
			replayCapExplicit = true
		}
		// 除 debug 全局继承外,其余顶层配置仅在顶层无节点时作为默认向下继承(命令行显式参数优先)
		if !cfg.hasTopRoute() {
			base = cfg.apply(base, flagSet)
		}
		routes = cfg.AllRoutes()
	}
	// 命令行 -L/-F 组成一个 route(所有 -L 共用全部 -F 链,与 gost v2 一致)
	if len(forward) > 0 && len(listen) == 0 {
		log.Fatal("-F given without -L")
	}
	if len(listen) > 0 {
		routes = append([]RouteConfig{{ServeNodes: listen, ChainNodes: forward}}, routes...)
	}
	if len(routes) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if !replayCapExplicit {
		if v := strings.TrimSpace(os.Getenv(envReplayCap)); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				replayCap = n
			}
		}
	} else {
		shadowaead.SetSaltCapacity(replayCap)
		shadowaead2022.SetSaltCapacity(replayCap)
	}
	debug = dbg
	if err := base.Backend.validate(); err != nil {
		log.Fatalf("invalid backend config: %v", err)
	}
	debugf("defaults: retries=%d timeout=%s idle=%s close-up=%s close-down=%s error-close=%v splice=%v(supported=%v) user-timeout=%s mark=%s blacklist=%q lb=%s connect-timeout=%s check=%s:%s/%s(fall=%d,rise=%d,rst=%v) ipv6-rand=%d dns=%q(mode=%s,timeout=%s,ttl=%s,prefer=%s) replay-cap=%d",
		base.Retries, base.Timeout, base.Idle, base.CloseUpTimeout, base.CloseDownTimeout, base.ErrorClose, base.Splice, spliceSupported, base.Sock.effectiveUserTimeout(), base.Bind.Mark.String(), base.Blacklist,
		base.Backend.LB, base.Backend.ConnectTimeout, base.Backend.CheckMode, base.Backend.CheckInterval, base.Backend.CheckTimeout, base.Backend.CheckFall, base.Backend.CheckRise, base.Backend.CheckRST, base.Backend.IPv6Rand, base.Backend.DNS, base.Backend.DNSMode, base.Backend.DNSTimeout, base.Backend.DNSTTL, base.Backend.IPPrefer, replayCap)

	poolReg := newBackendPoolRegistry()
	var services []*Service
	for i, r := range routes {
		if len(r.ServeNodes) == 0 {
			log.Fatalf("route %d: no ServeNodes", i)
		}
		rd := r.apply(base, nil)
		if rd.Timeout <= 0 {
			rd.Timeout = defaultTimeout
		}
		chain, err := NewChain(r.ChainNodes, rd.Retries)
		if err != nil {
			log.Fatalf("route %d: %v", i, err)
		}
		if err := rd.Backend.validate(); err != nil {
			log.Fatalf("route %d: %v", i, err)
		}
		chain.Timeout = rd.Timeout
		chain.Bind = rd.Bind
		chain.Backend = rd.Backend
		chain.poolReg = poolReg
		if rd.Blacklist != "" {
			bl, err := LoadIPBlacklist(rd.Blacklist)
			if err != nil {
				log.Fatalf("route %d: blacklist: %v", i, err)
			}
			chain.Blacklist = bl
		}
		if len(chain.Hops) > 0 {
			var hs []string
			for _, h := range chain.Hops {
				hs = append(hs, h.String())
			}
			log.Printf("route %d chain: local -> %s -> target", i, strings.Join(hs, " -> "))
		}
		opts := RelayOpts{
			IdleTimeout:      rd.Idle,
			CloseUpTimeout:   rd.CloseUpTimeout,
			CloseDownTimeout: rd.CloseDownTimeout,
			ErrorClose:       rd.ErrorClose,
			FirstWriteWait:   rd.FirstWriteWait,
			NoWaitPorts:      rd.NoWaitPorts,
			Splice:           rd.Splice,
		}
		for _, s := range r.ServeNodes {
			n, err := ParseNode(s)
			if err != nil {
				log.Fatalf("route %d: %v", i, err)
			}
			svc, err := NewService(n, chain, opts, rd.Sock)
			if err != nil {
				log.Fatalf("route %d: %v", i, err)
			}
			services = append(services, svc)
		}
	}

	for _, s := range services {
		if err := s.Listen(); err != nil {
			for _, started := range services {
				started.Close()
			}
			log.Fatalf("%s: %v", s.node.Addr, err)
		}
	}

	errc := make(chan error, len(services))
	for _, s := range services {
		go func(s *Service) { errc <- fmt.Errorf("%s: %w", s.node.Addr, s.Run()) }(s)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	exitCode := 0
	select {
	case err := <-errc:
		log.Printf("service stopped: %v", err)
		exitCode = 1
	case s := <-sig:
		log.Printf("received %v, shutting down", s)
	}
	for _, s := range services {
		s.Close()
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
