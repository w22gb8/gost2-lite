package main

import (
	"log"
	"net"
	"time"
)

const (
	minKeepAliveIdle = 15 * time.Second
	minKeepAliveTime = 1 * time.Second // Linux TCP_KEEPINTVL 最小 1s
)

// SockOpts 是 TCP 套接字参数,同时作用于 -L 接受的连接和链路主动拨出的连接。
type SockOpts struct {
	// KeepAliveIdle:连接空闲多久后开始发送 keepalive 探测(<=0 使用 Go 默认且不设置 TCP_USER_TIMEOUT,正值最低 15s)。
	KeepAliveIdle time.Duration
	// KeepAliveTime:keepalive 探测包发送间隔(仅 KeepAliveIdle>0 时生效,<=0 回退到 30s,最低 1s)。
	KeepAliveTime time.Duration
	// KeepAliveCnt:无响应时最多发送的 keepalive 探测次数(仅 KeepAliveIdle>0 时生效,<=0 回退到 6)。
	KeepAliveCnt int
	// NoDelay:TCP_NODELAY,true = 关闭 Nagle 算法。
	NoDelay bool
	// UserTimeout:Linux TCP_USER_TIMEOUT,发包未收到 ACK 的最大等待时间。
	// 0 = 自动按 keepalive_idle + keepalive_time * keepalive_cnt 计算 (默认 210s);
	// <0 = 禁用 (使用内核默认); >0 = 显式指定(最低 1ms)。KeepAliveIdle <= 0 时不额外设置。
	UserTimeout time.Duration
}

var defaultSockOpts = SockOpts{
	KeepAliveIdle: 30 * time.Second,
	KeepAliveTime: 30 * time.Second,
	KeepAliveCnt:  6,
	NoDelay:       true,
	UserTimeout:   0,
}

func (o SockOpts) keepAliveConfig() net.KeepAliveConfig {
	if o.KeepAliveIdle <= 0 {
		return net.KeepAliveConfig{}
	}
	idle := o.KeepAliveIdle
	if idle < minKeepAliveIdle {
		idle = minKeepAliveIdle
	}
	interval := o.KeepAliveTime
	if interval <= 0 {
		interval = defaultSockOpts.KeepAliveTime
	} else if interval < minKeepAliveTime {
		interval = minKeepAliveTime
	}
	cnt := o.KeepAliveCnt
	if cnt <= 0 {
		cnt = defaultSockOpts.KeepAliveCnt
	}
	return net.KeepAliveConfig{
		Enable:   true,
		Idle:     idle,
		Interval: interval,
		Count:    cnt,
	}
}

// effectiveUserTimeout 返回最终生效的 Linux TCP_USER_TIMEOUT:
//   - KeepAliveIdle <= 0 或 UserTimeout < 0: 不额外设置 (返回 0,使用 Go/内核默认)
//   - UserTimeout > 0: 使用显式指定值 (最低 1ms)
//   - UserTimeout == 0: 自动按 KeepAlive 参数计算 idle + interval * count
func (o SockOpts) effectiveUserTimeout() time.Duration {
	if o.KeepAliveIdle <= 0 || o.UserTimeout < 0 {
		return 0
	}
	if o.UserTimeout > 0 {
		if o.UserTimeout < time.Millisecond {
			return time.Millisecond
		}
		return o.UserTimeout
	}
	ka := o.keepAliveConfig()
	return ka.Idle + ka.Interval*time.Duration(ka.Count)
}

func (o SockOpts) apply(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	if !o.NoDelay {
		// Go 的 net.TCPConn 默认已启用 TCP_NODELAY
		if err := tc.SetNoDelay(false); err != nil {
			log.Printf("TCP_NODELAY=false: %v", err)
		}
	}
	if ut := o.effectiveUserTimeout(); ut > 0 {
		setTCPUserTimeout(tc, ut)
	}
}
