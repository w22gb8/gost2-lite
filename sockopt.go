package main

import (
	"net"
	"time"
)

const minKeepAliveIdle = 15 * time.Second

// SockOpts 是 TCP 套接字参数,同时作用于 -L 接受的连接和链路主动拨出的连接。
type SockOpts struct {
	// KeepAliveIdle:连接空闲多久后开始发送 keepalive 探测(最低 15s)。
	KeepAliveIdle time.Duration
	// KeepAliveTime:keepalive 探测包发送间隔(<=0 回退到 30s)。
	KeepAliveTime time.Duration
	// KeepAliveCnt:无响应时最多发送的 keepalive 探测次数(<=0 回退到 6)。
	KeepAliveCnt int
	// NoDelay:TCP_NODELAY,true = 关闭 Nagle 算法。
	NoDelay bool
	// UserTimeout:Linux TCP_USER_TIMEOUT,发包未收到 ACK 的最大等待时间(<=0 使用内核默认)。
	UserTimeout time.Duration
}

var defaultSockOpts = SockOpts{
	KeepAliveIdle: 30 * time.Second,
	KeepAliveTime: 30 * time.Second,
	KeepAliveCnt:  6,
	NoDelay:       true,
	UserTimeout:   210 * time.Second,
}

func (o SockOpts) keepAliveConfig() net.KeepAliveConfig {
	idle := o.KeepAliveIdle
	if idle < minKeepAliveIdle {
		idle = minKeepAliveIdle
	}
	interval := o.KeepAliveTime
	if interval <= 0 {
		interval = defaultSockOpts.KeepAliveTime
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

func (o SockOpts) apply(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	if !o.NoDelay {
		// Go 的 net.TCPConn 默认已启用 TCP_NODELAY
		tc.SetNoDelay(false)
	}
	if o.UserTimeout > 0 {
		setTCPUserTimeout(tc, o.UserTimeout)
	}
}
