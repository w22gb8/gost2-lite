package core

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/go-gost/go-shadowsocks2/socks"
)

type TCPClient struct {
	config ClientConfig
}

func NewTCPClient(config ClientConfig) TCPClient {
	return TCPClient{
		config: config,
	}
}

func (c *TCPClient) Dial(target socks.Addr, server netip.AddrPort) (net.Conn, error) {
	tcpConn, err := net.DialTCP("tcp", nil, net.TCPAddrFromAddrPort(server))
	if err != nil {
		return nil, err
	}

	return c.WrapConn(tcpConn, target)
}

func (c *TCPClient) WrapConn(conn net.Conn, target socks.Addr) (net.Conn, error) {
	tcpConn := c.config.Cipher.TCPConn(conn, nil, ROLE_CLIENT)
	if err := tcpConn.InitClient(target); err != nil {
		return nil, err
	}

	return &tcpClientConn{
		Conn: conn,
		core: tcpConn,
	}, nil
}

type tcpClientConn struct {
	net.Conn
	core TCPConn
	err  error
	once sync.Once
	sent atomic.Bool
}

// NeedFirstWrite reports whether the Shadowsocks client header has not been sent yet.
func (c *tcpClientConn) NeedFirstWrite() bool {
	return !c.sent.Load()
}

// FirstWrite sends the Shadowsocks client header without payload if not already sent.
func (c *tcpClientConn) FirstWrite() error {
	if !c.sent.Load() {
		c.once.Do(func() {
			c.err = c.core.ClientFirstWrite()
			c.sent.Store(true)
		})
	}
	return c.err
}

func (c *tcpClientConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if err := c.FirstWrite(); err != nil {
		return 0, err
	}
	return c.core.Read(b)
}

func (c *tcpClientConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if !c.sent.Load() {
		var n int
		merged := false
		c.once.Do(func() {
			n, c.err = c.core.Write(b)
			c.sent.Store(true)
			merged = true
		})
		if merged {
			return n, c.err
		}
	}
	if c.err != nil {
		return 0, c.err
	}
	return c.core.Write(b)
}

func (c *tcpClientConn) ReleaseRead() {
	if rr, ok := c.core.(interface{ ReleaseRead() }); ok {
		rr.ReleaseRead()
	}
	if rr, ok := c.Conn.(interface{ ReleaseRead() }); ok {
		rr.ReleaseRead()
	}
}

func (c *tcpClientConn) LargeReadBuf() bool {
	if lr, ok := c.core.(interface{ LargeReadBuf() bool }); ok {
		return lr.LargeReadBuf()
	}
	return false
}

func (c *tcpClientConn) CloseWrite() error {
	if err := c.FirstWrite(); err != nil {
		return err
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close not supported")
}
