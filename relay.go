package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
)

var debug bool

func debugf(format string, v ...any) {
	if debug {
		log.Printf(format, v...)
	}
}

type closeWriter interface{ CloseWrite() error }
type firstWriter interface {
	net.Conn
	NeedFirstWrite() bool
	FirstWrite() error
}
type bufferedConn interface{ Buffered() int }

const defaultFirstWriteWait = 500 * time.Millisecond

type portRange struct{ lo, hi uint16 }

// PortSet 表示一组目标 TCP 端口(支持单端口与 lo-hi 范围,逗号分隔或重复指定)。
type PortSet []portRange

func (ps *PortSet) String() string {
	if ps == nil || len(*ps) == 0 {
		return ""
	}
	var b strings.Builder
	for i, r := range *ps {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(int(r.lo)))
		if r.hi != r.lo {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(int(r.hi)))
		}
	}
	return b.String()
}

func (ps *PortSet) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		loStr, hiStr, hasRange := strings.Cut(part, "-")
		lo, err := parsePortNum(loStr)
		if err != nil {
			return err
		}
		hi := lo
		if hasRange {
			if hi, err = parsePortNum(hiStr); err != nil {
				return err
			}
			if hi < lo {
				return fmt.Errorf("invalid port range %q", part)
			}
		}
		*ps = append(*ps, portRange{lo: lo, hi: hi})
	}
	return nil
}

func parsePortNum(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(p), nil
}

func (ps PortSet) match(port uint16) bool {
	for _, r := range ps {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

// RelayOpts 控制双向转发的超时与首包合包行为。0 表示禁用对应超时或等待。
type RelayOpts struct {
	// IdleTimeout:双向都没有任何读写活动超过该时间,则关闭两侧连接。
	IdleTimeout time.Duration
	// HalfCloseTimeout:一个方向 EOF(已向对端半关闭)后,另一个方向无数据活动时的空闲超时(有持续传输则不断开)。
	HalfCloseTimeout time.Duration
	// FirstWriteWait:SS 首包合并等待客户端数据的最长时间;<=0 表示不等待直接写出握手头。
	FirstWriteWait time.Duration
	// NoWaitPorts:命中这些目标 TCP 端口时,SS 首包不等待客户端数据直接写出握手头。
	NoWaitPorts PortSet
	// Splice:非 SS 纯 TCP 转发在 Linux 上使用 splice(2) 零拷贝(此时 IdleTimeout 不生效,靠 keepalive/user_timeout/halfclose 兜底)。
	Splice bool
}

// halfConn 包装协议层连接(ss/socks5/http 缓冲等),
// 并把 CloseWrite 优先交给协议层处理(例如触发 ss 懒握手),否则路由到最底层的传输连接(*net.TCPConn)。
type halfConn struct {
	net.Conn
	raw net.Conn
}

func (c *halfConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	if cw, ok := c.raw.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.New("half-close not supported")
}

func (c *halfConn) NeedFirstWrite() bool {
	if fw, ok := c.Conn.(firstWriter); ok {
		return fw.NeedFirstWrite()
	}
	return false
}

func (c *halfConn) FirstWrite() error {
	if fw, ok := c.Conn.(firstWriter); ok {
		return fw.FirstWrite()
	}
	return nil
}

func (c *halfConn) Buffered() int {
	if bc, ok := c.Conn.(bufferedConn); ok {
		return bc.Buffered()
	}
	return 0
}

func rawOf(c net.Conn) net.Conn {
	if h, ok := c.(*halfConn); ok {
		return h.raw
	}
	return c
}

// layer 把 upper(建立在 base 之上的协议层连接)包装成保留底层半关闭能力的连接。
func layer(base, upper net.Conn) net.Conn {
	return &halfConn{Conn: upper, raw: rawOf(base)}
}

// 两级共享缓冲(来自 core):空闲连接只占 4 KiB;一旦单次读满就升级到 32766 B(2 * 0x3FFF,
// 恰好对齐两条 SS 记录,避免 32768 拆出 2 字节尾包),连续多次只读到很少数据再降回 4 KiB。
// copyActive 单向拷贝,每次成功读/写都刷新 last(用于 idle 判断)。
// 源端正常 EOF 返回 nil。
func copyActive(dst, src net.Conn, last *atomic.Int64) error {
	bp := core.GetBuf4K()
	big := false
	defer func() {
		if big {
			core.PutBuf32K(bp)
		} else {
			core.PutBuf4K(bp)
		}
	}()
	buf := *bp
	quiet := 0 // 连续"小读"次数
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			//last.Store(time.Now().UnixNano())
			w, werr := dst.Write(buf[:n])
			if w > 0 {
				last.Store(time.Now().UnixNano())
			}
			if werr != nil {
				return werr
			}
			if w < n {
				return io.ErrShortWrite
			}
			switch {
			case !big && n == len(buf): // 读满:升级
				core.PutBuf4K(bp)
				bp, big = core.GetBuf32K(), true
				buf = *bp
			case big && n <= core.Buf4KSize/2: // 大缓冲下只读到很少:累计,连续 8 次就降级
				if quiet++; quiet >= 8 {
					core.PutBuf32K(bp)
					bp, big = core.GetBuf4K(), false
					buf, quiet = *bp, 0
				}
			default:
				quiet = 0
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
	}
}

// replyDeadline 确保拨号因总超时耗尽 dl 后,仍留出极短写窗口把 502 / SOCKS5 错误码发回给客户端。
func replyDeadline(conn net.Conn, dl time.Time, timeout time.Duration) {
	if time.Until(dl) <= 0 {
		conn.SetWriteDeadline(time.Now().Add(min(timeout, time.Second)))
	}
}

// relay 在 a、b 之间双向转发。
//
//   - 某一方向读到 EOF:对另一侧执行 CloseWrite(半关闭)并继续转发反方向数据,
//     半关闭后有持续数据活动则不断开,无数据空闲满 HalfCloseTimeout(或总空闲满 IdleTimeout)时关闭两侧。
//   - 双向 IdleTimeout 内均无读写:关闭两侧。
//   - 任一方向出错(非 EOF):关闭两侧。CloseWrite 失败或不支持时只忽略,不关闭两侧,
//     由 HalfCloseTimeout / IdleTimeout 兜底。
//
// coalesceFirstWrite 在启动并发双向转发前,单协程尝试读取客户端首包并与上游 SS 握手头合并发送。
//   - wait <= 0 时跳过等待,立即发出纯头(全局关闭等待或命中 NoWaitPorts)。
//   - a 为原生 TCP 连接且 wait > 0:短暂等待首包(最多 wait),收到即合并写出;超时或 0 字节半关闭(EOF)补发纯头后继续转发。
//   - a 为协议封装连接(如 -L ss 经 -F ss 中转):若已有解码好的首包缓存则零等待直接合并写出,否则不设读超时(避免截断 AEAD 记录)立即补发纯头。
func coalesceFirstWrite(a net.Conn, b firstWriter, wait time.Duration, dl time.Time) bool {
	if wait > 0 {
		if _, ok := a.(*net.TCPConn); ok {
			bp := core.GetBuf4K()
			defer core.PutBuf4K(bp)
			buf := *bp
			t0 := time.Now()
			a.SetReadDeadline(t0.Add(wait))
			n, err := a.Read(buf)
			a.SetReadDeadline(time.Time{})
			if !dl.IsZero() {
				// 扣除等待客户端首包消耗的时间,避免 -timeout 较短或拨号接近 dl 时误杀服务端先发协议
				rawOf(b).SetDeadline(dl.Add(time.Since(t0)))
			}
			if n > 0 {
				if _, werr := b.Write(buf[:n]); werr != nil {
					return false
				}
				return err == nil || err == io.EOF || isTimeout(err)
			}
			if isTimeout(err) || err == io.EOF {
				return b.FirstWrite() == nil
			}
			return false
		}
	}

	if bc, ok := a.(bufferedConn); ok && bc.Buffered() > 0 {
		bp := core.GetBuf4K()
		defer core.PutBuf4K(bp)
		n, err := a.Read(*bp)
		if n > 0 {
			if _, werr := b.Write((*bp)[:n]); werr != nil {
				return false
			}
			return err == nil || err == io.EOF
		}
		if err != nil {
			return false
		}
	}

	return b.FirstWrite() == nil
}

func relay(a, b net.Conn, o RelayOpts, target string, port uint16, dl time.Time) {
	closeAll := sync.OnceFunc(func() { a.Close(); b.Close() })
	defer closeAll()

	if fw, ok := b.(firstWriter); ok && fw.NeedFirstWrite() {
		wait := o.FirstWriteWait
		if wait > 0 && o.NoWaitPorts.match(port) {
			debugf("relay nowait: %s -> %s", a.RemoteAddr(), target)
			wait = 0
		}
		if !coalesceFirstWrite(a, fw, wait, dl) {
			return
		}
	}
	if spliceSupported && o.Splice && underlyingTCP(a) != nil && underlyingTCP(b) != nil {
		aTCP, err := drainPrefixTCP(a, b)
		if err != nil {
			return
		}
		bTCP, err := drainPrefixTCP(b, aTCP)
		if err != nil {
			return
		}
		aTCP.SetDeadline(time.Time{})
		bTCP.SetDeadline(time.Time{})
		relaySplice(aTCP, bTCP, o.HalfCloseTimeout, closeAll)
		return
	}
	rawOf(a).SetDeadline(time.Time{})
	rawOf(b).SetDeadline(time.Time{})

	var last atomic.Int64
	last.Store(time.Now().UnixNano())

	res := make(chan error, 2)
	cp := func(dst, src net.Conn) {
		err := copyActive(dst, src, &last)
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		} else {
			closeAll()
		}
		res <- err
	}
	go cp(a, b)
	go cp(b, a)

	var (
		timer  *time.Timer
		timerC <-chan time.Time
		halfAt int64 // >0 表示已发生单向正常半关闭,记录半关闭时刻(UnixNano)
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	if o.IdleTimeout > 0 {
		timer = time.NewTimer(o.IdleTimeout)
		timerC = timer.C
	}

	for done := 0; done < 2; {
		select {
		case err := <-res:
			done++
			if done == 1 && err == nil && o.HalfCloseTimeout > 0 {
				now := time.Now().UnixNano()
				halfAt = now
				wait := o.HalfCloseTimeout
				if o.IdleTimeout > 0 {
					idleRem := min(o.IdleTimeout-time.Duration(now-last.Load()), o.IdleTimeout)
					if idleRem < wait {
						wait = max(idleRem, 0)
					}
				}
				if timer == nil {
					timer = time.NewTimer(wait)
					timerC = timer.C
				} else if timerC != nil {
					timer.Reset(wait)
				}
			}
		case <-timerC:
			now := time.Now().UnixNano()
			lastAt := last.Load()
			var wait time.Duration
			if halfAt > 0 {
				rem := min(o.HalfCloseTimeout-time.Duration(now-max(lastAt, halfAt)), o.HalfCloseTimeout)
				if rem <= 0 {
					debugf("relay half-close timeout (%s): %s <-> %s", o.HalfCloseTimeout, a.RemoteAddr(), b.RemoteAddr())
					closeAll()
					timerC = nil
					continue
				}
				wait = rem
			}
			if o.IdleTimeout > 0 {
				rem := min(o.IdleTimeout-time.Duration(now-lastAt), o.IdleTimeout)
				if rem <= 0 {
					debugf("relay idle timeout (%s): %s <-> %s", o.IdleTimeout, a.RemoteAddr(), b.RemoteAddr())
					closeAll()
					timerC = nil
					continue
				}
				if wait == 0 || rem < wait {
					wait = rem
				}
			}
			timer.Reset(wait)
		}
	}
}

// underlyingTCP 剥离外层 *socksPrefixConn,若最内层是原生 *net.TCPConn 则返回它,否则返回 nil。
func underlyingTCP(c net.Conn) *net.TCPConn {
	for {
		p, ok := c.(*socksPrefixConn)
		if !ok {
			break
		}
		c = p.Conn
	}
	tc, _ := c.(*net.TCPConn)
	return tc
}

// drainPrefixTCP 按字节流顺序将外层 *socksPrefixConn 的预读缓冲写出到 dst,并返回底层 *net.TCPConn。
func drainPrefixTCP(src, dst net.Conn) (*net.TCPConn, error) {
	for {
		p, ok := src.(*socksPrefixConn)
		if !ok {
			break
		}
		if len(p.buf) > 0 {
			if _, err := dst.Write(p.buf); err != nil {
				return nil, err
			}
			p.buf = nil
		}
		src = p.Conn
	}
	return src.(*net.TCPConn), nil
}

// relaySplice 在 Linux 上通过 (*net.TCPConn).ReadFrom 触发内核 splice(2) 双向零拷贝转发。
// 数据全程不经用户态,因此不维护 IdleTimeout,由 TCP KeepAlive、TCP_USER_TIMEOUT 与半关闭活动超时兜底。
func relaySplice(a, b *net.TCPConn, halfClose time.Duration, closeAll func()) {
	debugf("relay splice: %s <-> %s", a.RemoteAddr(), b.RemoteAddr())

	var (
		wg   sync.WaitGroup
		half atomic.Bool // 任一方向已正常 EOF
	)
	pipe := func(dst, src *net.TCPConn) {
		for {
			n, err := dst.ReadFrom(src)
			if err == nil {
				break
			}
			// 半关闭后的读超时:仅匹配 SetReadDeadline(不误判 TCP_USER_TIMEOUT 的 ETIMEDOUT);
			// 只要本轮有数据流动(n > 0)就视为活跃并续期,整窗无数据才关闭(实际空闲窗口 [T, 2T))。
			if halfClose > 0 && errors.Is(err, os.ErrDeadlineExceeded) && half.Load() {
				if n > 0 {
					_ = src.SetReadDeadline(time.Now().Add(halfClose))
					continue
				}
				debugf("relay splice half-close timeout (%s): %s <-> %s", halfClose, a.RemoteAddr(), b.RemoteAddr())
			}
			closeAll()
			return
		}
		_ = dst.CloseWrite()
		if halfClose > 0 && half.CompareAndSwap(false, true) {
			_ = dst.SetReadDeadline(time.Now().Add(halfClose)) // 对向 pipe 正在读 dst
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		pipe(a, b)
	}()
	pipe(b, a)
	wg.Wait()
}
