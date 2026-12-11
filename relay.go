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
type readReleaser interface{ ReleaseRead() }
type largeReadBufer interface{ LargeReadBuf() bool }

func releaseRead(c net.Conn) {
	if rr, ok := c.(readReleaser); ok {
		rr.ReleaseRead()
	}
}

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
	// CloseUpTimeout:下行(远程→客户端)先结束后,等待上行(客户端→远程)结束的空闲超时(<=0 立即强制关闭两侧)。
	CloseUpTimeout time.Duration
	// CloseDownTimeout:上行(客户端→远程)先结束后,等待下行(远程→客户端)结束的空闲超时(<=0 立即强制关闭两侧)。
	CloseDownTimeout time.Duration
	// ErrorClose:为 true 时任意一方出错直接强制关闭两侧不等待;为 false 时对远端写错/支持半关闭的读错保留 CloseUpTimeout。
	ErrorClose bool
	// FirstWriteWait:SS 首包合并等待客户端数据的最长时间;<=0 表示不等待直接写出握手头。
	FirstWriteWait time.Duration
	// NoWaitPorts:命中这些目标 TCP 端口时,SS 首包不等待客户端数据直接写出握手头。
	NoWaitPorts PortSet
	// Splice:非 SS 纯 TCP 转发在 Linux 上使用 splice(2) 零拷贝(此时 IdleTimeout 不生效,靠 keepalive/user_timeout/close_up_timeout/close_down_timeout 兜底)。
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
	return errors.ErrUnsupported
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

func (c *halfConn) ReleaseRead() {
	if rr, ok := c.Conn.(readReleaser); ok {
		rr.ReleaseRead()
	}
}

func (c *halfConn) LargeReadBuf() bool {
	if lr, ok := c.Conn.(largeReadBufer); ok {
		return lr.LargeReadBuf()
	}
	return false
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

// 共享缓冲分级(来自 core):
//   - 默认 4 KiB <-> 32766 B(2 * 0x3FFF,恰好对齐两条 SS 记录,避免 32768 拆出 2 字节尾包);
//   - 仅当 SS-2022 对端发送 32K/64K 大帧时(LargeReadBuf() 为真),按需升到 72 KiB 实现原地解密与整块写出,
//     消除 2B/3B 碎片包;32K/72K 档下连续 8 次小读(<= 2 KiB)均自动降回 4 KiB。
var bootTime = time.Now()

const lastTouchInterval = int64(100 * time.Millisecond)

const (
	copyTier4K = iota
	copyTier32K
	copyTier72K
)

func putCopyBuf(bp *[]byte, tier int) {
	switch tier {
	case copyTier72K:
		core.PutBuf72K(bp)
	case copyTier32K:
		core.PutBuf32K(bp)
	default:
		core.PutBuf4K(bp)
	}
}

func touchLast(last *atomic.Int64) {
	now := int64(time.Since(bootTime))
	if now-last.Load() >= lastTouchInterval {
		last.Store(now)
	}
}

// writeSideError 标记"写目的端失败"(区别于读源端失败),用于决定出错后是否保留反方向半关闭超时。
type writeSideError struct{ error }

func (e writeSideError) Unwrap() error { return e.error }

func isWriteSideError(err error) bool {
	var wse writeSideError
	return errors.As(err, &wse)
}

// copyActive 单向拷贝,写活跃时按 100ms 节流刷新单调时间戳 last(用于 idle / 半关闭超时判断)。
// 源端正常 EOF 返回 nil;写目的端失败包装为 writeSideError。
func copyActive(dst, src net.Conn, last *atomic.Int64) error {
	_, err := copyActiveTracked(dst, src, last)
	return err
}

// copyActiveTracked 在 copyActive 基础上额外报告是否已向 dst 成功写出过字节。
func copyActiveTracked(dst, src net.Conn, last *atomic.Int64) (wrote bool, err error) {
	bp := core.GetBuf4K()
	tier := copyTier4K
	defer func() {
		putCopyBuf(bp, tier)
	}()
	largeSrc, _ := src.(largeReadBufer)
	buf := *bp
	quiet := 0 // 连续"小读"次数
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			if w > 0 {
				wrote = true
				touchLast(last)
			}
			if werr != nil {
				return wrote, writeSideError{werr}
			}
			if w < n {
				return wrote, writeSideError{io.ErrShortWrite}
			}
			switch {
			case tier < copyTier72K && largeSrc != nil && largeSrc.LargeReadBuf():
				// SS-2022 32K/64K 大帧:按需升 72 KiB
				putCopyBuf(bp, tier)
				bp, tier = core.GetBuf72K(), copyTier72K
				buf, quiet = *bp, 0
			case tier == copyTier4K && n == len(buf): // 读满 4K:升级到 32K
				core.PutBuf4K(bp)
				bp, tier = core.GetBuf32K(), copyTier32K
				buf = *bp
			case tier > copyTier4K && n <= core.Buf4KSize/2: // 32K/72K 档下只读到很少:累计,连续 8 次就降级
				if quiet++; quiet >= 8 {
					putCopyBuf(bp, tier)
					bp, tier = core.GetBuf4K(), copyTier4K
					buf, quiet = *bp, 0
				}
			default:
				quiet = 0
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return wrote, nil
			}
			return wrote, rerr
		}
	}
}

// replyDeadline 确保拨号因总超时耗尽 dl 后,仍留出极短写窗口把 502 / SOCKS5 错误码发回给客户端。
func replyDeadline(conn net.Conn, dl time.Time, timeout time.Duration) {
	if time.Until(dl) <= 0 {
		conn.SetWriteDeadline(time.Now().Add(min(timeout, time.Second)))
	}
}

// coalesceFirstWrite 在启动并发双向转发前,单协程尝试读取客户端首包并与上游 SS 握手头合并发送。
//   - wait <= 0 时跳过等待,立即发出纯头(全局关闭等待或命中 NoWaitPorts)。
//   - a 为原生 TCP 连接且 wait > 0:短暂等待首包(最多 wait),收到即合并写出;超时或 0 字节半关闭(EOF)补发纯头后继续转发。
//   - a 为协议封装连接(如 -L ss 经 -F ss 中转):若已有解码好的首包缓存则零等待直接合并写出,否则不设读超时(避免截断 AEAD 记录)立即补发纯头。
func coalesceFirstWrite(a net.Conn, b firstWriter, wait time.Duration) bool {
	if wait > 0 {
		if _, ok := a.(*net.TCPConn); ok {
			bp := core.GetBuf4K()
			defer core.PutBuf4K(bp)
			buf := *bp
			a.SetReadDeadline(time.Now().Add(wait))
			n, err := a.Read(buf)
			a.SetReadDeadline(time.Time{})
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

// relay 在 a、b 之间双向转发。
//
//   - 某一方向读到 EOF:对目标侧执行 CloseWrite(半关闭)并按方向进入半关闭空闲计时:
//     上行(a→b)先结束用 CloseDownTimeout,下行(b→a)先结束用 CloseUpTimeout(<=0 则立即关闭两侧)。
//   - 双向 IdleTimeout 内均无读写:关闭两侧。
//   - 仅两类远端/目标侧异常改走短超时 CloseUpTimeout(且 ErrorClose=false、CloseUpTimeout>0),让已发出响应尽量送达:
//     1) 上行写远端失败(如目标提前响应后关闭/RST,下行仍在读缓冲内响应);
//     2) 下行直连目标在已转发响应后遇到 ECONNRESET 且已对客户端成功 CloseWrite(先发 FIN 避免直接 Close 触发内核 RST 冲掉已写响应;
//        AEAD 认证失败、-F 加密隧道异常或零响应崩溃均直接强关)。
//   - 其余错误(读/写客户端失败等):立即关闭两侧。
func relay(a, b net.Conn, o RelayOpts, target string, port uint16) {
	closeAll := sync.OnceFunc(func() { a.Close(); b.Close() })
	defer closeAll()

	rawOf(a).SetDeadline(time.Time{})
	rawOf(b).SetDeadline(time.Time{})

	if fw, ok := b.(firstWriter); ok && fw.NeedFirstWrite() {
		wait := o.FirstWriteWait
		if wait > 0 && o.NoWaitPorts.match(port) {
			debugf("relay nowait: %s -> %s", a.RemoteAddr(), target)
			wait = 0
		}
		if !coalesceFirstWrite(a, fw, wait) {
			releaseRead(a)
			releaseRead(b)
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
		relaySplice(aTCP, bTCP, o.CloseUpTimeout, o.CloseDownTimeout, o.ErrorClose, closeAll)
		return
	}

	var last atomic.Int64
	last.Store(int64(time.Since(bootTime)))
	var forced atomic.Bool
	forceClose := func() {
		forced.Store(true)
		closeAll()
	}

	type copyResult struct {
		isUpstream bool // true: a(客户端)→b(远程/目标); false: b(远程/目标)→a(客户端)
		err        error
		halfClosed bool // 下行读远端出错时是否已成功对客户端 CloseWrite
	}
	res := make(chan copyResult, 2)
	cp := func(dst, src net.Conn, isUpstream bool) {
		wrote, err := copyActiveTracked(dst, src, &last)
		releaseRead(src)
		var halfClosed bool
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				if closeErr := cw.CloseWrite(); closeErr != nil && !errors.Is(closeErr, errors.ErrUnsupported) {
					err = writeSideError{closeErr}
				}
			}
		} else if !o.ErrorClose && o.CloseUpTimeout > 0 && !isUpstream && wrote && !isWriteSideError(err) && !isTunnelConn(src) && isConnReset(err) && !forced.Load() {
			// 下行直连目标在已转发响应后遇到 ECONNRESET 且未触发强关时,若客户端支持 CloseWrite,
			// 先发 FIN 让客户端无损读完已写入数据;AEAD 认证失败、加密隧道掉线或零响应崩溃直接强关。
			if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
				halfClosed = true
			}
		}
		res <- copyResult{isUpstream: isUpstream, err: err, halfClosed: halfClosed}
	}
	go cp(b, a, true)
	go cp(a, b, false)

	var (
		timer   *time.Timer
		timerC  <-chan time.Time
		halfAt  int64         // 进入半关闭空闲计时的单调时钟偏移(相对 bootTime)
		halfDur time.Duration // >0 表示已进入半关闭空闲计时,值为先结束方向决定的超时时长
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
	stopTimer := func() {
		if timer != nil {
			timer.Stop()
			timerC = nil
		}
	}

	for done := 0; done < 2; {
		select {
		case r := <-res:
			done++
			if done == 1 && !forced.Load() {
				keepHalfClose := !o.ErrorClose && r.err != nil && ((r.isUpstream && isWriteSideError(r.err)) || (!r.isUpstream && r.halfClosed))
				if r.err != nil && !keepHalfClose {
					forceClose()
					stopTimer()
					continue
				}
				// 正常上行先结束:等下行用 CloseDownTimeout(长);下行先结束或远端侧异常保活:用 CloseUpTimeout(短)
				d := o.CloseUpTimeout
				if r.isUpstream && r.err == nil {
					d = o.CloseDownTimeout
				}
				if d <= 0 {
					forceClose()
					stopTimer()
					continue
				}
				if keepHalfClose {
					if r.isUpstream {
						debugf("relay upstream write err (%v), keep downstream for %s: %s <-> %s", r.err, d, a.RemoteAddr(), b.RemoteAddr())
					} else {
						debugf("relay downstream read err (%v) after CloseWrite, wait upstream for %s: %s <-> %s", r.err, d, a.RemoteAddr(), b.RemoteAddr())
					}
				}
				halfDur = d
				now := int64(time.Since(bootTime))
				halfAt = now
				wait := halfDur
				if o.IdleTimeout > 0 {
					idleRem := min(o.IdleTimeout-time.Duration(now-last.Load()), o.IdleTimeout)
					if idleRem <= 0 {
						forceClose()
						stopTimer()
						continue
					}
					if idleRem < wait {
						wait = idleRem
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
			now := int64(time.Since(bootTime))
			lastAt := last.Load()
			var wait time.Duration
			if halfDur > 0 {
				rem := min(halfDur-time.Duration(now-max(lastAt, halfAt)), halfDur)
				if rem <= 0 {
					debugf("relay half-close timeout (%s): %s <-> %s", halfDur, a.RemoteAddr(), b.RemoteAddr())
					forceClose()
					timerC = nil
					continue
				}
				wait = rem
			}
			if o.IdleTimeout > 0 {
				rem := min(o.IdleTimeout-time.Duration(now-lastAt), o.IdleTimeout)
				if rem <= 0 {
					debugf("relay idle timeout (%s): %s <-> %s", o.IdleTimeout, a.RemoteAddr(), b.RemoteAddr())
					forceClose()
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

// isTunnelConn 判断连接是否为加密代理隧道(-F ss 经 layer() 包装的 *halfConn, 或外层再套 *socksPrefixConn)。
func isTunnelConn(c net.Conn) bool {
	for {
		p, ok := c.(*socksPrefixConn)
		if !ok {
			break
		}
		c = p.Conn
	}
	_, ok := c.(*halfConn)
	return ok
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
// 数据全程不经用户态,因此不维护 IdleTimeout,由 TCP KeepAlive、TCP_USER_TIMEOUT 与半关闭读超时兜底。
//
// 注意(勿加写超时与 LimitedReader 分片):
//   - 不要在半关闭后给 dst 叠加 SetWriteDeadline: Go 标准库 internal/poll.Splice 在 splicePump
//     写阻塞阶段若被写超时打断,会直接销毁内核临时 pipe 并丢弃管内残留字节,因此写超时绝不能像读超时那样续期。
//   - 若为安全刷新写超时而改用 io.LimitedReader 分片调用 ReadFrom,每次分片结束都会归还并重借内核 pipe,
//     反而拖累正常大流量的零拷贝主路径。
//   - 真实网络中写阻塞(对端掉线/黑洞)已由自动跟随 KeepAlive 计算的 TCP_USER_TIMEOUT 兜底,
//     不值得为极端的"对端半关闭后持续回 win=0 零窗口"场景增加复杂度。
func relaySplice(a, b *net.TCPConn, closeUp, closeDown time.Duration, errorClose bool, closeAll func()) {
	debugf("relay splice: %s <-> %s", a.RemoteAddr(), b.RemoteAddr())

	var (
		wg         sync.WaitGroup
		half       atomic.Bool // 任一方向已进入半关闭阶段
		upWriteErr atomic.Bool // 上行写目标遇到 EPIPE 或目标 RST(ECONNRESET),下行改用 closeUp 短超时收尾
	)
	pipe := func(dst, src *net.TCPConn, isUpstream bool) {
		// selfHalf: 对端先结束后,本方向继续读取 src 时的半关闭空闲超时
		// peerHalf: 本方向先结束后,对向继续读取 dst 时的半关闭空闲超时
		selfHalf, peerHalf := closeDown, closeUp
		if isUpstream {
			selfHalf, peerHalf = closeUp, closeDown
		}
		wrote := false
		for {
			n, err := dst.ReadFrom(src)
			if n > 0 {
				wrote = true
			}
			if err == nil {
				break
			}
			// 上行写目标遇到 EPIPE,或遇到 ECONNRESET 且 dst.CloseWrite() 失败(目标已进入 TCP_CLOSE,
			// 区别于客户端自身 RST 时目标仍可 CloseWrite):不强关下行,给对向设 closeUp 短超时让提前响应送达。
			if !errorClose && isUpstream && closeUp > 0 && (isBrokenPipe(err) || (isConnReset(err) && dst.CloseWrite() != nil)) {
				upWriteErr.Store(true)
				if half.CompareAndSwap(false, true) {
					debugf("relay splice upstream write err (%v), keep downstream for %s: %s <-> %s", err, closeUp, a.RemoteAddr(), b.RemoteAddr())
					_ = dst.SetReadDeadline(time.Now().Add(closeUp)) // 对向 pipe 正在读 dst
				}
				return
			}
			// 下行远端读到 RST 且已向客户端转发过数据:
			// 尝试对客户端执行 CloseWrite 验证 socket 仍可用(若客户端自身已 RST, Linux shutdown 会返回 ENOTCONN),
			// 成功则先发 FIN 保留已发送响应并让上行按 closeUp 短超时收尾。
			if !errorClose && !isUpstream && closeUp > 0 && wrote && isConnReset(err) {
				if cwErr := dst.CloseWrite(); cwErr == nil {
					if half.CompareAndSwap(false, true) {
						debugf("relay splice downstream read RST, keep upstream for %s: %s <-> %s", closeUp, a.RemoteAddr(), b.RemoteAddr())
						_ = dst.SetReadDeadline(time.Now().Add(closeUp)) // 对向 pipe 正在读 dst
					}
					return
				}
			}
			// 半关闭后的读超时:仅匹配 SetReadDeadline(不误判 TCP_USER_TIMEOUT 的 ETIMEDOUT);
			// 只要本轮有数据流动(n > 0)就视为活跃并续期,整窗无数据才关闭(实际空闲窗口 [T, 2T))。
			timeout := selfHalf
			if !isUpstream && upWriteErr.Load() {
				timeout = closeUp
			}
			if timeout > 0 && errors.Is(err, os.ErrDeadlineExceeded) && half.Load() {
				if n > 0 {
					_ = src.SetReadDeadline(time.Now().Add(timeout))
					continue
				}
				debugf("relay splice half-close timeout (%s): %s <-> %s", timeout, a.RemoteAddr(), b.RemoteAddr())
			}
			closeAll()
			return
		}
		if cwErr := dst.CloseWrite(); cwErr != nil {
			if !errorClose && isUpstream && closeUp > 0 {
				upWriteErr.Store(true)
				if half.CompareAndSwap(false, true) {
					debugf("relay splice upstream CloseWrite err (%v), keep downstream for %s: %s <-> %s", cwErr, closeUp, a.RemoteAddr(), b.RemoteAddr())
					_ = dst.SetReadDeadline(time.Now().Add(closeUp)) // 对向 pipe 正在读 dst
				}
				return
			}
			closeAll()
			return
		}
		if half.CompareAndSwap(false, true) {
			if peerHalf <= 0 {
				closeAll()
				return
			}
			_ = dst.SetReadDeadline(time.Now().Add(peerHalf)) // 对向 pipe 正在读 dst
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		pipe(a, b, false) // 下行: b(远程) -> a(客户端)
	}()
	pipe(b, a, true) // 上行: a(客户端) -> b(远程)
	wg.Wait()
}
