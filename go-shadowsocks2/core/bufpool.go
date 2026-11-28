package core

import "sync"

const (
	// Shared buffer sizes across relay, SOCKS5 handshake, and Shadowsocks stream readers/writers:
	//   4 KiB (4096 B):    relay smallBuf, SOCKS5 handshake scratch, AEAD v1 reader fallback L1
	//   18 KiB (16399 B):  AEAD v1 max record (16383B + 16B tag) & SS-2022 reader fallback L1
	//   32 KiB (32766 B):  relay bigBuf (2 * 0x3FFF, aligns cleanly to 2 SS records) & SS writer ReadFrom
	//   Batch (33024 B):   32 KiB + 256 (40 KiB large obj) for SS AEAD v1 & SS-2022 Write / header coalescing
	//   72 KiB (65551 B):  SS-2022 large reader fallback L2 (65535B + 16B tag)
	Buf4KSize    = 4 << 10
	RecBufTiny   = Buf4KSize
	RecBufSmall  = 0x3FFF + 16
	Buf32KSize   = 2 * 0x3FFF
	BatchBufSize = 32<<10 + 256
	RecBufLarge  = 0xFFFF + 16
)

var (
	buf4KPool  = sync.Pool{New: func() any { b := make([]byte, Buf4KSize); return &b }}
	rec18KPool = sync.Pool{New: func() any { b := make([]byte, RecBufSmall); return &b }}
	buf32KPool = sync.Pool{New: func() any { b := make([]byte, Buf32KSize); return &b }}
	batchPool  = sync.Pool{New: func() any { b := make([]byte, BatchBufSize); return &b }}
	rec72KPool = sync.Pool{New: func() any { b := make([]byte, RecBufLarge); return &b }}
)

// GetBuf4K borrows a 4 KiB buffer from the shared pool.
func GetBuf4K() *[]byte { return buf4KPool.Get().(*[]byte) }

// PutBuf4K returns a 4 KiB buffer previously obtained from GetBuf4K.
func PutBuf4K(bp *[]byte) {
	if bp != nil && len(*bp) == Buf4KSize {
		buf4KPool.Put(bp)
	}
}

// GetBuf32K borrows a 32766 B (2 * 0x3FFF) buffer from the shared pool.
func GetBuf32K() *[]byte { return buf32KPool.Get().(*[]byte) }

// PutBuf32K returns a 32766 B buffer previously obtained from GetBuf32K.
func PutBuf32K(bp *[]byte) {
	if bp != nil && len(*bp) == Buf32KSize {
		buf32KPool.Put(bp)
	}
}

// GetBatchBuf borrows a 32 KiB + 256 B coalescing write buffer from the shared pool.
func GetBatchBuf() *[]byte { return batchPool.Get().(*[]byte) }

// PutBatchBuf returns a coalescing write buffer previously obtained from GetBatchBuf.
func PutBatchBuf(bp *[]byte) {
	if bp != nil && len(*bp) == BatchBufSize {
		batchPool.Put(bp)
	}
}

// GetRecBuf borrows a buffer of at least n bytes for Shadowsocks reader fallback.
// AEAD v1 passes allowTiny=true (uses shared 4K/18K); SS-2022 passes allowTiny=false (uses 18K/72K).
func GetRecBuf(n int, allowTiny bool) ([]byte, *[]byte) {
	switch {
	case allowTiny && n <= RecBufTiny:
		bp := buf4KPool.Get().(*[]byte)
		return *bp, bp
	case n <= RecBufSmall:
		bp := rec18KPool.Get().(*[]byte)
		return *bp, bp
	case n <= RecBufLarge:
		bp := rec72KPool.Get().(*[]byte)
		return *bp, bp
	default:
		return make([]byte, n), nil
	}
}

// PutRecBuf returns a pooled buffer previously obtained from GetRecBuf.
func PutRecBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	switch len(*bp) {
	case RecBufTiny:
		buf4KPool.Put(bp)
	case RecBufSmall:
		rec18KPool.Put(bp)
	case RecBufLarge:
		rec72KPool.Put(bp)
	}
}
