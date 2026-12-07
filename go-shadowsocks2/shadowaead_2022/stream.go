package shadowaead2022

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"slices"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
	"github.com/zeebo/blake3"
)

// payloadSizeMask is the maximum size of payload in bytes per SIP022.
const (
	payloadSizeMask = 0xFFFF // 64*1024 - 1
	writeChunkSize  = 0x3FFF // 16*1024 - 1: keep per-conn buffer same as AEAD v1

	// Private optional early-chunk padding extension (disabled by default):
	// When enabled, the highest bit (0x8000) of a data chunk's 2-byte length header
	// marks a padded chunk formatted as [2B BigEndian padLen][realData][randomPadding],
	// with total plaintext capped at writeChunkSize (16383 B) so receiver never spills
	// out of the shared 32K pool into the 72K pool.
	extPadFlag      = 0x8000
	extPadLenMask   = 0x7FFF
	MaxExtPadLength = writeChunkSize - 3 // leaves >=1 byte for real payload + 2B padLen
)

// PadConfig configures the private optional early-chunk padding extension for SS-2022.
// Zero value disables the extension completely (100% standard SIP022 compatible).
type PadConfig struct {
	Enabled   bool // Accept 0x8000 padded data chunks on read
	PadChunks int  // Number of initial chunks per direction to pad (0 = send standard chunks only)
	MinPad    int  // Minimum random padding bytes for padded chunks
	MaxPad    int  // Maximum random padding bytes for padded chunks
}

func (cfg PadConfig) calcPadLen(maxPadLimit int) int {
	maxPad := cfg.MaxPad
	if maxPad > maxPadLimit {
		maxPad = maxPadLimit
	}
	basePad := cfg.MinPad
	if basePad > maxPad {
		basePad = maxPad
	}
	if basePad < 0 {
		basePad = 0
	}
	if maxPad <= basePad {
		return basePad
	}
	return basePad + mrand.IntN(maxPad-basePad+1)
}

func fillRandPadding(b []byte) {
	var v uint64
	for i := range b {
		if i&7 == 0 {
			v = mrand.Uint64()
		}
		b[i] = byte(v)
		v >>= 8
	}
}

const (
	readBufSize = core.Buf4KSize  // 4 KiB pooled initial tier
	readBufMax  = core.Buf32KSize // 32 KiB pooled bulk tier (2 * 0x3FFF)
)

// SIP022 constants
const (
	// TimestampTolerance is the maximum allowed timestamp difference (30 seconds)
	TimestampTolerance = 30 * time.Second
	// Stream type constants
	HeaderTypeClientStream = 0
	HeaderTypeServerStream = 1
	// Padding constraints
	MinPaddingLength = 0
	MaxPaddingLength = 900

	READER_STATE_INIT                = 0 // reader has initialized, but not read any headers
	READER_STATE_FIXED_LENGTH_HEADER = 1 // reader has read fixed length headers
	READER_STATE_READY               = 2 // reader has read variable length headers and can receive payload chunks

	WRITER_STATE_INIT  = 0
	WRITER_STATE_READY = 1
)

var (
	ErrRepeatedSalt     = errors.New("repeated salt detected")
	ErrInvalidTimestamp = errors.New("invalid timestamp")
	ErrInvalidHeader    = errors.New("invalid header format")
)

/*
streamConn contains writer and reader separately for writing and reading data.
reader and writer has several states for indicating data or headers should be written/read

# For writing of client side:

Before writing payload, the ETH and two request headers should be written, so every write function will check whether
headers have been sent. Callers should use `InitClient` to initialize variable length header. For fast opening, try `ClientFirstWrite`.

# For reading of client side

Before reading actual payload, the server response header should be read, so every read funtion will check whether
the response header has been read.

# For writing of server side
Before writing payload, the response header should be written, so every write function will check whether
headers have been sent.

# For reading of server side

Before reading actual payload, the EITH and two reuqest headers should be read, so every read funtion will check whether
the response header has been read. Callers should use `InitServer` to read ETHs and headers.
*/
type streamConn struct {
	net.Conn
	core.ShadowCipher
	r                   *reader
	rState              int
	w                   *writer
	wState              int
	isServer            bool
	padCfg              PadConfig
	variableHeader      *RequestVariableLengthHeader
	fixedHeader         *RequestFixedLengthHeader
	responseFixedHeader *ResponseFixedLengthHeader
	receivedSalt        []byte                           // Store salt read from peer
	mySalt              []byte                           // Store our own salt for verification
	userTable           map[core.EIHHash]core.UserConfig // Extensible Identity Headers, for server
	clientID            string
	key                 []byte // key for encryption and decryption
}

type writer struct {
	io.Writer
	cipher.AEAD
	nonce            []byte
	salt             []byte
	padCfg           PadConfig
	paddedChunksLeft int
}

// for client: READER_STATE_INIT -> READER_STATE_FIXED_LENGTH_HEADER -> READER_STATE_READY
// for server: READER_STATE_INIT -> READER_STATE_FIXED_LENGTH_HEADER -> READER_STATE_VARIABLE_LENGTH_HEADER -> READER_STATE_READY
type reader struct {
	io.Reader
	cipher.AEAD
	nonce    []byte
	buf      []byte
	leftover []byte
	saltSize int
	nextSize int          // >0 means header was already decrypted and consumed by more(): nextSize = rawLen + 1
	hdr      [2 + 16]byte // scratch for the length record (r.buf is allocated lazily)
	bufp        *[]byte      // pooled backing array of buf (nil when buf is nil)
	extPad      bool         // accept 0x8000 padded data chunks (private extension)
	largeChunks bool         // true if last decrypted chunk exceeded Buf32KSize (32K/64K): signals relay copyActive to upgrade to 72K
}

// ensureBuf makes r.buf at least n bytes long by borrowing from shared core recBufPools on demand.
func (r *reader) ensureBuf(n int) {
	if len(r.buf) >= n {
		return
	}
	r.releaseBuf()
	r.buf, r.bufp = core.GetRecBuf(n)
}

// RequestFixedLengthHeader represents the SIP022 fixed-length header
type RequestFixedLengthHeader struct {
	Type      byte   // HeaderTypeClientStream or HeaderTypeServerStream
	Timestamp int64  // Unix epoch timestamp (8 bytes)
	Length    uint16 // Next chunk's plaintext length
}

// RequestVariableLengthHeader represents the SIP022 variable-length header
type RequestVariableLengthHeader struct {
	Addr          socks.Addr // Target address (includes type, address, and port)
	PaddingLength uint16     // Padding length
	Padding       []byte     // Random padding
	Payload       []byte     // Initial payload
}

// ResponseFixedLengthHeader represents the SIP022 response fixed-length header
type ResponseFixedLengthHeader struct {
	Type        byte   // HeaderTypeServerStream
	Timestamp   int64  // Unix epoch timestamp (8 bytes)
	RequestSalt []byte // 16 or 32 bytes depending on cipher
	Length      uint16 // Next chunk's plaintext length
}

// validateTimestamp checks if the timestamp is within the allowed tolerance.
// Compares directly against [now-tol, now+tol] in seconds to avoid int64
// subtraction (-math.MinInt64) and time.Duration multiplication overflow.
func validateTimestamp(timestamp int64) error {
	return validateTimestampAt(timestamp, time.Now().Unix())
}

func validateTimestampAt(timestamp, now int64) error {
	tol := int64(TimestampTolerance / time.Second)
	if timestamp < now-tol || timestamp > now+tol {
		return ErrInvalidTimestamp
	}
	return nil
}

// EncodeFixedLengthHeader encodes a fixed-length header for transmission
func EncodeFixedLengthHeader(header *RequestFixedLengthHeader) []byte {
	buf := make([]byte, 11) // 1 + 8 + 2
	buf[0] = header.Type
	binary.BigEndian.PutUint64(buf[1:], uint64(header.Timestamp))
	binary.BigEndian.PutUint16(buf[9:], header.Length)
	return buf
}

// EncodeVariableLengthHeader encodes a variable-length header for transmission
func EncodeVariableLengthHeader(header *RequestVariableLengthHeader) []byte {
	addrLen := len(header.Addr)
	totalLen := addrLen + 2 + int(header.PaddingLength) + len(header.Payload)
	buf := make([]byte, totalLen)

	pos := 0
	pos += copy(buf[pos:], header.Addr)
	binary.BigEndian.PutUint16(buf[pos:], header.PaddingLength)
	pos += 2
	pos += copy(buf[pos:], header.Padding)
	copy(buf[pos:], header.Payload)

	return buf
}

// EncodeResponseFixedLengthHeader encodes a response fixed-length header
func EncodeResponseFixedLengthHeader(header *ResponseFixedLengthHeader) []byte {
	buf := make([]byte, 1+8+len(header.RequestSalt)+2)
	buf[0] = header.Type
	binary.BigEndian.PutUint64(buf[1:], uint64(header.Timestamp))
	copy(buf[9:], header.RequestSalt)
	binary.BigEndian.PutUint16(buf[9+len(header.RequestSalt):], header.Length)
	return buf
}

// DecodeFixedLengthHeader decodes a fixed-length header from encrypted data
func DecodeFixedLengthHeader(data []byte) (*RequestFixedLengthHeader, error) {
	if len(data) < 11 { // 1+8+2
		return nil, ErrInvalidHeader
	}

	return &RequestFixedLengthHeader{
		Type:      data[0],
		Timestamp: int64(binary.BigEndian.Uint64(data[1:])),
		Length:    binary.BigEndian.Uint16(data[9:]),
	}, validateTimestamp(int64(binary.BigEndian.Uint64(data[1:])))
}

// DecodeVariableLengthHeader decodes a variable-length header from encrypted data
func DecodeVariableLengthHeader(data []byte) (*RequestVariableLengthHeader, error) {
	if len(data) < 7 { // minimum: 1+4+2 for IPv4
		return nil, ErrInvalidHeader
	}

	header := &RequestVariableLengthHeader{}

	// Extract SOCKS address
	addr := socks.SplitAddr(data)
	if addr == nil {
		return nil, ErrInvalidHeader
	}
	header.Addr = make([]byte, len(addr))
	copy(header.Addr, addr)
	pos := len(addr)

	if len(data) < pos+2 {
		return nil, ErrInvalidHeader
	}

	// Padding length
	header.PaddingLength = binary.BigEndian.Uint16(data[pos:])
	pos += 2

	if header.PaddingLength < MinPaddingLength || header.PaddingLength > MaxPaddingLength {
		return nil, ErrInvalidHeader
	}

	if len(data) < pos+int(header.PaddingLength) {
		return nil, ErrInvalidHeader
	}

	// Padding and initial payload
	header.Padding = data[pos : pos+int(header.PaddingLength)]
	pos += int(header.PaddingLength)

	if pos < len(data) {
		header.Payload = make([]byte, len(data[pos:]))
		copy(header.Payload, data[pos:])
	}

	return header, nil
}

// DecodeResponseFixedLengthHeader decodes a response fixed-length header
func DecodeResponseFixedLengthHeader(data []byte, saltSize int) (*ResponseFixedLengthHeader, error) {
	expectedLen := 1 + 8 + saltSize + 2
	if len(data) < expectedLen {
		return nil, ErrInvalidHeader
	}

	return &ResponseFixedLengthHeader{
		Type:        data[0],
		Timestamp:   int64(binary.BigEndian.Uint64(data[1:])),
		RequestSalt: data[9 : 9+saltSize],
		Length:      binary.BigEndian.Uint16(data[9+saltSize:]),
	}, validateTimestamp(int64(binary.BigEndian.Uint64(data[1:])))
}

// NewWriter wraps an io.Writer with AEAD encryption.
func NewWriter(w io.Writer, aead cipher.AEAD) io.Writer { return newWriter(w, aead) }

func newWriter(w io.Writer, aead cipher.AEAD) *writer {
	return &writer{
		Writer: w,
		AEAD:   aead,
		nonce:  make([]byte, aead.NonceSize()),
	}
}

// Write encrypts b into one or more records and writes them to the embedded io.Writer,
// coalescing as many records as fit in a shared scratch buffer into a single Write call.
func (w *writer) Write(b []byte) (int, error) {
	bp := core.GetBatchBuf()
	defer core.PutBatchBuf(bp)
	buf := *bp
	oh := w.Overhead()
	total := 0
	for len(b) > 0 {
		pos, consumed := 0, 0
		for len(b) > 0 {
			room := len(buf) - pos - (2 + oh) - oh
			if room <= 0 {
				break
			}
			if w.paddedChunksLeft > 0 && w.padCfg.MaxPad > 0 {
				// Keep each padded chunk plaintext <= writeChunkSize (16383 B)
				// so receiver always stays within the 32K pool (never spills to 72K).
				if room < writeChunkSize && pos > 0 {
					break
				}
				maxWire := writeChunkSize
				if maxWire > room {
					maxWire = room
				}
				maxReal := maxWire - 2 - w.padCfg.MaxPad
				if maxReal < 1 {
					maxReal = maxWire - 2
				}
				nr := len(b)
				if nr > maxReal {
					nr = maxReal
				}
				padLen := w.padCfg.calcPadLen(maxWire - 2 - nr)
				if padLen > 0 {
					plainLen := 2 + nr + padLen
					wireLen := uint16(plainLen) | extPadFlag
					buf[pos], buf[pos+1] = byte(wireLen>>8), byte(wireLen)
					w.Seal(buf[pos:pos], w.nonce, buf[pos:pos+2], nil)
					core.Increment(w.nonce)
					pos += 2 + oh

					plain := buf[pos : pos+plainLen]
					binary.BigEndian.PutUint16(plain[:2], uint16(padLen))
					copy(plain[2:2+nr], b[:nr])
					fillRandPadding(plain[2+nr : plainLen])
					w.Seal(buf[pos:pos], w.nonce, plain, nil)
					core.Increment(w.nonce)
					pos += plainLen + oh
					b = b[nr:]
					consumed += nr
					w.paddedChunksLeft--
					continue
				}
			}
			nr := len(b)
			if nr > writeChunkSize {
				nr = writeChunkSize
			}
			if nr > room {
				nr = room
			}
			buf[pos], buf[pos+1] = byte(nr>>8), byte(nr) // big-endian payload size
			w.Seal(buf[pos:pos], w.nonce, buf[pos:pos+2], nil)
			core.Increment(w.nonce)
			pos += 2 + oh
			w.Seal(buf[pos:pos], w.nonce, b[:nr], nil)
			core.Increment(w.nonce)
			pos += nr + oh
			b = b[nr:]
			consumed += nr
		}
		if _, err := w.Writer.Write(buf[:pos]); err != nil {
			return total, err
		}
		total += consumed
	}
	return total, nil
}

// ReadFrom reads from the given io.Reader until EOF or error, encrypts and
// writes to the embedded io.Writer.
func (w *writer) ReadFrom(r io.Reader) (n int64, err error) {
	bp := core.GetBuf32K()
	defer core.PutBuf32K(bp)
	buf := *bp
	for {
		nr, er := r.Read(buf)
		if nr > 0 {
			nw, ew := w.Write(buf[:nr])
			n += int64(nw)
			if ew != nil {
				return n, ew
			}
		}
		if er != nil {
			if er != io.EOF { // ignore EOF as per io.ReaderFrom contract
				err = er
			}
			return n, err
		}
	}
}

// encryptHeaderChunk encrypts header data without length prefix (SIP022 requirement)
// Headers are encrypted directly: AEAD(header_data)
func (w *writer) encryptHeaderChunk(dst, data []byte) ([]byte, error) {
	if len(data)+w.Overhead() > len(dst) {
		return nil, errors.New("no enough space for encrypting header chunk")
	}

	encryptedLen := len(data) + w.Overhead()

	// Directly encrypt header data without length prefix
	w.Seal(dst[:0], w.nonce, data, nil)
	core.Increment(w.nonce)

	return dst[:encryptedLen], nil
}

// encryptPayloadChunk encrypts payload data with length prefix
// Format: AEAD(length) + AEAD(payload)
func (w *writer) encryptDataChunk(dst, data []byte) ([]byte, error) {
	if len(data)+w.Overhead() > len(dst) {
		return nil, errors.New("no enough space for encrypting data chunk")
	}

	// Encrypt payload
	w.Seal(dst[:0], w.nonce, data, nil)
	core.Increment(w.nonce)

	return dst[:len(data)+w.Overhead()], nil
}

func (w *writer) encryptLengthChunk(dst []byte, length int) ([]byte, error) {
	if len(dst) < 2+w.Overhead() {
		return nil, errors.New("no enough space for encrypting length chunk")
	}
	// Encrypt length header (2 bytes, big-endian)
	dst[0], dst[1] = byte(length>>8), byte(length)
	w.Seal(dst[:0], w.nonce, dst[:2], nil)

	core.Increment(w.nonce)

	return dst[:2+w.Overhead()], nil
}

// NewReader wraps an io.Reader with AEAD decryption.
func NewReader(r io.Reader, aead cipher.AEAD) io.Reader { return newReader(r, aead, 32) } // Default salt size

func newReader(r io.Reader, aead cipher.AEAD, saltSize int) *reader {
	return &reader{
		Reader:   r,
		AEAD:     aead,
		nonce:    make([]byte, aead.NonceSize()),
		saltSize: saltSize,
	}
}

// readHeaderChunk reads and decrypts a header chunk (no length prefix)
func (r *reader) readHeaderChunk(expectedSize int) (int, error) {
	r.ensureBuf(expectedSize + r.Overhead())
	// Header chunks are encrypted directly without length prefix
	buf := r.buf[:expectedSize+r.Overhead()]
	_, err := io.ReadFull(r.Reader, buf)
	if err != nil {
		return 0, err
	}

	// Decrypt header
	_, err = r.Open(buf[:0], r.nonce, buf, nil)
	core.Increment(r.nonce)
	if err != nil {
		return 0, err
	}

	return expectedSize, nil
}

// readPayloadChunk reads and decrypts a payload chunk into r.buf.
func (r *reader) readPayloadChunk() (int, error) {
	size, _, err := r.readPayloadChunkInto(nil)
	return size, err
}

// readPayloadChunkInto decrypts a payload chunk directly into dst when possible
// (either zero-copy from BufReader or in-place when len(dst) >= size+oh),
// falling back to r.buf otherwise.
func (r *reader) readPaddedPayloadInto(dst []byte, size, oh int) (int, bool, error) {
	// Fast path 1: full record is already buffered in BufReader and fits in dst
	if len(dst) >= size {
		if br, ok := r.Reader.(*core.BufReader); ok {
			if rec, ok := br.Peek(size + oh); ok {
				if _, err := r.Open(dst[:0], r.nonce, rec, nil); err != nil {
					return 0, false, err
				}
				br.Discard(size + oh)
				core.Increment(r.nonce)
				padLen := int(binary.BigEndian.Uint16(dst[:2]))
				if 2+padLen >= size {
					return 0, false, ErrInvalidHeader
				}
				realLen := size - 2 - padLen
				copy(dst[:realLen], dst[2:2+realLen])
				return realLen, true, nil
			}
		}
	}

	// Fast path 2: dst is long enough to hold ciphertext + tag in place
	if len(dst) >= size+oh {
		cbuf := dst[:size+oh]
		if _, err := io.ReadFull(r.Reader, cbuf); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		if _, err := r.Open(dst[:0], r.nonce, cbuf, nil); err != nil {
			return 0, false, err
		}
		core.Increment(r.nonce)
		padLen := int(binary.BigEndian.Uint16(dst[:2]))
		if 2+padLen >= size {
			return 0, false, ErrInvalidHeader
		}
		realLen := size - 2 - padLen
		copy(dst[:realLen], dst[2:2+realLen])
		return realLen, true, nil
	}

	// Fallback: decrypt into r.buf (stays in 4K/32K pool when size <= writeChunkSize)
	r.ensureBuf(size + oh)
	buf := r.buf[:size+oh]
	decrypted := false
	if br, ok := r.Reader.(*core.BufReader); ok {
		if rec, ok := br.Peek(size + oh); ok {
			if _, err := r.Open(buf[:0], r.nonce, rec, nil); err != nil {
				r.releaseBuf()
				return 0, false, err
			}
			br.Discard(size + oh)
			core.Increment(r.nonce)
			decrypted = true
		}
	}
	if !decrypted {
		if _, err := io.ReadFull(r.Reader, buf); err != nil {
			r.releaseBuf()
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		if _, err := r.Open(buf[:0], r.nonce, buf, nil); err != nil {
			r.releaseBuf()
			return 0, false, err
		}
		core.Increment(r.nonce)
	}

	padLen := int(binary.BigEndian.Uint16(buf[:2]))
	if 2+padLen >= size {
		r.releaseBuf()
		return 0, false, ErrInvalidHeader
	}
	realLen := size - 2 - padLen
	if len(dst) >= realLen {
		copy(dst, buf[2:2+realLen])
		r.releaseBuf()
		return realLen, true, nil
	}
	copy(buf[:realLen], buf[2:2+realLen])
	return realLen, false, nil
}

func (r *reader) readPayloadChunkInto(dst []byte) (size int, inDst bool, err error) {
	oh := r.Overhead()
	var rawLen int
	if r.nextSize > 0 {
		rawLen = r.nextSize - 1
		r.nextSize = 0
	} else {
		buf := r.hdr[:2+oh]
		if _, err = io.ReadFull(r.Reader, buf); err != nil {
			return 0, false, err
		}
		if _, err = r.Open(buf[:0], r.nonce, buf, nil); err != nil {
			return 0, false, err
		}
		core.Increment(r.nonce)
		rawLen = int(buf[0])<<8 | int(buf[1])
	}

	if r.extPad && (rawLen&extPadFlag) != 0 {
		size = rawLen & extPadLenMask
		if size < 3 || size > writeChunkSize {
			return 0, false, ErrInvalidHeader
		}
		r.largeChunks = false
		return r.readPaddedPayloadInto(dst, size, oh)
	}

	size = rawLen & payloadSizeMask
	if size == 0 {
		// Empty payload chunk: still need to consume and authenticate its tag
		buf := r.hdr[:oh]
		if _, err = io.ReadFull(r.Reader, buf); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		if _, err = r.Open(buf[:0], r.nonce, buf, nil); err != nil {
			return 0, false, err
		}
		core.Increment(r.nonce)
		return 0, false, nil
	}

	r.largeChunks = size+oh > core.Buf32KSize

	// Fast path 1: full record is already buffered in BufReader and fits in dst
	if len(dst) >= size {
		if br, ok := r.Reader.(*core.BufReader); ok {
			if rec, ok := br.Peek(size + oh); ok {
				if _, err = r.Open(dst[:0], r.nonce, rec, nil); err != nil {
					return 0, false, err
				}
				br.Discard(size + oh)
				core.Increment(r.nonce)
				return size, true, nil
			}
		}
	}

	// Fast path 2: dst is long enough to hold ciphertext + tag in-place (never touch dst beyond len)
	if len(dst) >= size+oh {
		cbuf := dst[:size+oh]
		if _, err = io.ReadFull(r.Reader, cbuf); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		if _, err = r.Open(dst[:0], r.nonce, cbuf, nil); err != nil {
			return 0, false, err
		}
		core.Increment(r.nonce)
		return size, true, nil
	}

	// Fallback: read into r.buf and decrypt in-place
	r.ensureBuf(size + oh)
	buf := r.buf[:size+oh]
	if _, err = io.ReadFull(r.Reader, buf); err != nil {
		r.releaseBuf()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, false, err
	}
	if _, err = r.Open(buf[:0], r.nonce, buf, nil); err != nil {
		r.releaseBuf()
		return 0, false, err
	}
	core.Increment(r.nonce)
	return size, false, nil
}

// Read reads from the embedded io.Reader, decrypts and writes to b.
func (r *reader) Read(b []byte) (int, error) {
	// copy decrypted bytes (if any) from previous record first
	if len(r.leftover) > 0 {
		n := copy(b, r.leftover)
		r.leftover = r.leftover[n:]
		if len(r.leftover) == 0 {
			r.leftover = nil
			r.releaseBuf() // leftover may alias r.buf; it is fully consumed now
			n += r.more(b[n:])
		}
		return n, nil
	}

	for {
		n, inDst, err := r.readPayloadChunkInto(b)
		if err != nil {
			return 0, err
		}

		// If n == 0, it means we read an empty chunk, continue to next chunk
		if n == 0 {
			continue
		}

		m := n
		if !inDst {
			m = copy(b, r.buf[:n])
			if m < n { // insufficient len(b), keep leftover for next read
				r.leftover = r.buf[m:n]
				return m, nil
			}
			r.releaseBuf() // everything was copied out; return the record buffer right away
		}
		m += r.more(b[m:])
		return m, nil
	}
}

// more decrypts further buffered records straight into b without blocking.
func (r *reader) more(b []byte) (total int) {
	if len(b) == 0 {
		return 0
	}
	br, ok := r.Reader.(*core.BufReader)
	if !ok {
		return 0
	}
	oh := r.Overhead()
	for len(b) > 0 {
		var rawLen int
		if r.nextSize > 0 {
			rawLen = r.nextSize - 1
		} else {
			hdr, ok := br.Peek(2 + oh)
			if !ok {
				return
			}
			if _, err := r.Open(r.hdr[:0], r.nonce, hdr, nil); err != nil {
				return
			}
			br.Discard(2 + oh)
			core.Increment(r.nonce)
			rawLen = int(r.hdr[0])<<8 | int(r.hdr[1])
			r.nextSize = rawLen + 1
		}
		if r.extPad && (rawLen&extPadFlag) != 0 {
			// Leave padded chunks to the regular readPayloadChunkInto path.
			return
		}
		size := rawLen & payloadSizeMask
		if size == 0 || size > len(b) {
			return
		}
		rec, ok := br.Peek(size + oh)
		if !ok {
			return
		}
		if _, err := r.Open(b[:0], r.nonce, rec, nil); err != nil {
			return
		}
		br.Discard(size + oh)
		core.Increment(r.nonce)
		r.nextSize = 0
		b = b[size:]
		total += size
	}
	return
}

// WriteTo reads from the embedded io.Reader, decrypts and writes to w until
// there's no more data to write or when an error occurs. Return number of
// bytes written to w and any error encountered.
func (r *reader) WriteTo(w io.Writer) (n int64, err error) {
	defer func() {
		if len(r.leftover) == 0 {
			r.releaseBuf()
		}
	}()
	// write decrypted bytes left over from previous record
	for len(r.leftover) > 0 {
		nw, ew := w.Write(r.leftover)
		r.leftover = r.leftover[nw:]
		n += int64(nw)
		if ew != nil {
			return n, ew
		}
	}
	r.leftover = nil

	for {
		nr, er := r.readPayloadChunk()
		if er != nil {
			if er != io.EOF { // ignore EOF as per io.Copy contract (using src.WriteTo shortcut)
				err = er
			}
			break
		}

		// Skip header chunks (nr == 0)
		if nr > 0 {
			nw, ew := w.Write(r.buf[:nr])
			n += int64(nw)

			if ew != nil {
				err = ew
				break
			}
		}
	}

	return n, err
}

func (c *streamConn) loadSalt() error {
	c.receivedSalt = make([]byte, c.SaltSize())
	if _, err := io.ReadFull(c.Conn, c.receivedSalt); err != nil {
		c.receivedSalt = nil
		return err
	}
	return nil
}

func (c *streamConn) readFixedLengthHeader() error {
	size, err := c.r.readHeaderChunk(11)
	if err != nil {
		return err
	}
	fixedHeader, err := DecodeFixedLengthHeader(c.r.buf[:size])
	if err != nil {
		return err
	}

	c.fixedHeader = fixedHeader
	err = c.validateFixedLengthHeaders()
	if err != nil {
		return err
	}
	if CheckSalt(c.receivedSalt) {
		return ErrRepeatedSalt
	}
	c.rState = READER_STATE_FIXED_LENGTH_HEADER

	return nil
}

func (c *streamConn) readResponseFixedLengthHeader() error {
	size, err := c.r.readHeaderChunk(1 + 8 + 2 + len(c.receivedSalt))
	if err != nil {
		return err
	}

	rFixedHeader, err := DecodeResponseFixedLengthHeader(c.r.buf[:size], len(c.receivedSalt))
	if err != nil {
		return err
	}

	c.responseFixedHeader = rFixedHeader
	err = c.validateResponseFixedLengthHeaders()
	c.responseFixedHeader = nil
	if err != nil {
		return err
	}

	if rFixedHeader.Length > 0 {
		if _, err := c.r.readHeaderChunk(int(rFixedHeader.Length)); err != nil {
			return err
		}

		c.r.leftover = append(c.r.leftover, c.r.buf[:rFixedHeader.Length]...)
	}

	c.rState = READER_STATE_READY
	return nil
}

func (c *streamConn) readVariableLengthHeader() error {
	if c.rState != READER_STATE_FIXED_LENGTH_HEADER {
		return errors.New("fixed length header must be read before variable length header")
	}

	// Variable header size is specified in fixed header's Length field
	size, err := c.r.readHeaderChunk(int(c.fixedHeader.Length))
	if err != nil {
		return err
	}
	variableHeader, err := DecodeVariableLengthHeader(c.r.buf[:size])
	if err != nil {
		return err
	}
	variableHeader.Padding = nil // drop slice aliasing c.r.buf before releasing the pooled buffer

	c.variableHeader = variableHeader
	err = c.validateVariableLengthHeaders()
	if err != nil {
		return err
	}
	c.rState = READER_STATE_READY

	// If there's initial payload in the header, hand it to leftover and release header references
	if len(variableHeader.Payload) > 0 {
		c.r.leftover = variableHeader.Payload
		variableHeader.Payload = nil
	}

	return nil
}

func (c *streamConn) readHeaders() error {
	if c.rState == READER_STATE_READY {
		return nil
	}
	defer c.r.releaseBuf()
	if c.rState == READER_STATE_INIT {
		if c.isServer {
			err := c.readFixedLengthHeader()
			if err != nil {
				return err
			}
		} else {
			err := c.readResponseFixedLengthHeader()
			if err != nil {
				return err
			}
		}
	}
	if c.rState == READER_STATE_FIXED_LENGTH_HEADER {
		err := c.readVariableLengthHeader()
		if err != nil {
			return err
		}
	}

	return nil
}

// sendClientHeaders sends salt + EIH + fixed header + variable header for client connections
func (c *streamConn) sendClientHeaders(initialPayload []byte) error {
	padLen := 0
	consumedPadChunk := false
	if c.w.paddedChunksLeft > 0 && c.w.padCfg.MaxPad > 0 {
		maxPadLimit := MaxPaddingLength
		if room := writeChunkSize - len(c.variableHeader.Addr) - 2 - len(initialPayload); room < maxPadLimit {
			maxPadLimit = max(room, 0)
		}
		padLen = c.w.padCfg.calcPadLen(maxPadLimit)
		if len(initialPayload) == 0 && padLen == 0 && MaxPaddingLength > 0 {
			padLen = mrand.IntN(MaxPaddingLength) + 1
		}
		consumedPadChunk = padLen > 0
	} else if len(initialPayload) == 0 && MaxPaddingLength > 0 {
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		padLen = int(binary.BigEndian.Uint16(b[:]))%MaxPaddingLength + 1
	}
	c.variableHeader.PaddingLength = uint16(padLen)
	c.variableHeader.Padding = nil
	c.variableHeader.Payload = nil

	additionalHeaders, err := c.AdditionalHeaders(c.w.salt)
	if err != nil {
		return err
	}

	const fixedLen = 1 + 8 + 2
	addr := c.variableHeader.Addr
	varLen := len(addr) + 2 + padLen + len(initialPayload)
	oh := c.w.Overhead()
	totalLen := len(c.w.salt) + len(additionalHeaders) + (fixedLen + oh) + (varLen + oh)

	var buf []byte
	if totalLen <= core.BatchBufSize {
		bp := core.GetBatchBuf()
		defer core.PutBatchBuf(bp)
		buf = (*bp)[:totalLen]
	} else {
		buf = make([]byte, totalLen)
	}

	pos := copy(buf, c.w.salt)
	pos += copy(buf[pos:], additionalHeaders)

	// Encode fixed-length header plaintext in place
	fixedPos := pos
	buf[fixedPos] = HeaderTypeClientStream
	binary.BigEndian.PutUint64(buf[fixedPos+1:], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(buf[fixedPos+9:], uint16(varLen))

	// Encode variable-length header plaintext in place before sealing (so rand.Read failure leaves nonce untouched)
	varPos := fixedPos + fixedLen + oh
	vpos := varPos
	vpos += copy(buf[vpos:], addr)
	binary.BigEndian.PutUint16(buf[vpos:], uint16(padLen))
	vpos += 2
	if padLen > 0 {
		if c.w.padCfg.Enabled {
			fillRandPadding(buf[vpos : vpos+padLen])
		} else if _, err := rand.Read(buf[vpos : vpos+padLen]); err != nil {
			return err
		}
		vpos += padLen
	}
	if len(initialPayload) > 0 {
		copy(buf[vpos:], initialPayload)
	}

	// Encrypt both headers in place WITHOUT length prefix (SIP022 requirement)
	c.w.Seal(buf[fixedPos:fixedPos], c.w.nonce, buf[fixedPos:fixedPos+fixedLen], nil)
	core.Increment(c.w.nonce)
	c.w.Seal(buf[varPos:varPos], c.w.nonce, buf[varPos:varPos+varLen], nil)
	core.Increment(c.w.nonce)

	// Send everything in one write call (SIP022 requirement)
	_, err = c.w.Writer.Write(buf)
	if err == nil {
		c.wState = WRITER_STATE_READY
		if consumedPadChunk && c.w.paddedChunksLeft > 0 {
			c.w.paddedChunksLeft--
		}
	}
	return err
}

// sendServerHeader sends salt + response header (+ optional initial payload) for server connections
func (c *streamConn) sendServerHeader(initialPayload []byte) error {
	// For server, we need the client's salt to include in response
	if len(c.receivedSalt) == 0 {
		return errors.New("client salt not set for server response")
	}

	oh := c.w.Overhead()
	hdrLen := 1 + 8 + len(c.receivedSalt) + 2

	// When private extended padding is enabled on the server, emit an empty
	// ResponseFixedLengthHeader (Length=0) followed immediately in the same Write
	// by a 0x8000 padded data chunk carrying initialPayload (kept <= writeChunkSize).
	padLen := 0
	usePaddedChunk := false
	if len(initialPayload) > 0 && c.w.paddedChunksLeft > 0 && c.w.padCfg.MaxPad > 0 {
		if maxPadLimit := writeChunkSize - 2 - len(initialPayload); maxPadLimit > 0 {
			padLen = c.w.padCfg.calcPadLen(maxPadLimit)
			if padLen > 0 {
				usePaddedChunk = true
			}
		}
	}

	totalLen := len(c.w.salt) + hdrLen + oh
	var plainLen int
	if usePaddedChunk {
		plainLen = 2 + len(initialPayload) + padLen
		totalLen += (2 + oh) + (plainLen + oh)
	} else if len(initialPayload) > 0 {
		totalLen += len(initialPayload) + oh
	}

	var buf []byte
	if totalLen <= core.BatchBufSize {
		bp := core.GetBatchBuf()
		defer core.PutBatchBuf(bp)
		buf = (*bp)[:totalLen]
	} else {
		buf = make([]byte, totalLen)
	}

	pos := copy(buf, c.w.salt)

	// Encode response fixed-length header in place and encrypt WITHOUT length prefix (SIP022 requirement)
	buf[pos] = HeaderTypeServerStream
	binary.BigEndian.PutUint64(buf[pos+1:], uint64(time.Now().Unix()))
	copy(buf[pos+9:], c.receivedSalt)
	if usePaddedChunk {
		binary.BigEndian.PutUint16(buf[pos+9+len(c.receivedSalt):], 0)
	} else {
		binary.BigEndian.PutUint16(buf[pos+9+len(c.receivedSalt):], uint16(len(initialPayload)))
	}
	c.w.Seal(buf[pos:pos], c.w.nonce, buf[pos:pos+hdrLen], nil)
	core.Increment(c.w.nonce)
	pos += hdrLen + oh

	if usePaddedChunk {
		wireLen := uint16(plainLen) | extPadFlag
		buf[pos], buf[pos+1] = byte(wireLen>>8), byte(wireLen)
		c.w.Seal(buf[pos:pos], c.w.nonce, buf[pos:pos+2], nil)
		core.Increment(c.w.nonce)
		pos += 2 + oh

		plain := buf[pos : pos+plainLen]
		binary.BigEndian.PutUint16(plain[:2], uint16(padLen))
		copy(plain[2:2+len(initialPayload)], initialPayload)
		fillRandPadding(plain[2+len(initialPayload) : plainLen])
		c.w.Seal(buf[pos:pos], c.w.nonce, plain, nil)
		core.Increment(c.w.nonce)
	} else if len(initialPayload) > 0 {
		// Seal initialPayload directly into buf (buf and initialPayload do not overlap)
		c.w.Seal(buf[pos:pos], c.w.nonce, initialPayload, nil)
		core.Increment(c.w.nonce)
	}

	// Send everything in one write call
	_, err := c.w.Writer.Write(buf)
	if err == nil {
		c.wState = WRITER_STATE_READY
		if usePaddedChunk && c.w.paddedChunksLeft > 0 {
			c.w.paddedChunksLeft--
		}
	}

	return err
}

func (c *streamConn) sendHeaders(initialPayload []byte) error {
	if c.wState == WRITER_STATE_READY {
		return nil
	}

	if c.isServer {
		return c.sendServerHeader(initialPayload)
	} else {
		return c.sendClientHeaders(initialPayload)
	}
}

func (c *streamConn) initReader() error {
	if len(c.receivedSalt) == 0 {
		err := c.loadSalt()
		if err != nil {
			return err
		}
	}

	aead, err := c.Decrypter(c.key, c.receivedSalt)
	if err != nil {
		return err
	}

	c.r = newReader(core.NewBufReader(c.Conn, readBufSize, readBufMax), aead, c.SaltSize())
	c.r.extPad = c.padCfg.Enabled
	c.rState = READER_STATE_INIT

	return nil
}

func (c *streamConn) Read(b []byte) (int, error) {
	if c.r == nil {
		if err := c.initReader(); err != nil {
			return 0, err
		}
	}

	if c.rState != READER_STATE_READY {
		if err := c.readHeaders(); err != nil {
			return 0, err
		}
		if c.rState != READER_STATE_READY {
			return 0, errors.New("reader not ready")
		}
	}
	return c.r.Read(b)
}

func (c *streamConn) WriteTo(w io.Writer) (int64, error) {
	if c.r == nil {
		if err := c.initReader(); err != nil {
			return 0, err
		}
	}

	if c.rState != READER_STATE_READY {
		if err := c.readHeaders(); err != nil {
			return 0, err
		}
		if c.rState != READER_STATE_READY {
			return 0, errors.New("reader not ready")
		}
	}
	return c.r.WriteTo(w)
}

// SetVariableHeader sets the variable header for the connection
// Fixed header will be generated automatically when needed
func (c *streamConn) SetVariableHeader(variable *RequestVariableLengthHeader) error {
	c.variableHeader = variable
	return nil
}

func (c *streamConn) validateFixedLengthHeaders() error {
	if c.fixedHeader == nil {
		return errors.New("no header received")
	}
	if c.fixedHeader.Type != HeaderTypeClientStream {
		return ErrInvalidHeader
	}

	return validateTimestamp(c.fixedHeader.Timestamp)
}

func (c *streamConn) validateResponseFixedLengthHeaders() error {
	if c.responseFixedHeader == nil {
		return errors.New("no header received")
	}
	if c.responseFixedHeader.Type != HeaderTypeServerStream {
		return ErrInvalidHeader
	}

	if !slices.Equal(c.mySalt, c.responseFixedHeader.RequestSalt) {
		return errors.New("salt doesn't match")
	}

	return nil
}

func (c *streamConn) validateVariableLengthHeaders() error {
	if c.variableHeader == nil {
		return errors.New("no header received")
	}

	if c.variableHeader.PaddingLength == 0 && len(c.variableHeader.Payload) == 0 {
		return errors.New("one of padding and initial payload must be set")
	}

	return nil
}

// InitServer will read salt + Extensible Identity Headers + fixed length header + variable length header from first packet of connection
// Btw, header validating also be applied
func (c *streamConn) InitServer() error {
	var err error

	if !c.isServer {
		return nil
	}

	err = c.loadSalt()
	if err != nil {
		return err
	}

	// validate Extensible Identity Headers
	if c.IsMultiUser() {
		subkey := make([]byte, c.KeySize())
		userPskHash := make([]byte, 16)
		if _, err = io.ReadFull(c.Conn, userPskHash); err != nil {
			return err
		}

		deriveKey("shadowsocks 2022 identity subkey", c.Key(), c.receivedSalt, subkey)
		var aesCipher cipher.Block
		aesCipher, err = aes.NewCipher(subkey)
		if err != nil {
			return err
		}

		aesCipher.Decrypt(userPskHash, userPskHash)
		if u, ok := c.userTable[core.EIHHash(userPskHash)]; !ok {
			return errors.New("no such user")
		} else {
			var k []byte
			k, err = core.Base64Decode(u.Password)
			if err != nil {
				return err
			}
			c.key = k
			c.clientID = u.Name
		}
	}

	if c.r == nil {
		if err = c.initReader(); err != nil {
			return err
		}
	}

	if c.rState == READER_STATE_INIT {
		err = c.readHeaders()
		if err != nil {
			c.ReleaseRead()
			return err
		}
	}

	return nil
}

func (c *streamConn) InitClient(target socks.Addr) error {
	if c.isServer {
		return nil
	}

	c.variableHeader = &RequestVariableLengthHeader{
		Addr: target,
	}

	return nil
}

func (c *streamConn) initWriter() error {
	salt := make([]byte, c.SaltSize())
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	aead, err := c.Encrypter(c.key, salt)
	if err != nil {
		return err
	}

	c.mySalt = salt
	c.w = newWriter(c.Conn, aead)
	c.w.salt = salt
	c.w.padCfg = c.padCfg
	c.w.paddedChunksLeft = c.padCfg.PadChunks
	c.wState = WRITER_STATE_INIT

	return nil
}

// maxInitialPayload returns the largest initial payload that keeps the encoded header
// (client variable header or server initial data chunk) within writeChunkSize.
func (c *streamConn) maxInitialPayload() int {
	maxInitial := writeChunkSize
	if !c.isServer && c.variableHeader != nil {
		overhead := len(c.variableHeader.Addr) + 2
		if c.padCfg.PadChunks > 0 && c.padCfg.MaxPad > 0 {
			overhead += min(c.padCfg.MaxPad, MaxPaddingLength)
		}
		if overhead < maxInitial {
			maxInitial -= overhead
		} else {
			return 0
		}
	} else if c.isServer && c.padCfg.PadChunks > 0 && c.padCfg.MaxPad > 0 {
		if overhead := 2 + c.padCfg.MaxPad; overhead < maxInitial {
			maxInitial -= overhead
		} else {
			return 0
		}
	}
	return maxInitial
}

func (c *streamConn) Write(b []byte) (int, error) {
	if c.w == nil {
		if err := c.initWriter(); err != nil {
			return 0, err
		}
	}

	if c.wState == WRITER_STATE_INIT {
		// Limit initial payload to keep peer record size aligned with writeChunkSize
		maxInitial := c.maxInitialPayload()
		if len(b) > maxInitial {
			if err := c.sendHeaders(b[:maxInitial]); err != nil {
				return 0, err
			}
			n, err := c.w.Write(b[maxInitial:])
			return n + maxInitial, err
		} else {
			if err := c.sendHeaders(b); err != nil {
				return 0, err
			}
			return len(b), nil
		}
	}

	if c.wState != WRITER_STATE_READY {
		return 0, errors.New("writer is not ready")
	}
	return c.w.Write(b)
}

func (c *streamConn) ReadFrom(r io.Reader) (int64, error) {
	if c.w == nil {
		if err := c.initWriter(); err != nil {
			return 0, err
		}
	}

	var totalRead int64

	if c.wState == WRITER_STATE_INIT {
		if maxInitial := c.maxInitialPayload(); maxInitial > 0 {
			bp := core.GetBuf32K()
			buf := (*bp)[:maxInitial]
			for {
				nr, err := r.Read(buf)
				if nr > 0 {
					if errHeaders := c.sendHeaders(buf[:nr]); errHeaders != nil {
						core.PutBuf32K(bp)
						return 0, errHeaders
					}
					totalRead += int64(nr)
				}
				if err != nil {
					core.PutBuf32K(bp)
					if err == io.EOF {
						if nr == 0 {
							if errHeaders := c.sendHeaders(nil); errHeaders != nil {
								return 0, errHeaders
							}
						}
						return totalRead, nil
					}
					return totalRead, err
				}
				if nr > 0 {
					break
				}
			}
			core.PutBuf32K(bp)
		} else if err := c.sendHeaders(nil); err != nil {
			return 0, err
		}
	}

	if c.wState != WRITER_STATE_READY {
		return totalRead, errors.New("writer is not ready")
	}
	n, err := c.w.ReadFrom(r)
	return totalRead + n, err
}

// Generate Extensible Identity Headers
func (c *streamConn) AdditionalHeaders(salt []byte) ([]byte, error) {
	psks := c.Keys()
	n := len(psks)
	if n <= 1 {
		return nil, nil
	}
	r := make([]byte, 0, (n-1)*16)
	subkey := make([]byte, c.KeySize())
	for i := range n - 1 {
		key := psks[i]
		nextKey := psks[i+1]
		deriveKey("shadowsocks 2022 identity subkey", key, salt, subkey)
		nextKeyHash := blake3.Sum256(nextKey)
		buf := nextKeyHash[:16]
		block, err := aes.NewCipher(subkey)
		if err != nil {
			return nil, err
		}

		block.Encrypt(buf, buf)
		r = append(r, buf...)
	}

	return r, nil
}

func (c *streamConn) Target() socks.Addr {
	if c.variableHeader == nil {
		return nil
	}
	return c.variableHeader.Addr
}

// ReleaseRead returns pooled read buffers (record buffer + BufReader) without locking.
// Must be called only after all Read calls on this connection have finished.
func (c *streamConn) ReleaseRead() {
	if c.r != nil {
		c.r.leftover = nil
		c.r.largeChunks = false
		c.r.releaseBuf()
		if br, ok := c.r.Reader.(*core.BufReader); ok {
			br.Release()
		}
	}
}

func (c *streamConn) Buffered() int {
	if c.r == nil {
		return 0
	}
	return len(c.r.leftover)
}

// LargeReadBuf reports whether the last decrypted chunk exceeded core.Buf32KSize
// (e.g. 32K/64K SS-2022 chunks), signaling relay copyActive to upgrade to the 72 KiB buffer.
func (c *streamConn) LargeReadBuf() bool {
	return c.r != nil && c.r.largeChunks
}

func (c *streamConn) IsMultiUser() bool {
	return c.userTable != nil
}

func (c *streamConn) ClientID() string {
	return c.clientID
}

// for fast open, send headers
func (c *streamConn) ClientFirstWrite() error {
	if c.w == nil {
		if err := c.initWriter(); err != nil {
			return err
		}
	}

	if c.wState == WRITER_STATE_INIT {
		err := c.sendClientHeaders(nil)
		if err != nil {
			return err
		}
		c.wState = WRITER_STATE_READY
	}

	return nil
}

// NewConn wraps a stream-oriented net.Conn with cipher.
func NewConn(c net.Conn, ciph core.ShadowCipher, users []core.UserConfig, role int) core.TCPConn {
	table := core.UsersToEIHHash(users)
	var padCfg PadConfig
	if p, ok := ciph.(*cp); ok {
		padCfg = p.padCfg
	}

	return &streamConn{Conn: c, userTable: table, key: ciph.Key(), ShadowCipher: ciph, isServer: role == core.ROLE_SERVER, padCfg: padCfg}
}

// releaseBuf returns r.buf to the shared core pool.
// Callers must make sure nothing (leftover) still aliases it.
func (r *reader) releaseBuf() {
	if r.bufp != nil {
		core.PutRecBuf(r.bufp)
		r.bufp = nil
	}
	r.buf = nil
}
