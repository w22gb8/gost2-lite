// Package shadowaead provides an exact, bounded replay filter made of two
// generations of maps. It needs no goroutine and no third-party bloom filter.
//
// An entry lives in the current generation until the next rotation, then in the
// old generation until the rotation after that. Rotation happens
//   - lazily on access once ttl has elapsed (time mode, e.g. SIP022: ttl = 60s), and/or
//   - when the current generation holds maxItems entries (count mode, e.g. AEAD v1).
//
// In time mode every salt is therefore remembered for at least ttl (and at most 2*ttl).
// In count mode at least maxItems of the most recent salts are remembered.
// A nil *Filter is valid and disables filtering.
package shadowaead

import (
	"crypto/sha256"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultSaltCapacity = 10000
	envSaltCapacity     = "SHADOWSOCKS_SF_CAPACITY"
)

// saltKey is a pointer-free fixed-size map key for 16/24/32-byte salts, avoiding
// per-insert string heap allocations and keeping filter maps GC-noscan.
type saltKey struct {
	n uint8
	b [32]byte
}

func makeSaltKey(salt []byte) saltKey {
	var k saltKey
	if len(salt) <= len(k.b) {
		k.n = uint8(len(salt))
		copy(k.b[:], salt)
		return k
	}
	k.n = 255
	k.b = sha256.Sum256(salt)
	return k
}

type Filter struct {
	mu        sync.Mutex
	cur, old  map[saltKey]struct{}
	ttl       time.Duration // 0: never rotate by time
	maxItems  int           // 0: never rotate by count
	rotatedAt time.Time
	now       func() time.Time // replaceable in tests
}

// NewSaltFilter returns a filter. Pass ttl > 0 and/or maxItems > 0. If both are zero the
// filter never rotates (unbounded memory), so callers should avoid that.
func NewSaltFilter(ttl time.Duration, maxItems int) *Filter {
	f := &Filter{ttl: ttl, maxItems: maxItems, now: time.Now}
	f.cur = make(map[saltKey]struct{})
	f.rotatedAt = f.now()
	return f
}

func (f *Filter) rotateLocked(now time.Time) {
	if f.ttl > 0 {
		since := now.Sub(f.rotatedAt)
		if since >= 2*f.ttl { // idle for a long time: everything is expired
			f.old, f.cur = nil, make(map[saltKey]struct{})
			f.rotatedAt = now
			return
		}
		if since >= f.ttl {
			f.old, f.cur = f.cur, make(map[saltKey]struct{})
			f.rotatedAt = now
			return
		}
	}
	if f.maxItems > 0 && len(f.cur) >= f.maxItems {
		f.old, f.cur = f.cur, make(map[saltKey]struct{}, f.maxItems)
		f.rotatedAt = now
	}
}

// Repeated reports whether salt has been seen before. If not, it records the
// salt. Test-and-add is atomic, so concurrent replays cannot both pass.
func (f *Filter) Repeated(salt []byte) bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateLocked(f.now())
	k := makeSaltKey(salt)
	if _, ok := f.cur[k]; ok {
		return true
	}
	if _, ok := f.old[k]; ok { // lookup in a nil map is fine
		return true
	}
	f.cur[k] = struct{}{}
	return false
}

// Add records salt without testing (e.g. a salt we generated ourselves).
func (f *Filter) Add(salt []byte) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateLocked(f.now())
	f.cur[makeSaltKey(salt)] = struct{}{}
}

// Len returns the number of remembered salts (both generations).
func (f *Filter) Len() int {
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.cur) + len(f.old)
}

func newDefaultSaltFilter() *Filter {
	maxItems := defaultSaltCapacity
	if v := strings.TrimSpace(os.Getenv(envSaltCapacity)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			if n <= 0 {
				return nil
			}
			maxItems = n
		}
	}
	return NewSaltFilter(0, maxItems)
}

var (
	clientSaltFilter = newDefaultSaltFilter()
	serverSaltFilter = newDefaultSaltFilter()
)

// SetSaltCapacity reconfigures the global client and server salt filters.
// Passing maxItems <= 0 disables replay filtering. Must be called during startup
// before serving connections.
func SetSaltCapacity(maxItems int) {
	if maxItems <= 0 {
		clientSaltFilter = nil
		serverSaltFilter = nil
		return
	}
	clientSaltFilter = NewSaltFilter(0, maxItems)
	serverSaltFilter = NewSaltFilter(0, maxItems)
}

// AddSalt adds salt to server filter
func AddSalt(b []byte) {
	serverSaltFilter.Add(b)
}

// CheckSalt returns true if salt is repeated in server filter
func CheckSalt(b []byte) bool {
	return serverSaltFilter.Repeated(b)
}
