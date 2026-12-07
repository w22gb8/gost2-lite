package shadowaead2022

import "testing"

func TestSetSaltCapacity(t *testing.T) {
	orig := saltFilter
	defer func() { saltFilter = orig }()

	SetSaltCapacity(0)
	if saltFilter != nil {
		t.Fatal("expected nil filter when capacity <= 0")
	}
	salt := []byte("0123456789abcdef")
	if CheckSalt(salt) || CheckSalt(salt) {
		t.Fatal("disabled filter should never report repeated salt")
	}

	SetSaltCapacity(2)
	if saltFilter == nil || saltFilter.maxItems != 2 || saltFilter.ttl != defaultSaltTTL {
		t.Fatalf("unexpected filter state: %+v", saltFilter)
	}
	if CheckSalt(salt) {
		t.Fatal("first seen salt should not be repeated")
	}
	if !CheckSalt(salt) {
		t.Fatal("second seen salt should be detected as replay")
	}
}

func TestSaltFilterValueKeys(t *testing.T) {
	f := NewSaltFilter(0, 1024)
	s16 := make([]byte, 16)
	s16[0] = 0xAA
	s32 := make([]byte, 32)
	s32[0] = 0xAA // same 16B prefix + trailing zeros: distinct length must not collide
	s40 := make([]byte, 40)
	s40[0] = 0xBB

	if f.Repeated(s16) {
		t.Fatal("16B salt first insert should not be repeated")
	}
	if f.Repeated(s32) {
		t.Fatal("32B salt with same 16B prefix should not collide with 16B salt")
	}
	if !f.Repeated(s16) || !f.Repeated(s32) {
		t.Fatal("existing 16B/32B salts should be detected as repeated")
	}
	if f.Repeated(s40) || !f.Repeated(s40) {
		t.Fatal(">32B fallback salt should record and detect replay")
	}
	if f.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", f.Len())
	}
}

func BenchmarkSaltFilterRepeated(b *testing.B) {
	f := NewSaltFilter(0, 10000)
	salt := make([]byte, 32)
	salt[0] = 0x42
	f.Add(salt)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !f.Repeated(salt) {
			b.Fatal("expected repeated")
		}
	}
}
