package shadowaead2022

import (
	"math"
	"testing"
	"time"
)

func TestValidateTimestampOverflow(t *testing.T) {
	now := int64(1796096340)
	tol := int64(TimestampTolerance / time.Second)
	cases := []struct {
		name    string
		ts      int64
		wantErr bool
	}{
		{"exact_now", now, false},
		{"lower_bound", now - tol, false},
		{"upper_bound", now + tol, false},
		{"below_lower", now - tol - 1, true},
		{"above_upper", now + tol + 1, true},
		{"zero", 0, true},
		{"min_int64", math.MinInt64, true},
		{"max_int64", math.MaxInt64, true},
		{"crafted_min_int64_diff", int64(uint64(now) + (1 << 63)), true},
		{"duration_mul_overflow_pos", now + (math.MaxInt64/int64(time.Second)) + 1, true},
		{"duration_mul_overflow_neg", now - (math.MaxInt64/int64(time.Second)) - 1, true},
	}
	for _, tc := range cases {
		err := validateTimestampAt(tc.ts, now)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: validateTimestampAt(%d, %d) err=%v, wantErr=%v", tc.name, tc.ts, now, err, tc.wantErr)
		}
	}
	if defaultSaltTTL <= 2*TimestampTolerance {
		t.Errorf("defaultSaltTTL (%v) should exceed 2*TimestampTolerance (%v)", defaultSaltTTL, 2*TimestampTolerance)
	}
}
