package probe

import (
	"context"
	"time"

	"github.com/cyberdarwan/pqc-chaos/internal/tlshello"
)

// bisectBreakpoint binary-searches the smallest TLS record size (in bytes)
// between minKnownOK and maxKnownFail at which a padded classical ClientHello
// begins to fail. Returns (failingByteSize, true) on success.
func bisectBreakpoint(
	ctx context.Context,
	target Target,
	minKnownOK int,
	maxKnownFail int,
	baselineRTT time.Duration,
	maxTimeout time.Duration,
) (int, bool) {
	// RFC 7685 padding extension requires at least 4 bytes above the unpadded size.
	low := minKnownOK + 4
	high := maxKnownFail
	if low >= high {
		return maxKnownFail, true
	}

	// Use a tighter timeout during bisect so silent-drop middleboxes don't take
	// 10 * 5s = 50s, while still giving slow servers enough headroom.
	stepTimeout := max(baselineRTT*6, 1200*time.Millisecond)
	if stepTimeout > maxTimeout {
		stepTimeout = maxTimeout
	}

	// Binary search invariant:
	// - Sizes <= lo-1 (or minKnownOK) succeeded.
	// - Size == high is known to fail.
	lo := low
	hi := high

	// Precision of 1 byte takes at most ceil(log2(1300)) = 11 steps.
	for lo < hi {
		if ctx.Err() != nil {
			return hi, false
		}
		mid := lo + (hi-lo)/2
		out := runSingleProbe(ctx, target, tlshello.Config{
			ServerName:       target.ServerName,
			Hybrid:           false,
			TargetRecordSize: mid,
		}, stepTimeout)

		if out.ok {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	// Guard against mid-bisect rate-limiting: if every padded size failed down to low,
	// re-verify the unpadded baseline before trusting the breakpoint.
	if hi == low {
		recheck := runSingleProbe(ctx, target, tlshello.Config{
			ServerName: target.ServerName,
			Hybrid:     false,
		}, stepTimeout)
		if !recheck.ok {
			return 0, false
		}
	}

	return hi, true
}
