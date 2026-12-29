package auth

import (
	"net"
	"strings"
	"sync"
	"time"
)

// SlidingRateLimiter enforces per-IP sliding-window attempt limits on auth routes.
type SlidingRateLimiter struct {
	mu          sync.Mutex
	window      time.Duration
	maxAttempts int
	buckets     map[string][]time.Time
}

// NewSlidingRateLimiter constructs an in-memory rate limiter.
func NewSlidingRateLimiter(maxAttempts int, window time.Duration) *SlidingRateLimiter {
	return &SlidingRateLimiter{
		window:      window,
		maxAttempts: maxAttempts,
		buckets:     make(map[string][]time.Time),
	}
}

// Allow records an attempt for key and returns false if the window quota is exceeded.
func (rl *SlidingRateLimiter) Allow(key string) bool {
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	recent := rl.buckets[key][:0]
	for _, ts := range rl.buckets[key] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) >= rl.maxAttempts {
		rl.buckets[key] = recent
		return false
	}
	rl.buckets[key] = append(recent, now)
	return true
}

// ExtractClientIP normalizes net/http RemoteAddr without trusting spoofable XFF headers.
func ExtractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return host
}
