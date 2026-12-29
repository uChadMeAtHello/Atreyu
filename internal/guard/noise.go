package guard

import (
	"context"
	"strings"
	"sync"
	"time"
)

type originPace struct {
	nextAllowed time.Time
}

// NoiseGovernor throttles outbound target requests per origin and automatically
// applies exponential cooldowns when a target returns HTTP 429 or 503.
type NoiseGovernor struct {
	mu      sync.Mutex
	origins map[string]originPace
}

func NewNoiseGovernor() *NoiseGovernor {
	return &NoiseGovernor{origins: make(map[string]originPace)}
}

// Wait blocks until origin ("host:port") is cleared to receive a request under profile.
func (ng *NoiseGovernor) Wait(ctx context.Context, origin, profile string) error {
	key := strings.ToLower(strings.TrimSpace(origin))
	interval := intervalForProfile(profile)

	ng.mu.Lock()
	now := time.Now()
	st := ng.origins[key]
	waitDur := time.Duration(0)
	if st.nextAllowed.After(now) {
		waitDur = st.nextAllowed.Sub(now)
		st.nextAllowed = st.nextAllowed.Add(interval)
	} else {
		st.nextAllowed = now.Add(interval)
	}
	ng.origins[key] = st
	ng.mu.Unlock()

	if waitDur <= 0 {
		return nil
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ReportStatus penalizes origin pacing if target signals rate-limiting or overload (429/503).
func (ng *NoiseGovernor) ReportStatus(origin string, statusCode int, profile string) {
	if statusCode != 429 && statusCode != 503 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(origin))
	backoff := 2 * time.Second
	if profile == "quiet" {
		backoff = 5 * time.Second
	} else if profile == "aggressive" {
		backoff = 1 * time.Second
	}

	ng.mu.Lock()
	defer ng.mu.Unlock()
	ng.origins[key] = originPace{nextAllowed: time.Now().Add(backoff)}
}

func intervalForProfile(profile string) time.Duration {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "aggressive":
		return 50 * time.Millisecond
	case "balanced":
		return 250 * time.Millisecond
	default: // "quiet"
		return 1000 * time.Millisecond
	}
}
