// Package scheduler enforces authorized UTC Day-of-Week and Time-of-Day
// execution windows on operations, automatically pausing running workers when
// exiting an authorized ROE window and resuming when entering an active window.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"atreyu/internal/db"
)

// WindowSpec represents one authorized execution time window in UTC.
type WindowSpec struct {
	ID           string `json:"id"`
	OperationID  string `json:"operation_id"`
	DaysOfWeek   []int  `json:"days_of_week"`   // 0 = Sunday .. 6 = Saturday
	StartTimeUTC string `json:"start_time_utc"` // "HH:MM" (24-hour UTC)
	EndTimeUTC   string `json:"end_time_utc"`   // "HH:MM" (24-hour UTC)
	IsEnabled    bool   `json:"is_enabled"`
}

// OperationController decouples scheduler from runtime.Engine for clean unit testing.
type OperationController interface {
	StartOperation(ctx context.Context, opID string) error
	StopOperation(ctx context.Context, opID, targetStatus string) error
}

// IsWithinWindows evaluates whether `now` falls inside at least one enabled window.
// If zero enabled windows exist for an operation, execution is unrestricted (returns true).
// Supports both standard daytime windows (09:00..17:00) and overnight windows (22:00..06:00).
func IsWithinWindows(now time.Time, windows []WindowSpec) bool {
	utc := now.UTC()
	hasEnabled := false
	curMinutes := utc.Hour()*60 + utc.Minute()
	curDay := int(utc.Weekday())
	prevDay := (curDay + 6) % 7

	for _, w := range windows {
		if !w.IsEnabled {
			continue
		}
		startMin, err1 := parseHHMM(w.StartTimeUTC)
		endMin, err2 := parseHHMM(w.EndTimeUTC)
		if err1 != nil || err2 != nil {
			continue
		}
		hasEnabled = true

		if startMin <= endMin {
			// Same-day window (e.g., 09:00 -> 17:00 UTC)
			if containsDay(w.DaysOfWeek, curDay) && curMinutes >= startMin && curMinutes < endMin {
				return true
			}
		} else {
			// Overnight midnight-wrapping window (e.g., 22:00 -> 06:00 UTC)
			if containsDay(w.DaysOfWeek, curDay) && curMinutes >= startMin {
				return true
			}
			if containsDay(w.DaysOfWeek, prevDay) && curMinutes < endMin {
				return true
			}
		}
	}

	return !hasEnabled
}

func parseHHMM(raw string) (int, error) {
	var hh, mm int
	if _, err := fmt.Sscanf(raw, "%d:%d", &hh, &mm); err != nil {
		return 0, errors.New("time must be HH:MM")
	}
	if hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, errors.New("HH:MM out of 24-hour range")
	}
	return hh*60 + mm, nil
}

func containsDay(days []int, target int) bool {
	for _, d := range days {
		if d == target {
			return true
		}
	}
	return false
}

// Service manages PostgreSQL operation_windows CRUD and background enforcement.
type Service struct {
	store *db.Store
	ctrl  OperationController

	mu           sync.Mutex
	windowPaused map[string]bool // operations auto-paused specifically by window exit
}

func NewService(store *db.Store, ctrl OperationController) *Service {
	return &Service{
		store:        store,
		ctrl:         ctrl,
		windowPaused: make(map[string]bool),
	}
}

// CreateWindow validates and persists an authorized UTC execution window.
func (s *Service) CreateWindow(ctx context.Context, in WindowSpec) (WindowSpec, error) {
	if _, err := parseHHMM(in.StartTimeUTC); err != nil {
		return WindowSpec{}, fmt.Errorf("invalid start_time_utc: %w", err)
	}
	if _, err := parseHHMM(in.EndTimeUTC); err != nil {
		return WindowSpec{}, fmt.Errorf("invalid end_time_utc: %w", err)
	}
	if len(in.DaysOfWeek) == 0 {
		return WindowSpec{}, errors.New("days_of_week must contain at least one day (0=Sun..6=Sat)")
	}
	for _, d := range in.DaysOfWeek {
		if d < 0 || d > 6 {
			return WindowSpec{}, errors.New("days_of_week entries must be 0..6")
		}
	}

	days32 := make([]int32, len(in.DaysOfWeek))
	for i, d := range in.DaysOfWeek {
		days32[i] = int32(d)
	}

	err := s.store.Pool.QueryRow(
		ctx,
		`INSERT INTO operation_windows (operation_id, days_of_week, start_time_utc, end_time_utc, is_enabled)
		 VALUES (
		     $1,
		     $2,
		     $3::time,
		     $4::time,
		     $5
		 )
		 RETURNING id::text`,
		in.OperationID,
		days32,
		in.StartTimeUTC,
		in.EndTimeUTC,
		in.IsEnabled,
	).Scan(&in.ID)
	return in, err
}

// ListWindows returns all configured execution windows for operationID.
func (s *Service) ListWindows(ctx context.Context, operationID string) ([]WindowSpec, error) {
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, operation_id::text, days_of_week,
		        to_char(start_time_utc, 'HH24:MI'), to_char(end_time_utc, 'HH24:MI'), is_enabled
		 FROM operation_windows
		 WHERE operation_id = $1
		 ORDER BY created_at ASC`,
		operationID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []WindowSpec
	for rows.Next() {
		var w WindowSpec
		var days32 []int32
		if err := rows.Scan(&w.ID, &w.OperationID, &days32, &w.StartTimeUTC, &w.EndTimeUTC, &w.IsEnabled); err != nil {
			return nil, err
		}
		for _, d := range days32 {
			w.DaysOfWeek = append(w.DaysOfWeek, int(d))
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// StartSupervisor runs a periodic enforcement loop tied to ctx.
func (s *Service) StartSupervisor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.enforceTick(ctx, now)
			}
		}
	}()
}

func (s *Service) enforceTick(ctx context.Context, now time.Time) {
	if s.store == nil || s.ctrl == nil {
		return
	}
	rows, err := s.store.Pool.Query(ctx, `SELECT id::text, status FROM operations WHERE status IN ('running', 'paused')`)
	if err != nil {
		return
	}
	defer rows.Close()

	type opState struct{ id, status string }
	var ops []opState
	for rows.Next() {
		var st opState
		if rows.Scan(&st.id, &st.status) == nil {
			ops = append(ops, st)
		}
	}

	for _, op := range ops {
		wins, err := s.ListWindows(ctx, op.id)
		if err != nil || len(wins) == 0 {
			continue
		}
		allowed := IsWithinWindows(now, wins)

		s.mu.Lock()
		wasAutoPaused := s.windowPaused[op.id]
		s.mu.Unlock()

		if op.status == "running" && !allowed {
			if s.ctrl.StopOperation(ctx, op.id, "paused") == nil {
				s.mu.Lock()
				s.windowPaused[op.id] = true
				s.mu.Unlock()
			}
		} else if op.status == "paused" && wasAutoPaused && allowed {
			if s.ctrl.StartOperation(ctx, op.id) == nil {
				s.mu.Lock()
				delete(s.windowPaused, op.id)
				s.mu.Unlock()
			}
		}
	}
}
