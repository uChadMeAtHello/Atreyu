package scheduler

import (
	"testing"
	"time"
)

func TestDaytimeAndOvernightOperationWindows(t *testing.T) {
	// Tuesday 2026-12-15 (Weekday == 2)
	dayWin := []WindowSpec{{
		DaysOfWeek:   []int{1, 2, 3, 4, 5}, // Mon..Fri
		StartTimeUTC: "09:00",
		EndTimeUTC:   "17:00",
		IsEnabled:    true,
	}}

	inside := time.Date(2026, 12, 15, 13, 30, 0, 0, time.UTC)
	outside := time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)
	if !IsWithinWindows(inside, dayWin) {
		t.Fatal("expected Tuesday 13:30 UTC to be inside 09:00..17:00 window")
	}
	if IsWithinWindows(outside, dayWin) {
		t.Fatal("expected Tuesday 20:00 UTC to be outside 09:00..17:00 window")
	}

	// Overnight window starting Tuesday 22:00 -> Wednesday 05:00 UTC
	nightWin := []WindowSpec{{
		DaysOfWeek:   []int{2}, // Starts Tuesday night
		StartTimeUTC: "22:00",
		EndTimeUTC:   "05:00",
		IsEnabled:    true,
	}}
	wedEarly := time.Date(2026, 12, 16, 3, 15, 0, 0, time.UTC) // Wednesday 03:15 UTC
	wedMorning := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
	if !IsWithinWindows(wedEarly, nightWin) {
		t.Fatal("expected Wednesday 03:15 UTC to be inside Tuesday's overnight 22:00..05:00 window")
	}
	if IsWithinWindows(wedMorning, nightWin) {
		t.Fatal("expected Wednesday 08:00 UTC to be outside overnight window")
	}
}
