package main

import (
	"testing"
	"time"
)

func TestRestartScheduleNext(t *testing.T) {
	const layout = "2006-01-02 15:04"
	// 2026-12-24 is a Thursday.
	for _, tc := range []struct {
		s          restartSchedule
		from, want string
	}{
		{restartSchedule{Every: "day", At: "22:00", Day: 1}, "2026-12-24 21:59", "2026-12-24 22:00"},
		{restartSchedule{Every: "day", At: "22:00"}, "2026-12-24 22:00", "2026-12-25 22:00"},
		{restartSchedule{Every: "week", At: "05:00", Day: time.Saturday}, "2026-12-24 12:00", "2026-12-26 05:00"},
		{restartSchedule{Every: "month", At: "05:00", Day: time.Sunday}, "2026-12-24 12:00", "2027-01-03 05:00"},
		{restartSchedule{Every: "month", At: "05:00", Day: time.Sunday}, "2027-01-03 05:00", "2027-02-07 05:00"},
	} {
		from, _ := time.Parse(layout, tc.from)
		if got := tc.s.next(from).Format(layout); got != tc.want {
			t.Errorf("%+v after %s: %s, want %s", tc.s, tc.from, got, tc.want)
		}
	}
	for _, s := range []restartSchedule{{}, {Every: "week", At: "25:00"}, {Every: "3h", At: "05:00"}, {Every: "week", At: "05:00", Day: 7}} {
		if s.validate() == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
}

// Every other week starts with the next such day and keeps its pace over New Year.
func TestRestartEveryOtherWeek(t *testing.T) {
	for day := time.Sunday; day <= time.Saturday; day++ {
		now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
		s := restartSchedule{Every: "2weeks", At: "05:00", Day: day}.startingAfter(now)
		at := s.next(now)
		if at.Sub(now) > 7*24*time.Hour || at.Weekday() != day {
			t.Errorf("%s: starts %s", day, at)
		}
		for range 60 {
			next := s.next(at)
			if next.Sub(at) != 14*24*time.Hour {
				t.Fatalf("%s: %s and then %s", day, at, next)
			}
			at = next
		}
	}
}
