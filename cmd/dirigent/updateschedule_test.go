package main

import (
	"testing"
	"time"
)

func TestScheduleNext(t *testing.T) {
	const layout = "2006-01-02 15:04"
	// 2026-12-24 is a Thursday.
	for _, tc := range []struct {
		s          schedule
		from, want string
	}{
		{schedule{Every: "day", At: "04:15"}, "2026-12-24 04:14", "2026-12-24 04:15"},
		{schedule{Every: "day", At: "04:15"}, "2026-12-24 04:15", "2026-12-25 04:15"},
		{schedule{Every: "3h", At: "10:30"}, "2026-12-24 11:00", "2026-12-24 13:30"},
		{schedule{Every: "3h", At: "10:30"}, "2026-12-24 23:00", "2026-12-25 01:30"},
		{schedule{Every: "6h", At: "22:00"}, "2026-12-24 00:00", "2026-12-24 04:00"},
		{schedule{Every: "12h", At: "20:05"}, "2026-12-24 08:05", "2026-12-24 20:05"},
		{schedule{Every: "week", At: "12:00", Day: time.Thursday}, "2026-12-24 11:00", "2026-12-24 12:00"},
		{schedule{Every: "week", At: "12:00", Day: time.Thursday}, "2026-12-24 13:00", "2026-12-31 12:00"},
		{schedule{Every: "week", At: "12:00", Day: time.Sunday}, "2026-12-24 13:00", "2026-12-27 12:00"},
	} {
		from, _ := time.Parse(layout, tc.from)
		if got := tc.s.next(from).Format(layout); got != tc.want {
			t.Errorf("%+v after %s: %s, want %s", tc.s, tc.from, got, tc.want)
		}
	}
	for _, s := range []schedule{{}, {Every: "day", At: "25:00"}, {Every: "hour", At: "04:15"}, {Every: "week", At: "04:15", Day: 7}} {
		if s.validate() == nil {
			t.Errorf("%+v was accepted", s)
		}
	}
}
