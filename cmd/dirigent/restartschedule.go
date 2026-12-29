package main

import (
	"errors"
	"time"
)

// restartSchedule is when the maintenance window is (ADR 0051): when new
// versions are installed and what waits for a restart is restarted.
type restartSchedule struct {
	// Every is day, week, 2weeks or month. With month it is the first such
	// weekday in the month.
	Every string `json:"every"`
	// At is the time of day, hh:mm on the conductor's clock.
	At string `json:"at"`
	// Day is the weekday, 0 is Sunday. Not used with day.
	Day time.Weekday `json:"day"`
	// Odd says which of the two weeks it is with 2weeks. The conductor sets it.
	Odd bool `json:"odd,omitempty"`
}

// defaultRestarts is after the night's backup and look for updates.
var defaultRestarts = restartSchedule{Every: "week", At: "05:00", Day: time.Sunday}

func (s restartSchedule) validate() error {
	switch s.Every {
	case "day", "week", "2weeks", "month":
	default:
		return errors.New("choose how often to restart")
	}
	if _, err := time.Parse("15:04", s.At); err != nil {
		return errors.New("give the time as hh:mm")
	}
	if s.Day < time.Sunday || s.Day > time.Saturday {
		return errors.New("choose a weekday")
	}
	return nil
}

func (s restartSchedule) orDefault() restartSchedule {
	if s.validate() != nil {
		return defaultRestarts
	}
	return s
}

// startingAfter makes the first such weekday after now one of the 2weeks days.
func (s restartSchedule) startingAfter(now time.Time) restartSchedule {
	s.Odd = false
	if s.Every == "2weeks" {
		week := s
		week.Every = "week"
		s.Odd = oddWeek(week.next(now))
	}
	return s
}

// next is the first time after from. The schedule must be valid.
func (s restartSchedule) next(from time.Time) time.Time {
	at, _ := time.Parse("15:04", s.At)
	for d := 0; ; d++ {
		t := time.Date(from.Year(), from.Month(), from.Day()+d, at.Hour(), at.Minute(), 0, 0, from.Location())
		if !t.After(from) || (s.Every != "day" && t.Weekday() != s.Day) ||
			(s.Every == "2weeks" && oddWeek(t) != s.Odd) || (s.Every == "month" && t.Day() > 7) {
			continue
		}
		return t
	}
}

// oddWeek alternates every seven days for a given weekday, also over New Year,
// where the calendar's week numbers can have two odd weeks in a row.
func oddWeek(t time.Time) bool {
	days := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400
	return days/7%2 == 1
}
