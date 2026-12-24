package main

import (
	"errors"
	"time"
)

// schedule is when the conductor looks for updates (ADR 0039).
type schedule struct {
	// Every is 3h, 6h, 12h, day or week.
	Every string `json:"every"`
	// At is the time of day, hh:mm on the conductor's clock. With 3h, 6h and 12h
	// it is one of the times, and the others are counted from it.
	At string `json:"at"`
	// Day is the weekday with week, 0 is Sunday.
	Day time.Weekday `json:"day"`
}

// defaultSchedule is after the night's backup and before the maintenance window.
var defaultSchedule = schedule{Every: "day", At: "04:15"}

// scheduleHours is how many hours there are between the times in a day.
var scheduleHours = map[string]int{"3h": 3, "6h": 6, "12h": 12, "day": 24, "week": 24}

func (s schedule) validate() error {
	if scheduleHours[s.Every] == 0 {
		return errors.New("choose how often to look for updates")
	}
	if _, err := time.Parse("15:04", s.At); err != nil {
		return errors.New("give the time as hh:mm")
	}
	if s.Day < time.Sunday || s.Day > time.Saturday {
		return errors.New("choose a weekday")
	}
	return nil
}

func (s schedule) orDefault() schedule {
	if s.validate() != nil {
		return defaultSchedule
	}
	return s
}

// next is the first time after from. The schedule must be valid.
func (s schedule) next(from time.Time) time.Time {
	at, _ := time.Parse("15:04", s.At)
	hours := scheduleHours[s.Every]
	// Eight days, since the time may already have passed on the day a week from now.
	for d := 0; d <= 8; d++ {
		for h := at.Hour() % hours; h < 24; h += hours {
			t := time.Date(from.Year(), from.Month(), from.Day()+d, h, at.Minute(), 0, 0, from.Location())
			if t.After(from) && (s.Every != "week" || t.Weekday() == s.Day) {
				return t
			}
		}
	}
	return from.AddDate(0, 0, 7)
}
