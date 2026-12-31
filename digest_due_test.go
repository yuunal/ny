package main

import (
	"testing"
	"time"
)

func TestDigestDue(t *testing.T) {
	loc := time.UTC
	mon0800 := time.Date(2026, 1, 5, 8, 0, 0, 0, loc) // Monday
	cases := []struct {
		name string
		c    DigestCfg
		now  time.Time
		want bool
	}{
		{"disabled", DigestCfg{Enabled: false, Freq: "weekly", Weekday: 1, Hour: 8}, mon0800, false},
		{"wrong hour", DigestCfg{Enabled: true, Freq: "weekly", Weekday: 1, Hour: 9}, mon0800, false},
		{"weekly match", DigestCfg{Enabled: true, Freq: "weekly", Weekday: 1, Hour: 8}, mon0800, true},
		{"weekly wrong day", DigestCfg{Enabled: true, Freq: "weekly", Weekday: 2, Hour: 8}, mon0800, false},
		{"already sent today", DigestCfg{Enabled: true, Freq: "weekly", Weekday: 1, Hour: 8, LastSent: "2026-01-05"}, mon0800, false},
		{"monthly match", DigestCfg{Enabled: true, Freq: "monthly", DayOfMonth: 5, Hour: 8}, mon0800, true},
		{"monthly wrong day", DigestCfg{Enabled: true, Freq: "monthly", DayOfMonth: 6, Hour: 8}, mon0800, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := digestDue(c.c, c.now); got != c.want {
				t.Errorf("digestDue(%+v, %v) = %v, want %v", c.c, c.now, got, c.want)
			}
		})
	}
}
