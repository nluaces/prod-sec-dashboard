package main

import (
	"testing"
	"time"
)

func TestHighestTag(t *testing.T) {
	cases := []struct {
		tags []string
		want string
		ok   bool
	}{
		{[]string{"2.9.0", "2.10.0", "2.2.5"}, "2.10.0", true},
		{[]string{"3.5.4", "3.5.10", "3.5.9"}, "3.5.10", true},
		{[]string{"2.3.0", "10.0.0", "9.9.9"}, "10.0.0", true},
		{[]string{"latest", "2.2.2-1"}, "", false},
		{nil, "", false},
	}
	for _, c := range cases {
		got, ok := highestTag(c.tags)
		if got != c.want || ok != c.ok {
			t.Errorf("highestTag(%v) = %q,%v want %q,%v", c.tags, got, ok, c.want, c.ok)
		}
	}
}

func TestTagSortKey(t *testing.T) {
	if tagSortKey("2.10.0") <= tagSortKey("2.9.0") {
		t.Error("2.10.0 must sort above 2.9.0")
	}
	if got := tagSortKey("2.2.2-1"); got != "002.002.002" {
		t.Errorf("got %q", got)
	}
	if got := tagSortKey("unknown"); got != "000.000.000" {
		t.Errorf("got %q", got)
	}
	ranks := []string{"Critical", "High", "Unknown", "Medium", "Low"}
	for i := 1; i < len(ranks); i++ {
		if severityRank(ranks[i-1]) >= severityRank(ranks[i]) {
			t.Errorf("%s must rank above %s", ranks[i-1], ranks[i])
		}
	}
}

func TestHealthGradeValue(t *testing.T) {
	grades := []rhFreshness{
		{Grade: "B", StartDate: "2026-11-01T00:00:00+00:00", EndDate: "2026-12-10T00:00:00+00:00"},
		{Grade: "C", StartDate: "2026-12-10T00:00:00+00:00", EndDate: "2027-02-08T00:00:00+00:00"},
		{Grade: "F", StartDate: "2027-02-08T00:00:00+00:00"},
	}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	cases := map[string]float64{
		"2026-10-01T00:00:00Z": 0, // before the first period
		"2026-12-04T00:00:00Z": 2, // B
		"2026-12-10T00:00:00Z": 3, // boundary belongs to the next period
		"2030-01-01T00:00:00Z": 6, // open-ended F
	}
	for now, want := range cases {
		if got := healthGradeValue(grades, at(now)); got != want {
			t.Errorf("healthGradeValue at %s = %v, want %v", now, got, want)
		}
	}
	if healthGradeValue(nil, time.Now()) != 0 {
		t.Error("no grades must give 0")
	}
}

func TestNextDowngradeTime(t *testing.T) {
	grades := []rhFreshness{
		{Grade: "C", StartDate: "2026-12-10T00:00:00+00:00", EndDate: "2027-02-08T00:00:00+00:00"},
		{Grade: "D", StartDate: "2027-02-08T00:00:00+00:00", EndDate: "2027-11-10T00:00:00+00:00"},
		{Grade: "F", StartDate: "2027-11-10T00:00:00+00:00"},
	}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	if got, ok := nextDowngradeTime(grades, at("2026-12-15T00:00:00Z")); !ok || got != float64(at("2027-02-08T00:00:00Z").Unix()) {
		t.Errorf("in C: got %v,%v want the C/D boundary", got, ok)
	}
	if got, ok := nextDowngradeTime(grades, at("2027-02-08T00:00:00Z")); !ok || got != float64(at("2027-11-10T00:00:00Z").Unix()) {
		t.Errorf("boundary belongs to D: got %v,%v want the D/F boundary", got, ok)
	}
	if _, ok := nextDowngradeTime(grades, at("2030-01-01T00:00:00Z")); ok {
		t.Error("open-ended F has no downgrade")
	}
	if _, ok := nextDowngradeTime(grades, at("2026-01-01T00:00:00Z")); ok {
		t.Error("before the first period has no downgrade")
	}
	if _, ok := nextDowngradeTime(nil, time.Now()); ok {
		t.Error("no grades has no downgrade")
	}
}
