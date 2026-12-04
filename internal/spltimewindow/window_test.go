package spltimewindow

import (
	"strings"
	"testing"
	"time"
)

func TestResolve(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	anchor := requireTime(t, "2024-03-31T16:30:45.123456789Z")
	for _, tc := range []struct {
		name     string
		earliest string
		latest   string
		start    string
		end      string
	}{
		{"default now", "-hour", "", "2024-03-31T15:30:45Z", "2024-03-31T16:30:45.123456789Z"},
		{"explicit now", "now()", "+1hours", "2024-03-31T16:30:45.123456789Z", "2024-03-31T17:30:45Z"},
		{"chained offsets", "-7d", "-7d+5h", "2024-03-24T16:30:45Z", "2024-03-24T21:30:45Z"},
		{"month clamp", "-mon", "now", "2024-02-29T17:30:45Z", "2024-03-31T16:30:45.123456789Z"},
		{"month snap and offset", "-mon@month+7d", "@mon", "2024-02-08T05:00:00Z", "2024-03-01T05:00:00Z"},
		{"quarter and year snaps", "@year", "+qtr@quarter", "2024-01-01T05:00:00Z", "2024-04-01T04:00:00Z"},
		{"week snaps", "@w1", "@w7", "2024-03-25T04:00:00Z", "2024-03-31T04:00:00Z"},
		{"local and RFC3339", "03/31/2024:01:00:00", "2024-03-31T02:00:00-04:00", "2024-03-31T05:00:00Z", "2024-03-31T06:00:00Z"},
		{"unpadded dates", "3/01/2024:01:00:00", "03/2/2024:02:00:00", "2024-03-01T06:00:00Z", "2024-03-02T07:00:00Z"},
		{"precise Unix seconds", "-0.000000001", "1711902645.123456789", "1969-12-31T23:59:59.999999999Z", "2024-03-31T16:30:45.123456789Z"},
		{"earliest event", "0", "1", "1900-01-01T00:00:00Z", "1970-01-01T00:00:01Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, end, err := Resolve(tc.earliest, tc.latest, anchor, location)
			if err != nil {
				t.Fatal(err)
			}
			if !start.Equal(requireTime(t, tc.start)) || !end.Equal(requireTime(t, tc.end)) {
				t.Fatalf("Resolve(%q, %q) = [%s, %s), want [%s, %s)", tc.earliest, tc.latest, start, end, tc.start, tc.end)
			}
		})
	}
}

func TestResolveDST(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		anchor string
		start  string
		end    string
		want   string
	}{
		{"calendar and elapsed", "2024-03-10T16:30:00Z", "-24h", "-1d", "2024-03-09T17:30:00Z"},
		{"folded hour", "2024-11-03T06:30:00Z", "@h", "now", "2024-11-03T06:00:00Z"},
		{"folded wall clock", "2024-11-03T08:00:00Z", "11/03/2024:01:15:00", "now", "2024-11-03T05:15:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start, end, err := Resolve(tc.start, tc.end, requireTime(t, tc.anchor), location)
			if err != nil {
				t.Fatal(err)
			}
			resolved := start
			if tc.end == "-1d" {
				resolved = end
			}
			if !resolved.Equal(requireTime(t, tc.want)) {
				t.Fatalf("Resolve(%q, %q) = [%s, %s), want %s", tc.start, tc.end, start, end, tc.want)
			}
		})
	}
}

func TestResolveRejectsInvalidRanges(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	anchor := requireTime(t, "2024-03-10T16:30:00Z")
	for _, tc := range []struct {
		earliest string
		latest   string
		want     string
	}{
		{"", "now", "require earliest"},
		{"-1d", "-2d", "earliest must be before latest"},
		{"now", "now()", "earliest must be before latest"},
		{"0", "0", "earliest-data sentinel"},
		{"-rt-5m", "now", "real-time syntax"},
		{"-9999999999999999999999999d", "now", "magnitude"},
		{"-362y", "now", "outside the supported"},
		{"0", "9214646400.000000001", "outside the supported"},
		{"03/10/2024:02:30:00", "now", "does not exist"},
		{"04/31/2024:02:30:00", "now", "local timestamp"},
	} {
		t.Run(tc.earliest+"/"+tc.latest, func(t *testing.T) {
			_, _, err := Resolve(tc.earliest, tc.latest, anchor, location)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Resolve(%q, %q) error = %v, want %q", tc.earliest, tc.latest, err, tc.want)
			}
		})
	}
}

func requireTime(t *testing.T, value string) time.Time {
	t.Helper()
	result, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
