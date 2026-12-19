package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/updater"
)

func hours(start, end int, tz string) *api.UpdateWindow {
	return &api.UpdateWindow{Start: &start, End: &end, Timezone: tz}
}

func mustWindow(t *testing.T, s *api.UpdateWindow) *updateWindow {
	t.Helper()
	w, desc := parseUpdateWindow(s)
	if w == nil {
		t.Fatalf("no window for %+v (%s)", s, desc)
	}
	return w
}

func mustZone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func TestUpdateWindowEdges(t *testing.T) {
	rome := mustZone(t, "Europe/Rome")
	at := func(h, m int) time.Time { return time.Date(2027, 1, 12, h, m, 0, 0, rome) }
	for _, c := range []struct {
		name       string
		start, end int
		t          time.Time
		want       bool
	}{
		{"before start", 2, 5, at(1, 59), false},
		{"at start", 2, 5, at(2, 0), true},
		{"last minute", 2, 5, at(4, 59), true},
		{"end excluded", 2, 5, at(5, 0), false},
		{"midday", 2, 5, at(12, 0), false},
		{"across midnight: before start", 22, 4, at(21, 59), false},
		{"across midnight: at start", 22, 4, at(22, 0), true},
		{"across midnight: before midnight", 22, 4, at(23, 59), true},
		{"across midnight: midnight", 22, 4, at(0, 0), true},
		{"across midnight: last minute", 22, 4, at(3, 59), true},
		{"across midnight: end excluded", 22, 4, at(4, 0), false},
		{"across midnight: midday", 22, 4, at(12, 0), false},
		{"ends at midnight", 23, 0, at(23, 30), true},
		{"ends at midnight: midnight excluded", 23, 0, at(0, 0), false},
		{"starts at midnight", 0, 1, at(0, 0), true},
		{"one hour before midnight", 0, 23, at(23, 0), false},
	} {
		w := mustWindow(t, hours(c.start, c.end, "Europe/Rome"))
		if got := w.contains(c.t); got != c.want {
			t.Errorf("%s: %s at %s = %v, want %v", c.name, w, c.t.Format("15:04"), got, c.want)
		}
	}
}

func TestUpdateWindowUsesItsTimeZone(t *testing.T) {
	// 03:00 in Rome is 11:00 in Tokyo and 21:00 the day before in New York.
	instant := time.Date(2027, 1, 12, 2, 0, 0, 0, time.UTC)
	for tz, want := range map[string]bool{"Europe/Rome": true, "Asia/Tokyo": false, "America/New_York": false} {
		if got := mustWindow(t, hours(2, 5, tz)).contains(instant); got != want {
			t.Errorf("02:00-05:00 %s at %s = %v, want %v", tz, instant, got, want)
		}
	}
	if !mustWindow(t, hours(20, 23, "America/New_York")).contains(instant) {
		t.Error("20:00-23:00 New York should contain 21:00 New York time")
	}
}

func TestUpdateWindowDaylightSaving(t *testing.T) {
	// Europe/Rome, 28 March 2027: 02:00 CET jumps to 03:00 CEST (01:00 UTC).
	w := mustWindow(t, hours(2, 5, "Europe/Rome"))
	if w.contains(time.Date(2027, 3, 28, 0, 59, 0, 0, time.UTC)) {
		t.Error("01:59 CET is before the window")
	}
	if !w.contains(time.Date(2027, 3, 28, 1, 0, 0, 0, time.UTC)) {
		t.Error("03:00 CEST, right after the jump, is in the window")
	}
	if !w.contains(time.Date(2027, 3, 28, 2, 59, 0, 0, time.UTC)) {
		t.Error("04:59 CEST is in the window")
	}
	if w.contains(time.Date(2027, 3, 28, 3, 0, 0, 0, time.UTC)) {
		t.Error("05:00 CEST is after the window")
	}

	// A window inside the skipped hour does not open that day, and opens
	// again the next.
	skipped := mustWindow(t, hours(2, 3, "Europe/Rome"))
	day := time.Date(2027, 3, 27, 23, 0, 0, 0, time.UTC) // 00:00 CET
	for m := 0; m < 23*60; m++ {
		if ts := day.Add(time.Duration(m) * time.Minute); skipped.contains(ts) {
			t.Fatalf("02:00-03:00 opened on the day it does not exist, at %s", ts.In(skipped.loc))
		}
	}
	if !skipped.contains(time.Date(2027, 3, 29, 0, 30, 0, 0, time.UTC)) {
		t.Error("02:30 CEST the next day is in the window")
	}

	// Europe/Rome, 31 October 2027: 03:00 CEST goes back to 02:00 CET, so
	// 02:30 happens twice and both are in the window.
	for _, ts := range []time.Time{
		time.Date(2027, 10, 31, 0, 30, 0, 0, time.UTC), // 02:30 CEST
		time.Date(2027, 10, 31, 1, 30, 0, 0, time.UTC), // 02:30 CET
	} {
		if !skipped.contains(ts) {
			t.Errorf("%s should be in 02:00-03:00", ts.In(skipped.loc).Format("15:04 MST"))
		}
	}
	if skipped.contains(time.Date(2027, 10, 31, 2, 0, 0, 0, time.UTC)) {
		t.Error("03:00 CET is after the window")
	}
}

func TestParseUpdateWindow(t *testing.T) {
	zero, five := 0, 5
	for _, c := range []struct {
		name string
		s    *api.UpdateWindow
	}{
		{"no setting", nil},
		{"empty", &api.UpdateWindow{}},
		{"no start", &api.UpdateWindow{End: &five, Timezone: "Europe/Rome"}},
		{"no end", &api.UpdateWindow{Start: &zero, Timezone: "Europe/Rome"}},
		{"same hour", hours(3, 3, "Europe/Rome")},
		{"hour 24", hours(22, 24, "Europe/Rome")},
		{"negative hour", hours(-1, 4, "Europe/Rome")},
	} {
		if w, desc := parseUpdateWindow(c.s); w != nil {
			t.Errorf("%s: got window %s, want none (%s)", c.name, w, desc)
		}
	}

	if w := mustWindow(t, hours(0, 5, "")); w.loc != time.Local || w.start != 0 {
		t.Errorf("hour 0 without a time zone: got %s, want 00:00-05:00 server time", w)
	}
	w, desc := parseUpdateWindow(hours(2, 5, "Mars/Olympus"))
	if w == nil || w.loc != time.Local || !strings.Contains(desc, "unknown time zone") {
		t.Errorf("unknown time zone: got %v (%s), want server time", w, desc)
	}
	if w := mustWindow(t, hours(2, 5, "Europe/Rome")); w.String() != "02:00-05:00 Europe/Rome" {
		t.Errorf("String() = %q", w.String())
	}
}

// withInstall records installs instead of downloading a release.
func withInstall(t *testing.T) *[]string {
	t.Helper()
	var installed []string
	prev := installUpdate
	installUpdate = func(current, latest, baseURL string, report updater.EventReporter) {
		installed = append(installed, latest)
	}
	t.Cleanup(func() {
		installUpdate = prev
		applyUpdateWindow(nil)
		applyHostSettings(nil)
	})
	return &installed
}

// windowAway is a window that opens two hours from now (UTC).
func windowAway() *api.UpdateWindow {
	h := time.Now().UTC().Hour()
	return hours((h+2)%24, (h+3)%24, "UTC")
}

func TestAutomaticUpdateWaitsForTheWindow(t *testing.T) {
	installed := withInstall(t)
	applyHostSettings(&api.MonitorConfig{AutoUpdate: "auto"})
	applyUpdateWindow(windowAway())
	var events int
	report := func(string, string, map[string]string) { events++ }

	maybeUpdate(nil, "97.0.0", "", false, report)
	maybeUpdate(nil, "97.0.0", "", false, report)
	if len(*installed) != 0 || events != 0 {
		t.Fatalf("outside the window: installed %v, %d events; want nothing", *installed, events)
	}

	// Inside the window (now), the same update is installed.
	h := time.Now().UTC().Hour()
	applyUpdateWindow(hours(h, (h+1)%24, "UTC"))
	maybeUpdate(nil, "97.0.0", "", false, report)
	if len(*installed) != 1 {
		t.Fatalf("inside the window: installed %v, want 97.0.0", *installed)
	}
}

func TestNoWindowInstallsAtOnce(t *testing.T) {
	installed := withInstall(t)
	applyHostSettings(&api.MonitorConfig{AutoUpdate: "auto"})
	applyUpdateWindow(nil)
	maybeUpdate(nil, "97.0.1", "", false, func(string, string, map[string]string) {})
	if len(*installed) != 1 {
		t.Fatalf("no window: installed %v, want 97.0.1 at once (as before)", *installed)
	}
}

func TestAskedForAndSecurityUpdatesSkipTheWindow(t *testing.T) {
	installed := withInstall(t)
	applyHostSettings(&api.MonitorConfig{AutoUpdate: "auto"})
	applyUpdateWindow(windowAway())
	for _, u := range []*api.AgentUpdateInfo{
		{LatestVersion: "97.0.2", InstallNow: true},
		{LatestVersion: "97.0.3", Security: true},
	} {
		maybeUpdate(nil, u.LatestVersion, "", agentUpdateImmediate(u), func(string, string, map[string]string) {})
	}
	if len(*installed) != 2 {
		t.Fatalf("installed %v, want both at once", *installed)
	}
	if agentUpdateImmediate(nil) || agentUpdateImmediate(&api.AgentUpdateInfo{LatestVersion: "97.0.4"}) {
		t.Error("a plain update must wait for the window")
	}
}

func TestWindowDoesNotTurnOnUpdates(t *testing.T) {
	installed := withInstall(t)
	applyHostSettings(&api.MonitorConfig{AutoUpdate: "notify"})
	h := time.Now().UTC().Hour()
	applyUpdateWindow(hours(h, (h+1)%24, "UTC"))
	maybeUpdate(nil, "97.0.5", "", true, func(string, string, map[string]string) {})
	if len(*installed) != 0 {
		t.Fatalf("notify only: installed %v, want nothing", *installed)
	}
}

func TestSyncReadsTheUpdateWindow(t *testing.T) {
	var sync api.SyncResponse
	body := `{"config":{"update_window":{"start":22,"end":4,"timezone":"Europe/Rome"}},
		"agent_update":{"latest_version":"1.0.49","download_base_url":"x","security":true}}`
	if err := json.Unmarshal([]byte(body), &sync); err != nil {
		t.Fatal(err)
	}
	w := mustWindow(t, sync.Config.UpdateWindow)
	if w.String() != "22:00-04:00 Europe/Rome" || !agentUpdateImmediate(sync.AgentUpdate) {
		t.Errorf("got window %s, immediate %v", w, agentUpdateImmediate(sync.AgentUpdate))
	}
	var old api.SyncResponse
	if err := json.Unmarshal([]byte(`{"config":{}}`), &old); err != nil {
		t.Fatal(err)
	}
	if w, _ := parseUpdateWindow(old.Config.UpdateWindow); w != nil {
		t.Errorf("older dashboard: got window %s, want none", w)
	}
}
