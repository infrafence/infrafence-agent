package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/infrafence/infrafence-agent/internal/api"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleStatus(now time.Time) localStatus {
	sync := now.Add(-2 * time.Minute)
	feeds := now.Add(-5 * time.Hour)
	return localStatus{
		Version: "1.0.53", AgentID: 12, Kind: "server", PID: os.Getpid(), UpdatedAt: now.Add(-10 * time.Second),
		Mode: "protect", Protection: statusProtection{Enabled: true},
		Dashboard: statusDashboard{Online: true, LastSync: &sync, LastHeartbeat: &sync},
		Bans:      statusBans{Total: 30, Own: 4, Dashboard: 26}, AllowList: 3, BlockedCountries: 2,
		Events: statusEvents{Queued: 7},
		Lists:  []statusList{{Name: "threat_feeds", Entries: 1500, UpdatedAt: &feeds}},
	}
}

func writeStatusFile(t *testing.T, st localStatus) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "status.json")
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEvaluateStatus(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	code, h := evaluateStatus(sampleStatus(now), now)
	if code != healthOK || h.State != "healthy" || len(h.Problems) != 0 {
		t.Fatalf("%d %+v", code, h)
	}

	off := sampleStatus(now)
	since := now.Add(-3 * time.Hour)
	off.Dashboard = statusDashboard{Online: false, OfflineSince: &since}
	code, h = evaluateStatus(off, now)
	if code != healthDegraded || h.State != "offline" || !strings.Contains(h.Problems[0], "unreachable for 3h00m") {
		t.Fatalf("%d %+v", code, h)
	}

	stale := sampleStatus(now)
	old := now.Add(-5 * 24 * time.Hour)
	stale.Lists = append(stale.Lists, statusList{Name: "bot_fingerprints", UpdatedAt: &old, Stale: true})
	stale.Protection = statusProtection{Enabled: false, Reason: "refused"}
	code, h = evaluateStatus(stale, now)
	if code != healthDegraded || h.State != "degraded" || len(h.Problems) != 2 || !strings.Contains(h.Problems[1], "5d00h old (kept in use)") {
		t.Fatalf("%d %+v", code, h)
	}

	dead := sampleStatus(now)
	dead.UpdatedAt = now.Add(-10 * time.Minute)
	dead.Dashboard.Online = false
	code, h = evaluateStatus(dead, now)
	if code != healthDegraded || h.State != "not_running" {
		t.Fatalf("%d %+v", code, h)
	}

	gone := sampleStatus(now)
	old2 := statusProcessRunning
	statusProcessRunning = func(int) bool { return false }
	t.Cleanup(func() { statusProcessRunning = old2 })
	if code, h = evaluateStatus(gone, now); code != healthDegraded || h.State != "not_running" {
		t.Fatalf("%d %+v", code, h)
	}
}

func TestRunStatusOutputAndExitCodes(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var out, errOut bytes.Buffer

	// No status file: 2.
	if code := runStatus(nil, filepath.Join(t.TempDir(), "missing.json"), &out, &errOut, now); code != healthNoStatus {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(errOut.String(), "the agent is not running") {
		t.Fatalf("stderr %q", errOut.String())
	}
	out.Reset()
	if code := runStatus([]string{"--json"}, filepath.Join(t.TempDir(), "missing.json"), &out, &errOut, now); code != healthNoStatus || !strings.Contains(out.String(), `"no_status"`) {
		t.Fatalf("code %d out %s", code, out.String())
	}
	if code := runStatus([]string{"--bogus"}, "x", &out, &errOut, now); code != healthNoStatus {
		t.Fatalf("unknown option: %d", code)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{"), 0o600)
	if code := runStatus(nil, bad, &out, &errOut, now); code != healthNoStatus {
		t.Fatalf("corrupt file: %d", code)
	}

	// Healthy: 0, a readable summary.
	out.Reset()
	p := writeStatusFile(t, sampleStatus(now))
	if code := runStatus(nil, p, &out, &errOut, now); code != healthOK {
		t.Fatalf("code %d\n%s", code, out.String())
	}
	for _, want := range []string{"InfraFence agent v1.0.53 (agent 12, server): HEALTHY", "Dashboard:     online", "30 active (4 own not yet confirmed, 26 from the dashboard)",
		"Allow list:    3 entries; blocked countries: 2", "Event queue:   7 queued, 0 dropped", "threat_feeds", "1500 entries"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}

	// Offline: 1, with the outage.
	off := sampleStatus(now)
	since := now.Add(-40 * time.Minute)
	off.Dashboard = statusDashboard{Online: false, OfflineSince: &since, LastError: "sync: connection refused", OutageLocalBans: 5}
	p = writeStatusFile(t, off)
	out.Reset()
	if code := runStatus(nil, p, &out, &errOut, now); code != healthDegraded {
		t.Fatalf("code %d", code)
	}
	for _, want := range []string{"OFFLINE", "OFFLINE since 2026-12-26 11:20:00 UTC (40m ago)", "last error: sync: connection refused", "5 ban(s) made locally", "Problems:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in\n%s", want, out.String())
		}
	}

	// --json: the status plus its health.
	out.Reset()
	if code := runStatus([]string{"--json"}, p, &out, &errOut, now); code != healthDegraded {
		t.Fatalf("code %d", code)
	}
	var got struct {
		localStatus
		Health statusHealth `json:"health"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Health.State != "offline" || got.AgentID != 12 || got.Dashboard.Online || got.Bans.Own != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestStatusWriterWritesPrivateFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "status.json")
	now := time.Now()
	w := &statusWriter{path: p, collect: func() localStatus { return sampleStatus(now) }}
	w.write()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	data, _ := os.ReadFile(p)
	if strings.Contains(string(data), "token") {
		t.Fatal("token in the status")
	}
	var back localStatus
	if err := json.Unmarshal(data, &back); err != nil || back.AgentID != 12 {
		t.Fatalf("%v %+v", err, back)
	}
	var nilWriter *statusWriter
	nilWriter.write()
}

func TestServerStatusCollect(t *testing.T) {
	withProtState(t)
	noteSyncedSettings([]string{"1.2.3.4"}, []string{"10.0.0.0/8"}, []string{"RU", "CN"}, true, 5, 60)
	clock := &fakeClock{t: time.Now()}
	m := newLinkMonitor(clock.now, 0)
	m.note("sync", nil)
	m.note("heartbeat", errors.New("refused"))
	st := collectServerStatus(serverStatusDeps{agentID: 5, link: m, queue: func() api.EventQueueInfo {
		return api.EventQueueInfo{Queued: 9, Dropped: 2, OnDisk: 40, DiskBytes: 3 << 20}
	}})
	if st.Mode != "monitor" || st.AllowList < 2 || st.BlockedCountries != 2 || st.Events.Queued != 9 || st.Events.Dropped != 2 || st.Events.OnDisk != 40 || st.Events.DiskBytes != 3<<20 {
		t.Fatalf("%+v", st)
	}
	if st.Dashboard.Online || st.Dashboard.OfflineSince == nil || st.Kind != "server" || st.AgentID != 5 {
		t.Fatalf("%+v", st.Dashboard)
	}
	found := false
	for _, l := range st.Lists {
		if l.Name == "dashboard_settings" && !l.Stale {
			found = true
		}
	}
	if !found {
		t.Fatalf("lists %+v", st.Lists)
	}
}

func TestListStaleWarningDaily(t *testing.T) {
	logs := captureOfflineLog(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	oldNow := listNow
	listNow = func() time.Time { return now }
	t.Cleanup(func() {
		listNow = oldNow
		listAges.Lock()
		delete(listAges.m, "test_list")
		listAges.Unlock()
	})
	noteList("test_list", 100, now.Add(-time.Hour), 72*time.Hour)
	if noteListFailure("test_list", "test", errors.New("down")) {
		t.Fatal("a fresh list warned")
	}
	// Four days later, still failing: one warning a day, the list kept.
	now = now.Add(4 * 24 * time.Hour)
	if !noteListFailure("test_list", "test", errors.New("down")) {
		t.Fatal("no stale warning")
	}
	now = now.Add(time.Hour)
	if noteListFailure("test_list", "test", errors.New("down")) {
		t.Fatal("warned twice within a day")
	}
	if !strings.Contains(logs.String(), "the list in use is 4d01h old (100 entries") || !strings.Contains(logs.String(), "it stays in use") {
		t.Fatalf("log %s", logs)
	}
	var l statusList
	for _, s := range listStatuses(now) {
		if s.Name == "test_list" {
			l = s
		}
	}
	if !l.Stale || l.Entries != 100 || !strings.Contains(l.Note, "refresh failing: down") {
		t.Fatalf("%+v", l)
	}
	// A refresh: fresh again.
	noteList("test_list", 120, now, 72*time.Hour)
	for _, s := range listStatuses(now) {
		if s.Name == "test_list" && (s.Stale || s.Note != "" || s.Entries != 120) {
			t.Fatalf("%+v", s)
		}
	}
	// touchList keeps the count when it gets none.
	touchList("test_list", 0, now, 72*time.Hour)
	for _, s := range listStatuses(now) {
		if s.Name == "test_list" && s.Entries != 120 {
			t.Fatalf("%+v", s)
		}
	}
}

func TestFmtAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "0s", 45 * time.Second: "45s", 12 * time.Minute: "12m",
		3*time.Hour + 5*time.Minute: "3h05m", 52 * time.Hour: "2d04h",
	} {
		if got := fmtAge(d); got != want {
			t.Errorf("%s: %s, want %s", d, got, want)
		}
	}
}
