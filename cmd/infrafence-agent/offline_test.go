package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// captureOfflineLog collects the log output of the test.
func captureOfflineLog(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return buf
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestLinkMonitorAlertStateMachine(t *testing.T) {
	logs := captureOfflineLog(t)
	clock := &fakeClock{t: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)}
	m := newLinkMonitor(clock.now, 15*time.Minute)
	queued := 0
	m.queue = func() (int, uint64) { return queued, 0 }
	var alerts []outageInfo
	changes := 0
	m.onAlert = func(i outageInfo) { alerts = append(alerts, i) }
	m.onChange = func() { changes++ }
	start := localBansTotal.Load()
	t.Cleanup(func() { localBansTotal.Store(start) })

	m.note("heartbeat", nil)
	m.note("sync", nil)
	if s := m.state(); !s.Online || s.LastSync.IsZero() || s.LastHeartbeat.IsZero() {
		t.Fatalf("%+v", s)
	}

	// Lost: nothing said before 15 minutes.
	m.note("heartbeat", errors.New("dial tcp: connection refused"))
	if changes != 1 || m.state().Online {
		t.Fatalf("changes %d state %+v", changes, m.state())
	}
	clock.add(14 * time.Minute)
	m.tick()
	m.note("sync", errors.New("timeout"))
	if len(alerts) != 0 || strings.Contains(logs.String(), "WARNING") {
		t.Fatalf("warned before the delay: %v\n%s", alerts, logs)
	}
	localBansTotal.Add(3) // bans made locally during the outage
	queued = 42
	clock.add(time.Minute)
	m.tick()
	if len(alerts) != 1 || alerts[0].Kind != alertOffline || alerts[0].Duration != 15*time.Minute {
		t.Fatalf("%+v", alerts)
	}
	if !strings.Contains(logs.String(), "WARNING: the InfraFence dashboard has been unreachable for 15m0s") {
		t.Fatalf("log: %s", logs)
	}
	if s := m.state(); !s.Alerted || s.OutageBans != 3 || !strings.Contains(s.LastError, "sync: timeout") {
		t.Fatalf("%+v", s)
	}
	// No repeat within 6 hours, one reminder after.
	for range 10 {
		clock.add(30 * time.Minute)
		m.tick()
	}
	if len(alerts) != 1 {
		t.Fatalf("repeated within 6 h: %d", len(alerts))
	}
	clock.add(time.Hour)
	m.tick()
	if len(alerts) != 2 || alerts[1].Kind != alertReminder || alerts[1].LocalBans != 3 || alerts[1].Queued != 42 {
		t.Fatalf("%+v", alerts)
	}
	m.tick()
	if len(alerts) != 2 {
		t.Fatal("reminder repeated at once")
	}

	// Back: one INFO with the outage and what was done.
	m.note("heartbeat", nil)
	if len(alerts) != 3 || alerts[2].Kind != alertOnline || alerts[2].LocalBans != 3 || alerts[2].Duration != 6*time.Hour+15*time.Minute {
		t.Fatalf("%+v", alerts)
	}
	if !strings.Contains(logs.String(), "reachable again after an outage of 6h15m0s: 3 ban(s) made locally") {
		t.Fatalf("log: %s", logs)
	}
	if s := m.state(); !s.Online || s.Alerted || s.LastError != "" {
		t.Fatalf("%+v", s)
	}

	// A short blip: no warning, no alert.
	m.note("sync", errors.New("reset"))
	clock.add(2 * time.Minute)
	m.tick()
	m.note("sync", nil)
	if len(alerts) != 3 {
		t.Fatalf("blip alerted: %+v", alerts)
	}
}

func TestLinkMonitorBusyIsReachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/sync" {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := api.New(srv.URL, "token")
	_, busy := c.Sync()
	if busy == nil || dashboardUnreachable(busy) {
		t.Fatalf("429 counted as unreachable: %v", busy)
	}
	_, down := c.Heartbeat(api.HeartbeatRequest{})
	if down == nil || !dashboardUnreachable(down) {
		t.Fatalf("502 counted as reachable: %v", down)
	}
	if dashboardUnreachable(nil) {
		t.Fatal("nil error unreachable")
	}
	var m *linkMonitor
	m.note("sync", down) // a nil monitor (tests, early start) is a no-op
	m.tick()
}

func TestAlertEnvHasNoSecrets(t *testing.T) {
	env := alertEnv(outageInfo{Kind: alertOffline, Since: time.Unix(1_800_000_000, 0), Duration: 20 * time.Minute, LocalBans: 2, Queued: 5,
		LastError: "Post https://dash.example/api?token=x: refused"}, 9, "web1")
	joined := strings.Join(env, "\n")
	for _, want := range []string{"INFRAFENCE_EVENT=offline", "INFRAFENCE_AGENT_ID=9", "INFRAFENCE_OFFLINE_SECONDS=1200", "INFRAFENCE_LOCAL_BANS=2", "INFRAFENCE_EVENTS_QUEUED=5", "INFRAFENCE_HOSTNAME=web1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %s", want, joined)
		}
	}
	if strings.Contains(joined, "token") || strings.Contains(joined, "dash.example") {
		t.Fatalf("secret or dashboard address in the environment: %s", joined)
	}
}

func TestAlertRunnerRunsCommandWithoutShell(t *testing.T) {
	logs := captureOfflineLog(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "alert.sh")
	// The script records its environment; $INFRAFENCE_EVENT is expanded by
	// the script's own shell, not by the agent.
	body := "#!/bin/sh\nenv > " + out + "\necho \"sent $INFRAFENCE_EVENT\"\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AgentID: 4, OfflineAlertCommand: script, OfflineAlertAfterMinutes: 5}
	after, cmd, err := cfg.OfflineAlert()
	if err != nil || cmd != script || after != 5*time.Minute {
		t.Fatalf("%s %q %v", after, cmd, err)
	}
	r := newAlertRunner(cmd, cfg.AgentID)
	r.alert(outageInfo{Kind: alertOffline, Since: time.Now().Add(-6 * time.Minute), Duration: 6 * time.Minute})
	deadline := time.Now().Add(5 * time.Second)
	for r.running.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "INFRAFENCE_EVENT=offline") || strings.Contains(string(data), "AGENT_TOKEN") {
		t.Fatalf("env: %s", data)
	}
	if !strings.Contains(logs.String(), "sent offline") {
		t.Fatalf("output not logged: %s", logs)
	}
}

func TestAlertRunnerOneAtATimeAndTimeout(t *testing.T) {
	logs := captureOfflineLog(t)
	release := make(chan struct{})
	r := &alertRunner{command: "/x", run: func(ctx context.Context, _ string, _ []string) ([]byte, error) {
		<-release
		return nil, errors.New("boom")
	}}
	r.alert(outageInfo{Kind: alertOffline})
	r.alert(outageInfo{Kind: alertReminder})
	if !strings.Contains(logs.String(), "still running") {
		t.Fatalf("second run not skipped: %s", logs)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for r.running.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "failed: boom") {
		t.Fatalf("failure not logged: %s", logs)
	}
	var nilRunner *alertRunner
	nilRunner.alert(outageInfo{}) // no command configured: nothing
	if newAlertRunner("", 1) != nil {
		t.Fatal("runner without a command")
	}

	// A command that hangs is killed at the deadline.
	dir := t.TempDir()
	script := filepath.Join(dir, "hang.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := runAlertCommand(ctx, script, nil); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("hung command not killed")
	}
}

func TestRunAlertCommandChecksAgainBeforeRunning(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := filepath.Join(dir, "alert.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Valid at start, made world-writable later: not run.
	if err := os.Chmod(script, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := runAlertCommand(context.Background(), script, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("refused command ran")
	}
}

func TestRunAlertCommandKillsProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "freebsd" && runtime.GOOS != "darwin" {
		t.Skip("no process groups")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "orphan")
	script := filepath.Join(dir, "hang.sh")
	// A background child that would outlive its parent without the group kill.
	body := "#!/bin/sh\n(sleep 1; touch " + marker + ") >/dev/null 2>&1 &\nsleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := runAlertCommand(ctx, script, nil); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child of the alert command survived the timeout")
	}
}

func TestStatusTextStripsControlsAndTruncates(t *testing.T) {
	got := statusText("sync: bad \x1b[2J\x1b]0;pwned\x07 answer\r\nnext", statusTextMax)
	if strings.ContainsAny(got, "\x1b\x07\r\n") {
		t.Fatalf("control characters left: %q", got)
	}
	long := statusText(strings.Repeat("é", 300), statusTextMax)
	if len(long) > statusTextMax+len("…") || !utf8.ValidString(long) || !strings.HasSuffix(long, "…") {
		t.Fatalf("len %d valid %t %q", len(long), utf8.ValidString(long), long[len(long)-8:])
	}
	if statusText("short", statusTextMax) != "short" {
		t.Fatal("short text changed")
	}
	m := newLinkMonitor(time.Now, time.Minute)
	m.note("sync", fmt.Errorf("server returned 502: %s", strings.Repeat("\x1b[31mX", 100)))
	if st := m.state(); strings.ContainsRune(st.LastError, 0x1b) || len(st.LastError) > statusTextMax+len("…") {
		t.Fatalf("%q", st.LastError)
	}
}
