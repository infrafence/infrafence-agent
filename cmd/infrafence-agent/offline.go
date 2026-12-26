package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
)

// Dashboard reachability, seen from the heartbeat and the sync: the agent
// keeps protecting with what it last received (protstate.go, synccache.go,
// the downloaded lists), and tells the administrator locally when the
// dashboard has been unreachable for a while:
//
//   - after alertAfter (offline_alert_after_minutes, default 15) one
//     WARNING in the log (journal/syslog);
//   - a reminder every offlineRemindEvery at most while it lasts;
//   - on recovery one INFO with the outage's length and what was done
//     locally meanwhile (bans made, events queued).
//
// offline_alert_command, when set and valid (config.OfflineAlert), is run
// at each of these, directly (no shell), with a few INFRAFENCE_* variables.

const (
	offlineRemindEvery = 6 * time.Hour
	// alertCommandTimeout bounds one run of offline_alert_command.
	alertCommandTimeout = 30 * time.Second
	// alertOutputMax: what is logged of the command's output.
	alertOutputMax = 512
)

// Alert kinds, also INFRAFENCE_EVENT for the alert command.
const (
	alertOffline  = "offline"
	alertReminder = "offline_reminder"
	alertOnline   = "online"
)

// localBansTotal counts the bans the agent made itself since the start
// (noteLocalBanUntil, the appliance's banAndReport): an outage's own bans
// are the difference.
var localBansTotal atomic.Int64

// outageInfo is what an alert says.
type outageInfo struct {
	Kind      string
	Since     time.Time
	Duration  time.Duration
	LocalBans int64
	Queued    int
	Dropped   uint64
	LastError string
}

// linkMonitor follows the dashboard's reachability. Safe for concurrent use.
type linkMonitor struct {
	mu          sync.Mutex
	now         func() time.Time
	alertAfter  time.Duration
	remindEvery time.Duration
	// queue returns the event queue's depth and dropped total.
	queue func() (int, uint64)
	// onAlert gets each transition (log lines are written by the monitor).
	onAlert func(outageInfo)
	// onChange: reachability or alert state changed (the status file is
	// written again at once).
	onChange func()

	online        bool
	offlineSince  time.Time
	lastSync      time.Time
	lastHeartbeat time.Time
	lastError     string
	alerted       bool
	lastReminder  time.Time
	bansAtStart   int64
	droppedAtLoss uint64
}

func newLinkMonitor(now func() time.Time, alertAfter time.Duration) *linkMonitor {
	if alertAfter <= 0 {
		alertAfter = config.DefaultOfflineAlertAfter
	}
	return &linkMonitor{now: now, alertAfter: alertAfter, remindEvery: offlineRemindEvery, online: true}
}

// dashboardUnreachable: err means the dashboard could not be used. A 429
// (it answers, and asks to come back later) does not count.
func dashboardUnreachable(err error) bool {
	if err == nil {
		return false
	}
	code, _ := api.HTTPStatus(err)
	return code != http.StatusTooManyRequests
}

// note records the outcome of a heartbeat or sync ("heartbeat", "sync").
func (m *linkMonitor) note(what string, err error) {
	if m == nil {
		return
	}
	m.mu.Lock()
	now := m.now()
	var alert *outageInfo
	changed := false
	if !dashboardUnreachable(err) {
		switch what {
		case "sync":
			m.lastSync = now
		case "heartbeat":
			m.lastHeartbeat = now
		}
		if !m.online {
			info := m.infoLocked(alertOnline, now)
			if m.alerted {
				alert = &info
			} else if info.Duration >= time.Minute {
				log.Printf("[dashboard] reachable again after %s", info.Duration.Round(time.Second))
			}
			m.online, m.alerted, m.offlineSince, m.lastError = true, false, time.Time{}, ""
			changed = true
		}
	} else {
		m.lastError = statusText(what+": "+err.Error(), statusTextMax)
		if m.online {
			m.online, m.offlineSince = false, now
			m.bansAtStart = localBansTotal.Load()
			if m.queue != nil {
				_, m.droppedAtLoss = m.queue()
			}
			changed = true
		}
	}
	onAlert, onChange := m.onAlert, m.onChange
	m.mu.Unlock()
	if alert != nil {
		logOutage(*alert)
		if onAlert != nil {
			onAlert(*alert)
		}
	}
	if changed && onChange != nil {
		onChange()
	}
}

// tick raises the offline warning and the reminders; call it regularly
// (the status loop does, every 30 s).
func (m *linkMonitor) tick() {
	if m == nil {
		return
	}
	m.mu.Lock()
	now := m.now()
	var alert *outageInfo
	switch {
	case m.online:
	case !m.alerted && now.Sub(m.offlineSince) >= m.alertAfter:
		info := m.infoLocked(alertOffline, now)
		alert = &info
		m.alerted, m.lastReminder = true, now
	case m.alerted && now.Sub(m.lastReminder) >= m.remindEvery:
		info := m.infoLocked(alertReminder, now)
		alert = &info
		m.lastReminder = now
	}
	onAlert, onChange := m.onAlert, m.onChange
	m.mu.Unlock()
	if alert == nil {
		return
	}
	logOutage(*alert)
	if onAlert != nil {
		onAlert(*alert)
	}
	if onChange != nil {
		onChange()
	}
}

func (m *linkMonitor) infoLocked(kind string, now time.Time) outageInfo {
	info := outageInfo{Kind: kind, Since: m.offlineSince, Duration: now.Sub(m.offlineSince), LastError: m.lastError,
		LocalBans: localBansTotal.Load() - m.bansAtStart}
	if m.queue != nil {
		var dropped uint64
		info.Queued, dropped = m.queue()
		if dropped >= m.droppedAtLoss {
			info.Dropped = dropped - m.droppedAtLoss
		}
	}
	return info
}

// linkState is the monitor's state for the status file.
type linkState struct {
	Online        bool
	OfflineSince  time.Time
	LastSync      time.Time
	LastHeartbeat time.Time
	LastError     string
	Alerted       bool
	OutageBans    int64
}

func (m *linkMonitor) state() linkState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := linkState{Online: m.online, OfflineSince: m.offlineSince, LastSync: m.lastSync, LastHeartbeat: m.lastHeartbeat,
		LastError: m.lastError, Alerted: m.alerted}
	if !m.online {
		st.OutageBans = localBansTotal.Load() - m.bansAtStart
	}
	return st
}

func logOutage(i outageInfo) {
	d := i.Duration.Round(time.Second)
	switch i.Kind {
	case alertOffline:
		log.Printf("[dashboard] WARNING: the InfraFence dashboard has been unreachable for %s (since %s; last error: %s). "+
			"Protection continues on this server with the last known bans, allow list, countries and lists; "+
			"events are queued and sent when it is back (%d queued now)",
			d, i.Since.UTC().Format(time.RFC3339), i.LastError, i.Queued)
	case alertReminder:
		log.Printf("[dashboard] WARNING: the InfraFence dashboard is still unreachable, for %s now (since %s; last error: %s): "+
			"%d ban(s) made locally meanwhile, %d event(s) queued, %d dropped",
			d, i.Since.UTC().Format(time.RFC3339), i.LastError, i.LocalBans, i.Queued, i.Dropped)
	case alertOnline:
		log.Printf("[dashboard] the InfraFence dashboard is reachable again after an outage of %s: "+
			"%d ban(s) made locally meanwhile (reported now), %d event(s) queued to send, %d dropped",
			d, i.LocalBans, i.Queued, i.Dropped)
	}
}

// statusTextMax bounds an error kept for the status and the alert command.
const statusTextMax = 200

// statusText makes s safe to print on a terminal and to pass in the
// environment: control characters (escape sequences, newlines) and invalid
// UTF-8 become spaces, and it is cut to max bytes on a character boundary.
// The error can carry what a server or a proxy answered.
func statusText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > max {
			return strings.TrimRight(b.String(), " ") + "…"
		}
		b.WriteRune(r)
	}
	return b.String()
}

// alertRunner runs offline_alert_command, one run at a time: a transition
// while the previous run is still going is logged and skipped.
type alertRunner struct {
	command string
	agentID int64
	running atomic.Bool
	// run is replaced in tests.
	run func(ctx context.Context, command string, env []string) ([]byte, error)
}

func newAlertRunner(command string, agentID int64) *alertRunner {
	if command == "" {
		return nil
	}
	return &alertRunner{command: command, agentID: agentID, run: runAlertCommand}
}

// alertEnv is the command's whole environment: a fixed PATH and the
// outage's facts, never the agent's token or the dashboard's address.
func alertEnv(i outageInfo, agentID int64, hostname string) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"INFRAFENCE_EVENT=" + i.Kind,
		"INFRAFENCE_AGENT_ID=" + strconv.FormatInt(agentID, 10),
		"INFRAFENCE_HOSTNAME=" + hostname,
		"INFRAFENCE_OFFLINE_SINCE=" + i.Since.UTC().Format(time.RFC3339),
		"INFRAFENCE_OFFLINE_SECONDS=" + strconv.FormatInt(int64(i.Duration/time.Second), 10),
		"INFRAFENCE_LOCAL_BANS=" + strconv.FormatInt(i.LocalBans, 10),
		"INFRAFENCE_EVENTS_QUEUED=" + strconv.Itoa(i.Queued),
		"INFRAFENCE_EVENTS_DROPPED=" + strconv.FormatUint(i.Dropped, 10),
	}
	return env
}

// alert runs the command for i in the background.
func (r *alertRunner) alert(i outageInfo) {
	if r == nil {
		return
	}
	if !r.running.CompareAndSwap(false, true) {
		log.Printf("[dashboard] offline_alert_command still running: not run for %q", i.Kind)
		return
	}
	host, _ := os.Hostname()
	env := alertEnv(i, r.agentID, host)
	go func() {
		defer r.running.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), alertCommandTimeout)
		defer cancel()
		out, err := r.run(ctx, r.command, env)
		out = bytes.TrimSpace(out)
		if len(out) > alertOutputMax {
			out = append(out[:alertOutputMax], "…"...)
		}
		if err != nil {
			log.Printf("[dashboard] offline_alert_command %s (%s) failed: %v %s", r.command, i.Kind, err, out)
			return
		}
		log.Printf("[dashboard] offline_alert_command %s run (%s) %s", r.command, i.Kind, out)
	}()
}

// runAlertCommand checks command again (config.ResolveAlertCommand: the
// file or a directory above it may have changed since the start) and runs
// the resolved path with env, no shell, no stdin, output captured. The
// command gets its own process group, killed whole at the context's end.
func runAlertCommand(ctx context.Context, command string, env []string) ([]byte, error) {
	resolved, err := config.ResolveAlertCommand(command)
	if err != nil {
		return nil, fmt.Errorf("refused, not run: %w", err)
	}
	cmd := exec.CommandContext(ctx, resolved)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.WaitDelay = 5 * time.Second
	setOwnProcessGroup(cmd)
	var out bytes.Buffer
	cmd.Stdout = &limitedBuffer{b: &out, max: 4096}
	cmd.Stderr = cmd.Stdout
	err = cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("timed out after %s", alertCommandTimeout)
	}
	return out.Bytes(), err
}

// limitedBuffer keeps the first max bytes written and discards the rest.
type limitedBuffer struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// startLinkMonitor builds the monitor from the config: the delay and the
// command (refused ones are logged, the agent goes on without them).
func startLinkMonitor(cfg *config.Config, queue func() (int, uint64)) *linkMonitor {
	after, command, err := cfg.OfflineAlert()
	if err != nil {
		log.Printf("[config] %v", err)
	}
	m := newLinkMonitor(time.Now, after)
	m.queue = queue
	if r := newAlertRunner(command, cfg.AgentID); r != nil {
		m.onAlert = r.alert
		log.Printf("[dashboard] offline alerts after %s, also through %s", after, command)
	}
	return m
}
