package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/firewall"
	"github.com/infrafence/infrafence-agent/internal/mesh"
)

// The local status: what the administrator can check on the server itself,
// also while the dashboard is down. The running agent writes it every
// statusEvery and at each change of the dashboard's reachability to
// /var/lib/infrafence/status.json (the appliance: its state directory),
// 0600, replaced atomically; "infrafence-agent status [--json]" reads it.
// No secrets in it.

var localStatusPath = "/var/lib/infrafence/status.json"

const (
	statusEvery = 30 * time.Second
	// statusStaleAfter: a status file not updated for this long means the
	// agent is not running (or hung).
	statusStaleAfter = 3 * time.Minute
	// dashboardStaleAfter: the dashboard's settings in use are flagged
	// stale when the last successful sync is older.
	dashboardStaleAfter = 24 * time.Hour
)

// statusFilePath is where this build keeps its status.
func statusFilePath() string {
	if runtime.GOOS == "freebsd" {
		return filepath.Join(applianceStateDir, "status.json")
	}
	return localStatusPath
}

type localStatus struct {
	Version          string           `json:"version"`
	AgentID          int64            `json:"agent_id"`
	Kind             string           `json:"kind"` // "server" or "opnsense"
	PID              int              `json:"pid"`
	UpdatedAt        time.Time        `json:"updated_at"`
	Mode             string           `json:"mode"` // "protect" or "monitor"
	FIPS             string           `json:"fips"`
	Protection       statusProtection `json:"protection"`
	Dashboard        statusDashboard  `json:"dashboard"`
	Bans             statusBans       `json:"bans"`
	AllowList        int              `json:"allow_list"`
	BlockedCountries int              `json:"blocked_countries"`
	Events           statusEvents     `json:"events"`
	Lists            []statusList     `json:"lists"`
	// Connection: "connected" (to the dashboard) or "standalone"
	// (standalone.go); absent from agents before 1.0.54 (connected).
	Connection string `json:"connection,omitempty"`
	// PolicyError: why the standalone policy was not applied ("" when it
	// was).
	PolicyError string `json:"policy_error,omitempty"`
	// Licence (standalone agents) and Bundle (the last offline bundle
	// imported) are read from their files by "status" itself.
	Licence *statusLicence `json:"licence,omitempty"`
	Bundle  *statusBundle  `json:"bundle,omitempty"`
	// Mesh: the peer mesh (mesh.go); absent while it is off.
	Mesh *mesh.Status `json:"mesh,omitempty"`
}

// statusLicence is the offline licence as checked now.
type statusLicence struct {
	Valid     bool       `json:"valid"`
	Org       string     `json:"org,omitempty"`
	LicenceID string     `json:"licence_id,omitempty"`
	Servers   int        `json:"servers,omitempty"`
	Features  []string   `json:"features,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	DaysLeft  *int       `json:"days_left,omitempty"`
	Problem   string     `json:"problem,omitempty"`
}

// statusBundle is the last offline bundle imported.
type statusBundle struct {
	Version    uint64     `json:"version"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	ImportedAt *time.Time `json:"imported_at,omitempty"`
	Applied    []string   `json:"applied,omitempty"`
	Refused    []string   `json:"refused,omitempty"`
	Incomplete bool       `json:"incomplete,omitempty"`
}

type statusProtection struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
}

type statusDashboard struct {
	Online        bool       `json:"online"`
	OfflineSince  *time.Time `json:"offline_since,omitempty"`
	LastSync      *time.Time `json:"last_sync,omitempty"`
	LastHeartbeat *time.Time `json:"last_heartbeat,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	// Alerted: the offline warning was logged for this outage.
	Alerted bool `json:"alerted,omitempty"`
	// OutageLocalBans: bans made here since the outage began.
	OutageLocalBans int64 `json:"outage_local_bans,omitempty"`
}

type statusBans struct {
	Total int `json:"total"`
	// Own: made by this agent and not yet confirmed by the dashboard.
	Own       int `json:"own"`
	Dashboard int `json:"dashboard"`
}

type statusEvents struct {
	Queued  int    `json:"queued"`
	Dropped uint64 `json:"dropped"`
	// OnDisk and DiskBytes: the events kept in the disk journal while the
	// dashboard is unreachable (internal/api/journal.go); Oldest: when the
	// oldest event waiting was queued.
	OnDisk    int        `json:"on_disk,omitempty"`
	DiskBytes int64      `json:"disk_bytes,omitempty"`
	Merged    uint64     `json:"merged,omitempty"`
	Oldest    *time.Time `json:"oldest,omitempty"`
}

// statusList is one list kept on disk and in use.
type statusList struct {
	Name      string     `json:"name"`
	Entries   int        `json:"entries,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	// AgeSeconds is the age at UpdatedAt of the status file.
	AgeSeconds int64  `json:"age_seconds,omitempty"`
	Stale      bool   `json:"stale,omitempty"`
	Note       string `json:"note,omitempty"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// ── Lists the agent downloads or receives ─────────────────────────────

// listAge is what the agent knows of one list: entries, when it was
// fetched (or confirmed), and when it counts as stale. A stale list stays
// in use: the age is only shown and logged.
type listAge struct {
	entries    int
	updatedAt  time.Time
	staleAfter time.Duration
	failing    string    // the last refresh error, "" after a success
	loggedAt   time.Time // the last stale warning
}

var listAges = struct {
	sync.Mutex
	m map[string]*listAge
}{m: map[string]*listAge{}}

// Replaced in tests.
var listNow = time.Now

// noteList records a list loaded or refreshed.
func noteList(name string, entries int, updatedAt time.Time, staleAfter time.Duration) {
	listAges.Lock()
	defer listAges.Unlock()
	l := listAges.m[name]
	if l == nil {
		l = &listAge{}
		listAges.m[name] = l
	}
	l.entries, l.updatedAt, l.staleAfter, l.failing = entries, updatedAt, staleAfter, ""
}

// touchList records a list confirmed current at t; entries 0 keeps the
// count known (a check that found nothing new does not count them).
func touchList(name string, entries int, t time.Time, staleAfter time.Duration) {
	listAges.Lock()
	defer listAges.Unlock()
	l := listAges.m[name]
	if l == nil {
		l = &listAge{}
		listAges.m[name] = l
	}
	if entries > 0 {
		l.entries = entries
	}
	l.updatedAt, l.staleAfter, l.failing = t, staleAfter, ""
}

// noteListFailure records a failed refresh; once the list in use is
// stale, says so in the log at most once a day. It reports whether it did.
func noteListFailure(name, prefix string, err error) bool {
	listAges.Lock()
	defer listAges.Unlock()
	l := listAges.m[name]
	if l == nil {
		l = &listAge{}
		listAges.m[name] = l
	}
	l.failing = err.Error()
	now := listNow()
	if !l.stale(now) || now.Sub(l.loggedAt) < 24*time.Hour {
		return false
	}
	l.loggedAt = now
	if l.updatedAt.IsZero() {
		log.Printf("[%s] WARNING: no copy of the list yet and the download keeps failing (%v)", prefix, err)
	} else {
		log.Printf("[%s] WARNING: the list in use is %s old (%d entries, from %s): refresh failing (%v); it stays in use",
			prefix, fmtAge(now.Sub(l.updatedAt)), l.entries, l.updatedAt.UTC().Format(time.RFC3339), err)
	}
	return true
}

func (l *listAge) stale(now time.Time) bool {
	if l.staleAfter <= 0 {
		return false
	}
	return l.updatedAt.IsZero() || now.Sub(l.updatedAt) > l.staleAfter
}

// listStatuses returns the lists recorded, by name.
func listStatuses(now time.Time) []statusList {
	listAges.Lock()
	defer listAges.Unlock()
	out := make([]statusList, 0, len(listAges.m))
	for name, l := range listAges.m {
		sl := statusList{Name: name, Entries: l.entries, UpdatedAt: timePtr(l.updatedAt), Stale: l.stale(now)}
		if !l.updatedAt.IsZero() {
			sl.AgeSeconds = int64(now.Sub(l.updatedAt) / time.Second)
		}
		if l.failing != "" {
			sl.Note = "refresh failing: " + l.failing
		}
		out = append(out, sl)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// fileList describes a list kept in one file, aged by its modification
// time (the agent touches it when the source confirms it is current).
func fileList(name, path string, entries int, staleAfter time.Duration, now time.Time) (statusList, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return statusList{}, false
	}
	t := st.ModTime()
	sl := statusList{Name: name, Entries: entries, UpdatedAt: timePtr(t), AgeSeconds: int64(now.Sub(t) / time.Second)}
	sl.Stale = staleAfter > 0 && now.Sub(t) > staleAfter
	return sl, true
}

// ── Writing ───────────────────────────────────────────────────────────

// statusWriter writes the status the collector returns.
type statusWriter struct {
	path    string
	collect func() localStatus
	mu      sync.Mutex
	failed  bool
}

func (w *statusWriter) write() {
	if w == nil {
		return
	}
	st := w.collect()
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := writeFileAtomic(w.path, st); err != nil {
		if !w.failed {
			log.Printf("[status] write %s: %v", w.path, err)
		}
		w.failed = true
		return
	}
	w.failed = false
}

// run writes the status every statusEvery and ticks the link monitor.
func (w *statusWriter) run(m *linkMonitor) {
	w.write()
	t := time.NewTicker(statusEvery)
	defer t.Stop()
	for range t.C {
		m.tick()
		w.write()
	}
}

// dashboardStatus fills the dashboard part from the link monitor.
func dashboardStatus(m *linkMonitor) statusDashboard {
	if m == nil {
		return statusDashboard{Online: true}
	}
	s := m.state()
	d := statusDashboard{Online: s.Online, LastSync: timePtr(s.LastSync), LastHeartbeat: timePtr(s.LastHeartbeat),
		LastError: s.LastError, Alerted: s.Alerted, OutageLocalBans: s.OutageBans}
	if !s.Online {
		d.OfflineSince = timePtr(s.OfflineSince)
	}
	return d
}

// dashboardList is the age of the dashboard's settings in use: the last
// successful sync, or the saved copy's until the first one.
func dashboardList(lastSync, saved time.Time, now time.Time) statusList {
	t := lastSync
	note := ""
	if t.IsZero() && !saved.IsZero() {
		t, note = saved, "restored from disk, no sync since the start"
	}
	sl := statusList{Name: "dashboard_settings", UpdatedAt: timePtr(t), Note: note}
	if t.IsZero() {
		sl.Stale, sl.Note = true, "never synced"
		return sl
	}
	sl.AgeSeconds = int64(now.Sub(t) / time.Second)
	sl.Stale = now.Sub(t) > dashboardStaleAfter
	return sl
}

// ── infrafence-agent status ───────────────────────────────────────────

// Health of a status, also the exit code of "status".
const (
	healthOK       = 0
	healthDegraded = 1
	healthNoStatus = 2
)

type statusHealth struct {
	State    string   `json:"state"` // healthy, degraded, offline, not_running
	Problems []string `json:"problems,omitempty"`
}

// processRunning: pid is a live process (EPERM: alive, someone else's).
func processRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = p.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Replaced in tests.
var statusProcessRunning = processRunning

// evaluateStatus says how the agent is doing from its status.
func evaluateStatus(st localStatus, now time.Time) (int, statusHealth) {
	h := statusHealth{State: "healthy"}
	code := healthOK
	rank := map[string]int{"healthy": 0, "degraded": 1, "offline": 2, "not_running": 3}
	degrade := func(state, problem string) {
		code = healthDegraded
		if rank[state] > rank[h.State] {
			h.State = state
		}
		h.Problems = append(h.Problems, problem)
	}
	if age := now.Sub(st.UpdatedAt); age > statusStaleAfter {
		degrade("not_running", fmt.Sprintf("status not updated for %s: is the agent running?", fmtAge(age)))
	} else if !statusProcessRunning(st.PID) {
		degrade("not_running", fmt.Sprintf("the agent process (pid %d) is not running", st.PID))
	}
	standalone := st.Connection == "standalone"
	if st.PolicyError != "" {
		degrade("degraded", "policy not applied ("+st.PolicyError+"): the settings applied last stay in force")
	}
	if standalone && st.Licence != nil && !st.Licence.Valid {
		degrade("degraded", "offline licence: "+st.Licence.Problem+": protection continues; new lists and signatures cannot be imported from bundles")
	}
	if !st.Dashboard.Online && !standalone {
		since := "an unknown time"
		if st.Dashboard.OfflineSince != nil {
			since = fmtAge(now.Sub(*st.Dashboard.OfflineSince))
		}
		degrade("offline", fmt.Sprintf("dashboard unreachable for %s: protection continues with the last known settings and lists", since))
	}
	if !st.Protection.Enabled {
		why := st.Protection.Reason
		if why == "" {
			why = "switched off"
		}
		degrade("degraded", "protection disabled: "+why)
	}
	for _, l := range st.Lists {
		if l.Stale {
			p := l.Name + " is stale"
			if l.UpdatedAt != nil {
				p = fmt.Sprintf("%s is %s old (kept in use)", l.Name, fmtAge(now.Sub(*l.UpdatedAt)))
			} else if l.Note != "" {
				p = l.Name + ": " + l.Note
			}
			if standalone {
				p += ": import a newer offline bundle"
			}
			degrade("degraded", p)
		}
	}
	for _, p := range meshProblems(st.Mesh, now) {
		degrade("degraded", p)
	}
	return code, h
}

func cmdStatus(args []string) {
	os.Exit(runStatus(args, statusFilePath(), os.Stdout, os.Stderr, time.Now()))
}

func runStatus(args []string, path string, stdout, stderr io.Writer, now time.Time) int {
	asJSON := false
	for _, a := range args {
		switch a {
		case "--json", "-json":
			asJSON = true
		default:
			fmt.Fprintf(stderr, "unknown option %q\nusage: infrafence-agent status [--json]\n", a)
			return healthNoStatus
		}
	}
	data, err := os.ReadFile(path)
	var st localStatus
	if err == nil {
		err = json.Unmarshal(data, &st)
	}
	if err != nil {
		msg := fmt.Sprintf("no status at %s: %v", path, err)
		switch {
		case errors.Is(err, os.ErrNotExist):
			msg = fmt.Sprintf("no status at %s: the agent is not running, or is older than this command", path)
		case errors.Is(err, os.ErrPermission):
			msg = fmt.Sprintf("cannot read %s: run as root", path)
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{"health": statusHealth{State: "no_status", Problems: []string{msg}}})
		} else {
			fmt.Fprintln(stderr, msg)
		}
		return healthNoStatus
	}
	overlayOffline(&st, now)
	code, h := evaluateStatus(st, now)
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			localStatus
			Health statusHealth `json:"health"`
		}{st, h})
		return code
	}
	printStatus(stdout, st, h, now)
	return code
}

func printStatus(w io.Writer, st localStatus, h statusHealth, now time.Time) {
	fmt.Fprintf(w, "InfraFence agent v%s (agent %d, %s): %s\n", st.Version, st.AgentID, st.Kind, strings.ToUpper(strings.ReplaceAll(h.State, "_", " ")))
	at := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return fmt.Sprintf("%s (%s ago)", t.UTC().Format("2006-01-02 15:04:05 UTC"), fmtAge(now.Sub(*t)))
	}
	d := st.Dashboard
	if st.Connection == "standalone" {
		if d.LastSync == nil {
			fmt.Fprintln(w, "  Connection:    STANDALONE (no dashboard); policy pending (not applied yet)")
		} else {
			fmt.Fprintf(w, "  Connection:    STANDALONE (no dashboard); policy applied %s\n", at(d.LastSync))
		}
		if st.PolicyError != "" {
			fmt.Fprintf(w, "                 policy error: %s\n", statusText(st.PolicyError, statusTextMax))
		}
	} else if d.Online {
		fmt.Fprintf(w, "  Dashboard:     online; last sync %s; last heartbeat %s\n", at(d.LastSync), at(d.LastHeartbeat))
	} else {
		fmt.Fprintf(w, "  Dashboard:     OFFLINE since %s; last sync %s\n", at(d.OfflineSince), at(d.LastSync))
		if d.LastError != "" {
			fmt.Fprintf(w, "                 last error: %s\n", statusText(d.LastError, statusTextMax))
		}
		fmt.Fprintf(w, "                 %d ban(s) made locally since then\n", d.OutageLocalBans)
	}
	prot := "enabled"
	if !st.Protection.Enabled {
		prot = "DISABLED"
		if st.Protection.Reason != "" {
			prot += " (" + st.Protection.Reason + ")"
		}
	}
	fmt.Fprintf(w, "  Mode:          %s, protection %s\n", st.Mode, prot)
	if st.FIPS != "" {
		fmt.Fprintf(w, "  FIPS:          %s\n", st.FIPS)
	}
	if st.Connection == "standalone" {
		fmt.Fprintf(w, "  Bans:          %d active\n", st.Bans.Total)
	} else {
		fmt.Fprintf(w, "  Bans:          %d active (%d own not yet confirmed, %d from the dashboard)\n", st.Bans.Total, st.Bans.Own, st.Bans.Dashboard)
	}
	if l := st.Licence; l != nil {
		switch {
		case l.Org == "":
			fmt.Fprintf(w, "  Licence:       NONE VALID (%s)\n", statusText(l.Problem, statusTextMax))
		case !l.Valid:
			fmt.Fprintf(w, "  Licence:       %s (%s): NOT VALID, %s\n", statusText(l.Org, 80), statusText(l.LicenceID, 60), statusText(l.Problem, statusTextMax))
		default:
			line := fmt.Sprintf("  Licence:       %s (%s), valid until %s", statusText(l.Org, 80), statusText(l.LicenceID, 60), l.ExpiresAt.UTC().Format("2006-01-02"))
			if l.DaysLeft != nil {
				line += ", " + daysLeftText(*l.DaysLeft)
				if *l.DaysLeft <= licenceWarnDays {
					line += "  WARNING: renew it"
				}
			}
			fmt.Fprintln(w, line)
		}
	}
	if b := st.Bundle; b != nil {
		fmt.Fprintf(w, "  Last bundle:   version %d, created %s, imported %s\n", b.Version, at(b.CreatedAt), at(b.ImportedAt))
		if b.Incomplete {
			fmt.Fprintln(w, "                 INCOMPLETE: the import was stopped, import the bundle again")
		}
		if len(b.Refused) > 0 {
			fmt.Fprintf(w, "                 refused (no licence): %s\n", strings.Join(b.Refused, ", "))
		}
	}
	fmt.Fprintf(w, "  Allow list:    %d entries; blocked countries: %d\n", st.AllowList, st.BlockedCountries)
	fmt.Fprintf(w, "  Event queue:   %d queued, %d dropped\n", st.Events.Queued, st.Events.Dropped)
	if line := meshStatusLine(st.Mesh); line != "" {
		fmt.Fprintf(w, "  Mesh:          %s\n", line)
	}
	if st.Events.OnDisk > 0 {
		line := fmt.Sprintf("  On disk:       %d events (%.1f MiB) waiting for the dashboard", st.Events.OnDisk, float64(st.Events.DiskBytes)/(1<<20))
		if st.Events.Oldest != nil {
			line += ", oldest " + st.Events.Oldest.UTC().Format("2006-01-02 15:04 UTC")
		}
		fmt.Fprintln(w, line)
	}
	if len(st.Lists) > 0 {
		fmt.Fprintln(w, "  Lists in use:")
		for _, l := range st.Lists {
			line := fmt.Sprintf("    %-22s", l.Name)
			if l.Entries > 0 {
				line += fmt.Sprintf(" %7d entries,", l.Entries)
			}
			line += " updated " + at(l.UpdatedAt)
			if l.Stale {
				line += "  STALE (kept in use)"
			}
			if l.Note != "" {
				line += "  [" + l.Note + "]"
			}
			fmt.Fprintln(w, line)
		}
	}
	fmt.Fprintf(w, "  Status written: %s\n", at(&st.UpdatedAt))
	if len(h.Problems) > 0 {
		fmt.Fprintln(w, "  Problems:")
		for _, p := range h.Problems {
			fmt.Fprintf(w, "    - %s\n", p)
		}
	}
}

// overlayOffline adds what "status" reads itself, fresh: the offline
// licence (standalone agents only: connected ones ignore licences) and
// the last bundle imported.
func overlayOffline(st *localStatus, now time.Time) {
	if st.Connection == "standalone" {
		st.Licence = licenceStatusOf(airgap.CheckLicence(airgap.LicencePath, trustedLicenceKeys(), now))
	}
	st.Bundle = bundleStatus()
}

// fmtAge: a short duration, "45s", "12m", "3h05m", "2d04h".
func fmtAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	default:
		return fmt.Sprintf("%dd%02dh", int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour))
	}
}

// ── The server agent's collector ──────────────────────────────────────

// serverStatusDeps are what the server agent's status reads.
type serverStatusDeps struct {
	agentID  int64
	link     *linkMonitor
	queue    func() api.EventQueueInfo
	geoPath  func() string
	feedPath string
}

func collectServerStatus(d serverStatusDeps) localStatus {
	now := time.Now()
	st := localStatus{Version: version, AgentID: d.agentID, Kind: "server", PID: os.Getpid(), UpdatedAt: now.UTC(), Mode: "protect", FIPS: fipsStatus(),
		Protection: statusProtection{Enabled: true}, Dashboard: dashboardStatus(d.link), Connection: "connected"}
	if standaloneMode.Load() {
		st.Connection, st.PolicyError = "standalone", standalonePolicyProblem()
	}

	prot.Lock()
	settings := prot.settings
	outbox := make([]string, 0, len(prot.outbox))
	for ip := range prot.outbox {
		outbox = append(outbox, ip)
	}
	prot.Unlock()
	if settings.MonitorMode {
		st.Mode = "monitor"
	}
	if protectionDisabled() {
		st.Protection = statusProtection{Enabled: false, Reason: "switched off after the dashboard refused the agent for a long time; back on when it accepts it again"}
	}
	st.AllowList = len(settings.WhitelistIPs) + len(settings.WhitelistCIDRs) + len(panelAllowedIPs())
	st.BlockedCountries = len(settings.Countries)

	bans := firewall.Bans()
	inForce := make(map[string]bool, len(bans))
	for _, b := range bans {
		inForce[b.IP] = true
	}
	st.Bans.Total = len(bans)
	for _, ip := range outbox {
		if inForce[ip] {
			st.Bans.Own++
		}
	}
	st.Bans.Dashboard = st.Bans.Total - st.Bans.Own
	if d.queue != nil {
		q := d.queue()
		st.Events.Queued, st.Events.Dropped, st.Events.Merged = q.Queued, q.Dropped, q.Merged
		st.Events.OnDisk, st.Events.DiskBytes = q.OnDisk, q.DiskBytes
		if !q.Oldest.IsZero() {
			oldest := q.Oldest.UTC()
			st.Events.Oldest = &oldest
		}
	}

	var lastSync time.Time
	if st.Dashboard.LastSync != nil {
		lastSync = *st.Dashboard.LastSync
	}
	saved := syncCacheSavedAt()
	if settings.SavedAt > 0 && saved.IsZero() {
		saved = time.Unix(settings.SavedAt, 0)
	}
	if st.Connection == "standalone" {
		st.Lists = append(st.Lists, statusList{Name: "local_policy", UpdatedAt: timePtr(lastSync)})
	} else {
		st.Lists = append(st.Lists, dashboardList(lastSync, saved, now))
	}
	st.Lists = append(st.Lists, listStatuses(now)...)
	intelState.Lock()
	dashFeed := len(intelState.dashboardFeed)
	intelState.Unlock()
	if dashFeed > 0 {
		if l, ok := fileList("dashboard_threat_feed", d.feedPath, dashFeed, 0, now); ok {
			st.Lists = append(st.Lists, l)
		}
	}
	if d.geoPath != nil {
		if p := d.geoPath(); p != "" {
			// Downloaded (or confirmed current) daily while a country is
			// blocked; DB-IP publishes monthly.
			stale := time.Duration(0)
			if len(settings.Countries) > 0 {
				stale = 45 * 24 * time.Hour
			}
			if l, ok := fileList("geoip_countries", p, 0, stale, now); ok {
				st.Lists = append(st.Lists, l)
			}
		} else if len(settings.Countries) > 0 {
			st.Lists = append(st.Lists, statusList{Name: "geoip_countries", Stale: true, Note: "no country database: countries cannot be blocked yet"})
		}
	}
	st.Mesh = meshStatusNow()
	return st
}
