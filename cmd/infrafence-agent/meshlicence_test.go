package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/mesh"
)

// meshLicenceTest points the licence path and key at a temporary directory
// and a key of the test's own.
type meshLicenceTest struct {
	dir  string
	priv ed25519.PrivateKey
}

func setMeshLicenceTest(t *testing.T) *meshLicenceTest {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	savedPath, savedKeys := airgap.LicencePath, trustedLicenceKeys
	airgap.LicencePath = filepath.Join(dir, "license.json")
	trustedLicenceKeys = func() []airgap.Key { return []airgap.Key{{Name: "test licence key", Pub: pub}} }
	t.Cleanup(func() { airgap.LicencePath, trustedLicenceKeys = savedPath, savedKeys })
	return &meshLicenceTest{dir: dir, priv: priv}
}

// install writes a licence expiring in days (negative: expired) with
// features.
func (lt *meshLicenceTest) install(t *testing.T, now time.Time, days int, features ...string) {
	t.Helper()
	data, err := airgap.IssueLicence(lt.priv, airgap.Licence{Org: "Example Defence", LicenceID: "L-11", Servers: 3, Features: features,
		IssuedAt: now.Add(-400 * 24 * time.Hour), ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(airgap.LicencePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMeshLicenceGate(t *testing.T) {
	lt := setMeshLicenceTest(t)
	now := time.Now()
	gate := func() (string, string, bool) { return meshLicenceGate(meshLicenceStatus(now)) }

	// No licence, another key's, no mesh feature: the mesh does not start.
	if refuse, _, _ := gate(); !strings.HasPrefix(refuse, meshLicenceNeeded) || !strings.Contains(refuse, "no licence installed") || !strings.Contains(refuse, "license install") {
		t.Errorf("no licence: %q", refuse)
	}
	other := &meshLicenceTest{}
	_, other.priv, _ = ed25519.GenerateKey(rand.Reader)
	other.install(t, now, 365, "mesh")
	if refuse, _, _ := gate(); !strings.HasPrefix(refuse, meshLicenceNeeded) || !strings.Contains(refuse, "refused") {
		t.Errorf("another key's licence: %q", refuse)
	}
	lt.install(t, now, 365, "airgapped")
	if refuse, _, _ := gate(); !strings.HasPrefix(refuse, meshLicenceNeeded) || !strings.Contains(refuse, "L-11") || !strings.Contains(refuse, "features: airgapped") {
		t.Errorf("no mesh feature: %q", refuse)
	}
	lt.install(t, now, 365)
	if refuse, _, _ := gate(); !strings.Contains(refuse, "features: none") {
		t.Errorf("no features: %q", refuse)
	}

	// mesh or enterprise: it starts, with no warning.
	for _, f := range []string{"mesh", "enterprise"} {
		lt.install(t, now, 365, "airgapped", f)
		if refuse, warn, problem := gate(); refuse != "" || warn != "" || problem {
			t.Errorf("%s: %q %q %v", f, refuse, warn, problem)
		}
	}
	// Expiring within 30 days: a warning, not a problem.
	lt.install(t, now, 20, "mesh")
	if refuse, warn, problem := gate(); refuse != "" || !strings.Contains(warn, "20 day(s) left") || problem {
		t.Errorf("expiring: %q %q %v", refuse, warn, problem)
	}
	// Expired: it still starts (only the signature and the feature gate the
	// start), with a warning that is a problem.
	lt.install(t, now, -3, "mesh")
	if refuse, warn, problem := gate(); refuse != "" || !strings.Contains(warn, "expired on") || !strings.Contains(warn, "keeps sharing bans") || !problem {
		t.Errorf("expired: %q %q %v", refuse, warn, problem)
	}
}

func TestMeshLicenceWatchLogsOnceADay(t *testing.T) {
	lt := setMeshLicenceTest(t)
	start := time.Now()
	var logs []string
	w := newMeshLicenceWatch()
	w.logf = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	lt.install(t, start, 365, "mesh")
	w.check(start)
	if warn, problem := w.state(); warn != "" || problem || len(logs) != 0 {
		t.Fatalf("valid: %q %v %q", warn, problem, logs)
	}
	// Expired while running: logged at once, then once a day.
	lt.install(t, start, -1, "mesh")
	w.check(start)
	w.check(start.Add(time.Hour))
	w.check(start.Add(23 * time.Hour))
	if warn, problem := w.state(); !problem || !strings.Contains(warn, "expired") || len(logs) != 1 || !strings.Contains(logs[0], "WARNING") {
		t.Fatalf("expired: %q %v %q", warn, problem, logs)
	}
	w.check(start.Add(24 * time.Hour))
	if len(logs) != 2 {
		t.Fatalf("not logged again after a day: %q", logs)
	}
	// Removed while running: the mesh keeps running, reported at once.
	if err := os.Remove(airgap.LicencePath); err != nil {
		t.Fatal(err)
	}
	w.check(start.Add(25 * time.Hour))
	if warn, problem := w.state(); !problem || !strings.Contains(warn, "no longer valid for the mesh") || !strings.Contains(warn, "next restart") || len(logs) != 3 {
		t.Fatalf("removed: %q %v %q", warn, problem, logs)
	}
	// A new licence: the warning goes, one line says so.
	lt.install(t, start, 365, "enterprise")
	w.check(start.Add(26 * time.Hour))
	if warn, problem := w.state(); warn != "" || problem || len(logs) != 4 || !strings.Contains(logs[3], "valid again") {
		t.Fatalf("renewed: %q %v %q", warn, problem, logs)
	}
	w.check(start.Add(27 * time.Hour))
	if len(logs) != 4 {
		t.Fatalf("logged while valid: %q", logs)
	}
}

// meshConfig is a config enabling the mesh on a free loopback port, with a
// key file the checks accept (or nil when the temporary directory is not
// one they accept on this machine).
func meshConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "mesh.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(bytes.Repeat([]byte{7}, 32))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ReadSecretFile(keyPath); err != nil {
		t.Skipf("key file not accepted in the temporary directory here: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return &config.Config{AgentID: 5, Mesh: &config.MeshConfig{Enabled: true, Listen: addr, Peers: []string{"198.51.100.20:27946"}, KeyFile: keyPath}}
}

// startMesh with and without a licence, standalone and connected alike.
func TestStartMeshNeedsLicence(t *testing.T) {
	lt := setMeshLicenceTest(t)
	now := time.Now()
	for _, standalone := range []bool{false, true} {
		standaloneMode.Store(standalone)
		cfg := meshConfig(t)

		// No licence: not started, nothing listens, the reason in the status.
		closeMesh := startMesh(cfg, nil, nil)
		if meshNode.Load() != nil {
			t.Fatal("mesh started without a licence")
		}
		if c, err := net.DialTimeout("tcp", cfg.Mesh.Listen, time.Second); err == nil {
			c.Close()
			t.Fatal("mesh listens without a licence")
		}
		st := meshStatusNow()
		if st == nil || st.Enabled || !strings.HasPrefix(st.Error, meshLicenceNeeded) {
			t.Fatalf("standalone=%v status: %+v", standalone, st)
		}
		if p := meshProblems(st, now); len(p) != 1 || !strings.Contains(p[0], "not running: "+meshLicenceNeeded) {
			t.Errorf("problems: %q", p)
		}
		closeMesh()
		meshError.Store(nil)

		// Licence without the feature: same.
		lt.install(t, now, 365, "airgapped")
		closeMesh = startMesh(cfg, nil, nil)
		if meshNode.Load() != nil || !strings.Contains(meshStatusNow().Error, "does not include it") {
			t.Fatalf("no feature: %+v", meshStatusNow())
		}
		closeMesh()
		meshError.Store(nil)

		// Expired licence with the feature: it starts, with a warning that
		// is a problem in the status.
		lt.install(t, now, -10, "mesh")
		closeMesh = startMesh(cfg, nil, nil)
		if meshNode.Load() == nil {
			t.Fatalf("not started with an expired mesh licence: %+v", meshStatusNow())
		}
		st = meshStatusNow()
		if !st.Enabled || !st.LicenceProblem || !strings.Contains(st.LicenceWarning, "expired") {
			t.Errorf("expired status: %+v", st)
		}
		if p := meshProblems(st, now); len(p) < 1 || !strings.Contains(p[0], "keeps sharing bans") {
			t.Errorf("expired problems: %q", p)
		}
		if l := meshStatusLine(st); !strings.Contains(l, "WARNING: licence") {
			t.Errorf("status line: %q", l)
		}
		var out bytes.Buffer
		printMeshStatus(&out, st, now)
		if !strings.Contains(out.String(), "WARNING: mesh licence L-11") {
			t.Errorf("mesh status:\n%s", out.String())
		}
		closeMesh()
		if meshNode.Load() != nil || meshStatusNow() != nil {
			t.Fatal("not stopped")
		}
		if w, _ := meshLicenceState(); w != "" {
			t.Fatal("licence warning kept after the stop")
		}

		// Valid: no warning.
		lt.install(t, now, 365, "enterprise")
		closeMesh = startMesh(cfg, nil, nil)
		if st := meshStatusNow(); st == nil || !st.Enabled || st.LicenceWarning != "" {
			t.Fatalf("valid: %+v", st)
		}
		closeMesh()
		if err := os.Remove(airgap.LicencePath); err != nil {
			t.Fatal(err)
		}
	}
	standaloneMode.Store(false)
}

// The status written by a running mesh carries the licence fields through
// status.json to "mesh status --json".
func TestMeshLicenceInStatusJSON(t *testing.T) {
	m := &mesh.Status{Enabled: true, NodeID: "agent-1", LicenceWarning: "mesh licence L-1: expired on 2026-12-01: the mesh keeps sharing bans; renew it", LicenceProblem: true}
	statusProcessRunning = func(int) bool { return true }
	t.Cleanup(func() { statusProcessRunning = processRunning })
	now := time.Now()
	code, h := evaluateStatus(localStatus{UpdatedAt: now, PID: 1, Dashboard: statusDashboard{Online: true}, Protection: statusProtection{Enabled: true}, Mesh: m}, now)
	if code != healthDegraded || len(h.Problems) != 1 || !strings.Contains(h.Problems[0], "expired on 2026-12-01") {
		t.Errorf("%d %+v", code, h)
	}
	// Expiring soon: shown, not a problem.
	m.LicenceProblem = false
	if code, h := evaluateStatus(localStatus{UpdatedAt: now, PID: 1, Dashboard: statusDashboard{Online: true}, Protection: statusProtection{Enabled: true}, Mesh: m}, now); code != healthOK {
		t.Errorf("expiring soon is a problem: %+v", h)
	}
}
