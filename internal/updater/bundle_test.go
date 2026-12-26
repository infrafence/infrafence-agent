package updater

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallBundleBinaryRefusals(t *testing.T) {
	var events []string
	report := func(t, _ string, _ map[string]string) { events = append(events, t) }
	if err := InstallBundleBinary("1.0.53", "1.0.54; rm -rf /", []byte("x"), "", report); err == nil {
		t.Fatal("bad version accepted")
	}
	if err := InstallBundleBinary("1.0.53", "1.0.53", []byte("x"), "", report); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("same version: %v", err)
	}
	if err := InstallBundleBinary("1.0.53", "1.0.9", []byte("x"), "", report); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("older version: %v", err)
	}
	err := InstallBundleBinary("1.0.53", "1.0.54", []byte("not signed"), "c2ln", report)
	if err == nil {
		t.Fatal("unsigned binary accepted")
	}
	if runtime.GOOS == "linux" && !IsKubernetes() && !strings.Contains(err.Error(), "signature") {
		t.Fatalf("unsigned binary: %v", err)
	}
	for _, e := range events {
		if e == "update_started" || e == "update_completed" {
			t.Fatalf("install started: %v", events)
		}
	}
}

// The recovery script never downloads on a standalone agent.
func TestRecoveryScriptStandalone(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	script := strings.NewReplacer(
		`BINARY="/usr/local/bin/infrafence-agent"`, `BINARY="`+filepath.Join(dir, "missing")+`"`,
		`BACKUP="/usr/local/bin/infrafence-agent.bak"`, `BACKUP="`+filepath.Join(dir, "missing.bak")+`"`,
		`STATE_DIR="/var/lib/infrafence"`, `STATE_DIR="`+dir+`"`,
	).Replace(recoveryScript)
	// download_fresh would print this; a stub stands in for the network.
	script = strings.Replace(script, "download_fresh() {", "download_fresh() {\n    echo DOWNLOAD-ATTEMPTED; return 1\n}\ndownload_fresh_real() {", 1)
	path := filepath.Join(dir, "recover.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "config.json")
	run := func(config string) string {
		if err := os.WriteFile(cfg, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, path)
		cmd.Env = append(os.Environ(), "INFRAFENCE_CONFIG="+cfg)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(`{"standalone": true}`); strings.Contains(out, "DOWNLOAD-ATTEMPTED") || !strings.Contains(out, "standalone agent") {
		t.Fatalf("standalone: %s", out)
	}
	if out := run(`{"server_url": "https://x"}`); !strings.Contains(out, "DOWNLOAD-ATTEMPTED") {
		t.Fatalf("connected: %s", out)
	}
}
