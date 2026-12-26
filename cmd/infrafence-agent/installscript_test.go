package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// install.sh runs under "set -o pipefail": in "cmd | grep -q x" grep quits
// at the first match, cmd can then die of SIGPIPE writing the rest, and the
// pipeline fails although x was found (a check that is wrong at random). A
// string match on the captured output ([[ $(cmd) == *x* ]]) is used instead.
func TestInstallScriptNoPipeIntoGrepQ(t *testing.T) {
	data, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "set -euo pipefail") {
		t.Skip("install.sh no longer uses pipefail")
	}
	re := regexp.MustCompile(`\|\s*grep\s+(-[a-zA-Z]*q|--quiet)`)
	for i, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if re.MatchString(line) {
			t.Errorf("install.sh:%d: a pipe into grep -q under pipefail: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// runInstallFuncs loads install.sh's functions (INFRAFENCE_INSTALL_SOURCE_ONLY)
// with CONFIG_DIR in dir and runs script after them.
func runInstallFuncs(t *testing.T, dir, script string) (string, error) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	abs, err := filepath.Abs("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", `set -euo pipefail; source "$1"; CONFIG_DIR="$2/etc"; `+script, "bash", abs, dir)
	cmd.Env = append(os.Environ(), "INFRAFENCE_INSTALL_SOURCE_ONLY=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallScriptStandaloneArgs(t *testing.T) {
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.json")
	os.WriteFile(policy, []byte(`{"mode":"protect"}`), 0o600)
	bin := filepath.Join(dir, "agent")
	os.WriteFile(bin, []byte("x"), 0o700)
	ok := []string{
		"parse_args --standalone",
		"parse_args --standalone --policy " + policy + " --binary " + bin,
		"parse_args --token abc --binary " + bin,
	}
	for _, args := range ok {
		if out, err := runInstallFuncs(t, dir, args+`; echo "S=$STANDALONE P=$POLICY_FILE B=$LOCAL_BINARY"`); err != nil {
			t.Errorf("%s: %v %s", args, err, out)
		}
	}
	bad := []string{
		"parse_args --policy " + policy,
		"parse_args --standalone --token abc",
		"parse_args --standalone --install-only",
		"parse_args --standalone --policy " + filepath.Join(dir, "nope.json"),
		"parse_args --standalone --binary " + filepath.Join(dir, "nope"),
		"parse_args --standalone --policy",
	}
	for _, args := range bad {
		if out, err := runInstallFuncs(t, dir, args); err == nil {
			t.Errorf("%s: accepted: %s", args, out)
		}
	}
}

func TestInstallScriptStandaloneConfig(t *testing.T) {
	dir := t.TempDir()
	// A stand-in for the agent's "policy check": refuses a file or config
	// containing "bad".
	fake := filepath.Join(dir, "fake-agent")
	os.WriteFile(fake, []byte("#!/bin/sh\n[ \"$1 $2\" = \"policy check\" ] || exit 2\nf=\"${3:-$INFRAFENCE_CONFIG}\"\nif grep bad \"$f\" >/dev/null; then echo refused; exit 1; fi\nexit 0\n"), 0o700)
	cfg := filepath.Join(dir, "etc", "config.json")
	readCfg := func() map[string]any {
		t.Helper()
		data, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
		return m
	}

	// No policy: monitor mode.
	if out, err := runInstallFuncs(t, dir, `POLICY_FILE=""; write_standalone_config "$2/fake-agent"`); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	m := readCfg()
	if m["standalone"] != true || m["policy"].(map[string]any)["mode"] != "monitor" {
		t.Fatalf("default config %v", m)
	}
	if fi, _ := os.Stat(cfg); fi.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v", fi.Mode())
	}
	// An existing standalone config is kept.
	os.WriteFile(filepath.Join(dir, "p.json"), []byte(`{"mode":"protect","allowlist":["10.0.0.0/8"]}`), 0o600)
	if out, err := runInstallFuncs(t, dir, `POLICY_FILE="$2/p.json"; write_standalone_config "$2/fake-agent"`); err != nil || !strings.Contains(out, "kept") {
		t.Fatalf("%v %s", err, out)
	}
	if readCfg()["policy"].(map[string]any)["mode"] != "monitor" {
		t.Fatal("existing standalone config replaced")
	}
	// A policy file.
	os.Remove(cfg)
	if out, err := runInstallFuncs(t, dir, `POLICY_FILE="$2/p.json"; write_standalone_config "$2/fake-agent"`); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if p := readCfg()["policy"].(map[string]any); p["mode"] != "protect" || len(p["allowlist"].([]any)) != 1 {
		t.Fatalf("policy config %v", p)
	}
	// A refused policy writes nothing.
	os.Remove(cfg)
	os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"mode":"bad"}`), 0o600)
	if out, err := runInstallFuncs(t, dir, `POLICY_FILE="$2/bad.json"; write_standalone_config "$2/fake-agent"`); err == nil {
		t.Fatalf("bad policy accepted: %s", out)
	}
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatal("config written for a refused policy")
	}
	// A dashboard registration is never replaced.
	os.WriteFile(cfg, []byte(`{"server_url":"https://dash.example","agent_token":"x"}`), 0o600)
	if out, err := runInstallFuncs(t, dir, `POLICY_FILE=""; write_standalone_config "$2/fake-agent"`); err == nil || !strings.Contains(out, "dashboard") {
		t.Fatalf("registration replaced: %v %s", err, out)
	}
	if _, ok := readCfg()["agent_token"]; !ok {
		t.Fatal("registration changed")
	}
}

func TestInstallScriptLocalBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "infrafence-agent-linux-amd64")
	os.WriteFile(bin, []byte("binary"), 0o700)
	// No .sha256 next to it: refused.
	if out, err := runInstallFuncs(t, dir, `SKIP_CHECKSUM=false; LOCAL_BINARY="$2/infrafence-agent-linux-amd64"; use_local_binary`); err == nil {
		t.Fatalf("binary without checksum accepted: %s", out)
	}
	sum := sha256.Sum256([]byte("binary"))
	os.WriteFile(bin+".sha256", []byte(hex.EncodeToString(sum[:])+"  infrafence-agent-linux-amd64\n"), 0o600)
	out, err := runInstallFuncs(t, dir, `SKIP_CHECKSUM=false; LOCAL_BINARY="$2/infrafence-agent-linux-amd64"; use_local_binary; cat "$DOWNLOADED_BINARY"; rm -f "$DOWNLOADED_BINARY"`)
	if err != nil || !strings.HasSuffix(out, "binary") {
		t.Fatalf("%v %s", err, out)
	}
	os.WriteFile(bin+".sha256", []byte(strings.Repeat("0", 64)+"\n"), 0o600)
	if out, err := runInstallFuncs(t, dir, `SKIP_CHECKSUM=false; LOCAL_BINARY="$2/infrafence-agent-linux-amd64"; use_local_binary`); err == nil {
		t.Fatalf("wrong checksum accepted: %s", out)
	}
}
