package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOfflineAlertDefaults(t *testing.T) {
	after, cmd, err := (&Config{}).OfflineAlert()
	if err != nil || cmd != "" || after != DefaultOfflineAlertAfter {
		t.Fatalf("after %s cmd %q err %v", after, cmd, err)
	}
	after, _, err = (&Config{OfflineAlertAfterMinutes: 60}).OfflineAlert()
	if err != nil || after != time.Hour {
		t.Fatalf("after %s err %v", after, err)
	}
	after, _, err = (&Config{OfflineAlertAfterMinutes: -5}).OfflineAlert()
	if err == nil || after != DefaultOfflineAlertAfter {
		t.Fatalf("negative minutes: after %s err %v", after, err)
	}
	if _, _, err = (&Config{OfflineAlertAfterMinutes: 100000}).OfflineAlert(); err == nil {
		t.Fatal("too long a delay accepted")
	}
}

func TestOfflineAlertCommandValidation(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "alert.sh")
	if err := os.WriteFile(good, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	notExec := filepath.Join(dir, "plain")
	if err := os.WriteFile(notExec, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	worldWritable := filepath.Join(dir, "ww.sh")
	if err := os.WriteFile(worldWritable, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldWritable, 0o777); err != nil {
		t.Fatal(err)
	}

	_, cmd, err := (&Config{OfflineAlertCommand: good}).OfflineAlert()
	if err != nil || cmd != good {
		t.Fatalf("good command refused: %q %v", cmd, err)
	}
	for name, p := range map[string]string{
		"relative":       "alert.sh",
		"unclean":        dir + "/../" + filepath.Base(dir) + "/alert.sh",
		"arguments":      good + " --now",
		"shell":          good + ";reboot",
		"missing":        filepath.Join(dir, "missing"),
		"directory":      dir,
		"not executable": notExec,
		"world writable": worldWritable,
	} {
		after, cmd, err := (&Config{OfflineAlertCommand: p}).OfflineAlert()
		if err == nil || cmd != "" {
			t.Errorf("%s: %q accepted", name, p)
		}
		if after != DefaultOfflineAlertAfter {
			t.Errorf("%s: delay %s", name, after)
		}
		if err != nil && !strings.Contains(err.Error(), "offline_alert_command") {
			t.Errorf("%s: error does not name the option: %v", name, err)
		}
	}
}

func TestOfflineAlertRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("INFRAFENCE_CONFIG", p)
	in := &Config{ServerURL: "https://example.test", AgentToken: "t", AgentID: 3, OfflineAlertCommand: "/usr/local/bin/x", OfflineAlertAfterMinutes: 30}
	if err := Save(in); err != nil {
		t.Fatal(err)
	}
	out, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if out.OfflineAlertCommand != in.OfflineAlertCommand || out.OfflineAlertAfterMinutes != 30 {
		t.Fatalf("%+v", out)
	}
}

func TestResolveAlertCommandSymlinksAndDirectories(t *testing.T) {
	dir := t.TempDir()
	safe := filepath.Join(dir, "safe")
	if err := os.Mkdir(safe, 0o755); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(safe, "alert.sh")
	if err := os.WriteFile(good, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sh")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(good)
	if err != nil {
		t.Fatal(err)
	}
	// A symlink is followed, and the resolved path is what runs.
	got, err := ResolveAlertCommand(link)
	if err != nil || got != want {
		t.Fatalf("symlink: %q %v, want %q", got, err, want)
	}

	// A group/other-writable directory anywhere above the file: refused,
	// also when reached through a symlink.
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(open, "sub")
	if err := os.Mkdir(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	inOpen := filepath.Join(deep, "alert.sh")
	if err := os.WriteFile(inOpen, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkToOpen := filepath.Join(safe, "via-link.sh")
	if err := os.Symlink(inOpen, linkToOpen); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{inOpen, linkToOpen} {
		if _, err := ResolveAlertCommand(p); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("%s: %v", p, err)
		}
		if _, cmd, err := (&Config{OfflineAlertCommand: p}).OfflineAlert(); err == nil || cmd != "" {
			t.Errorf("%s accepted by OfflineAlert", p)
		}
	}

	// A sticky shared directory (like /tmp) is fine when the entry under it
	// belongs to root or the agent's user (here: this test's user).
	sticky := filepath.Join(dir, "sticky")
	if err := os.Mkdir(sticky, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	inSticky := filepath.Join(sticky, "alert.sh")
	if err := os.WriteFile(inSticky, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAlertCommand(inSticky); err != nil {
		t.Fatalf("own file in a sticky directory refused: %v", err)
	}

	// A dangling symlink: refused.
	dangling := filepath.Join(dir, "dangling.sh")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAlertCommand(dangling); err == nil {
		t.Fatal("dangling symlink accepted")
	}
}
