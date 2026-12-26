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
