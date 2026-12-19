package main

import (
	"os"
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
