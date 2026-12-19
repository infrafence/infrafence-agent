package authlog

import (
	"strings"
	"testing"
)

func entry(fields string) string {
	return "{" + fields + `,"__REALTIME_TIMESTAMP":"1762164000000000","_HOSTNAME":"web1"}` + "\n"
}

// Only sshd, as journald saw it (process name and uid 0), may speak for
// sshd; other programs' messages pass under their own name.
func TestReadJournalTrustsOnlySSHD(t *testing.T) {
	in := entry(`"MESSAGE":"Failed password for root from 203.0.113.7 port 1 ssh2","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"10","_PID":"10","_COMM":"sshd","_UID":"0"`) +
		entry(`"MESSAGE":"Accepted publickey for root from 203.0.113.9 port 1 ssh2","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"4242","_PID":"777","_COMM":"logger","_UID":"1000"`) +
		entry(`"MESSAGE":"Accepted publickey for root from 203.0.113.9 port 1 ssh2","SYSLOG_IDENTIFIER":"sshd","_PID":"778","_COMM":"sshd","_UID":"1000"`) +
		entry(`"MESSAGE":"Accepted publickey for root from 203.0.113.9 port 1 ssh2","SYSLOG_IDENTIFIER":"cron","_PID":"779","_COMM":"sshd","_UID":"33"`) +
		entry(`"MESSAGE":"Accepted publickey for admin from 198.51.100.7 port 2 ssh2","SYSLOG_IDENTIFIER":"sshd-session","SYSLOG_PID":"11","_PID":"11","_COMM":"sshd-session","_UID":"0"`) +
		entry(`"MESSAGE":"  admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/ls","SYSLOG_IDENTIFIER":"sudo","_PID":"12","_COMM":"sudo","_UID":"1000"`) +
		entry(`"MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114,32,255,32,102,114,111,109,32,49,46,50,46,51,46,52],"SYSLOG_IDENTIFIER":"sshd","_PID":"13","_COMM":"sshd","_UID":"0"`) +
		"not json\n" +
		"{" + `"MESSAGE":"` + strings.Repeat("x", maxJournalEntry) + `"}` + "\n" +
		entry(`"MESSAGE":"Invalid user x from 203.0.113.8 port 3\nsecond line","SYSLOG_IDENTIFIER":"sshd","_PID":"14","_COMM":"sshd","_UID":"0"`) +
		entry(`"MESSAGE":"Failed password for root from 203.0.113.9 port 1 ssh2","SYSLOG_IDENTIFIER":"x sshd","_PID":"15","_COMM":"logger","_UID":"1000"`) +
		entry(`"MESSAGE":"Failed password for root from 203.0.113.9 port 1 ssh2","SYSLOG_IDENTIFIER":"x","SYSLOG_PID":"1] sshd[2","_PID":"16","_COMM":"logger","_UID":"1000"`)
	var got []string
	if err := readJournal(strings.NewReader(in), func(l string) { got = append(got, l) }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"web1 sshd[10]: Failed password for root from 203.0.113.7 port 1 ssh2",
		"web1 sshd-session[11]: Accepted publickey for admin from 198.51.100.7 port 2 ssh2",
		"web1 sudo[12]:   admin : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/ls",
		"web1 sshd[13]: Invalid user \xff from 1.2.3.4",
		"web1 sshd[14]: Invalid user x from 203.0.113.8 port 3",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines: %q", len(got), got)
	}
	for i := range want {
		// "Mmm dd hh:mm:ss " in local time, then the rest.
		if len(got[i]) < 16 || got[i][16:] != want[i] {
			t.Errorf("line %d: %q, want ...%q", i, got[i], want[i])
		}
	}
}

// The journal is followed from now on: at a start or a restart the old
// messages are not read again (they were, or were before the agent ran).
func TestJournalArgsNoHistory(t *testing.T) {
	has := map[string]bool{}
	for _, a := range journalArgs {
		has[a] = true
	}
	if !has["--follow"] || !has["--lines=0"] {
		t.Fatalf("journalArgs %v: want --follow --lines=0", journalArgs)
	}
	for _, a := range journalArgs {
		if strings.HasPrefix(a, "--since") || strings.HasPrefix(a, "--cursor") || a == "--boot" || strings.HasPrefix(a, "--lines=") && a != "--lines=0" {
			t.Errorf("journalArgs reads history: %s", a)
		}
	}
}
