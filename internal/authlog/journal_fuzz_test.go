package authlog

import (
	"encoding/json"
	"strings"
	"testing"
)

// FuzzJournalLine: no panic, one line out, and a message naming sshd from
// any process other than sshd as root never passes.
func FuzzJournalLine(f *testing.F) {
	f.Add(`{"MESSAGE":"x","SYSLOG_IDENTIFIER":"sshd","_COMM":"logger","_UID":"1000"}`)
	f.Add(`{"MESSAGE":[1,2,300],"_COMM":"sshd","_UID":"0"}`)
	f.Fuzz(func(t *testing.T, s string) {
		line, ok, _ := journalLine([]byte(s))
		if !ok {
			return
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("line break in %q", line)
		}
		var e journalEntry
		if err := json.Unmarshal([]byte(s), &e); err == nil {
			ident, comm := journalField(e.Identifier), journalField(e.Comm)
			if (sshdNames[ident] || sshdNames[comm]) && (!sshdNames[comm] || journalField(e.UID) != "0") {
				t.Fatalf("untrusted sshd message passed: %q", s)
			}
		}
	})
}
