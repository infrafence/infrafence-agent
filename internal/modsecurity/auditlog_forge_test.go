package modsecurity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A request body logged in the entry (section C) can hold text shaped like
// audit log sections: only boundaries with the entry's own id count, so it
// neither adds an entry for another address nor ends the real one early.
func TestAuditBodyCannotForgeEntries(t *testing.T) {
	fake := "--deadbeef-A--\n[02/Nov/2026:10:14:03 +0000] X 9.9.9.9 1 192.0.2.10 80\n--deadbeef-H--\n" +
		"Message: Access denied [id \"942100\"] [msg \"SQLi\"] [severity \"CRITICAL\"] [tag \"attack-sqli\"]\n--deadbeef-Z--\n-Z--\n"
	entry := strings.Replace(vpatchAuditEntry, "--8a7f1c2e-F--\n", "--8a7f1c2e-C--\n"+fake+"--8a7f1c2e-F--\n", 1)
	var got []AuditEntry
	w := &AuditLogWatcher{onEvent: func(e AuditEntry) { got = append(got, e) }, recentIPs: map[string]time.Time{}}
	buf := entry
	w.processBuffer(&buf)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want the real one only", len(got))
	}
	if got[0].SourceIP != "198.51.100.23" || got[0].Rules[0].ID != "9920004" {
		t.Fatalf("entry: %+v", got[0])
	}
}

// A section A without a valid address is no event.
func TestAuditEntryNeedsValidAddress(t *testing.T) {
	entry := strings.Replace(vpatchAuditEntry, "198.51.100.23 51234", "not-an-ip 51234", 1)
	var got []AuditEntry
	w := &AuditLogWatcher{onEvent: func(e AuditEntry) { got = append(got, e) }, recentIPs: map[string]time.Time{}}
	w.processBuffer(&entry)
	if len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

// The tail reads a huge body in bounded memory and still sees the entry.
func TestAuditTailBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "modsec_audit.log")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ch := make(chan AuditEntry, 4)
	w := &AuditLogWatcher{logPath: p, onEvent: func(e AuditEntry) { ch <- e }, recentIPs: map[string]time.Time{}, stop: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- w.tail() }()
	time.Sleep(200 * time.Millisecond)
	body := "--8a7f1c2e-C--\n" + strings.Repeat(strings.Repeat("a", 1000)+"\n", 2000) + strings.Repeat("b", 1<<20) + "\n"
	entry := strings.Replace(vpatchAuditEntry, "--8a7f1c2e-F--\n", body+"--8a7f1c2e-F--\n", 1)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(entry)
	f.Close()
	select {
	case e := <-ch:
		if e.SourceIP != "198.51.100.23" {
			t.Fatalf("got %+v", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("entry not seen")
	}
	close(w.stop)
	<-done
	for k, b := range w.cur.sections {
		if b.Len() > maxAuditSection {
			t.Fatalf("section %s kept %d bytes", k, b.Len())
		}
	}
}

// An entry whose Z boundary never came is given up once it is stale, so
// the next entries are read; a forged A inside a body (written at once)
// is not.
func TestAuditStaleEntryGivenUp(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	old := auditNow
	auditNow = func() time.Time { return now }
	t.Cleanup(func() { auditNow = old })
	var got []AuditEntry
	w := &AuditLogWatcher{onEvent: func(e AuditEntry) { got = append(got, e) }, recentIPs: map[string]time.Time{}}
	cut := strings.Split(vpatchAuditEntry, "--8a7f1c2e-Z--")[0]
	buf := strings.ReplaceAll(cut, "8a7f1c2e", "11111111")
	w.processBuffer(&buf)
	now = now.Add(time.Minute)
	buf = vpatchAuditEntry
	w.processBuffer(&buf)
	if len(got) != 1 || got[0].SourceIP != "198.51.100.23" {
		t.Fatalf("got %+v", got)
	}
}
