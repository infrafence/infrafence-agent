package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/loginhistory"
)

// The agent's own login history reads the record back, with its address.
func TestRecordReadsBack(t *testing.T) {
	now := time.Now()
	path := filepath.Join(t.TempDir(), "wtmp.1")
	var data []byte
	for _, l := range []struct{ user, ip, line string }{
		{"deploy", "198.18.7.8", "pts/1"},
		{"ops", "2001:db8::7", "ssh:notty"},
	} {
		rec, err := record(l.user, l.ip, l.line, 4242, now.Add(-240*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, rec...)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	r := loginhistory.Scan(context.Background(), now, loginhistory.Options{WtmpGlobs: []string{path}})
	if len(r.Logins) != 2 {
		t.Fatalf("logins = %+v, want 2", r.Logins)
	}
	for i, want := range []struct{ user, ip string }{{"deploy", "198.18.7.8"}, {"ops", "2001:db8::7"}} {
		l := r.Logins[i]
		if l.User != want.user || l.IP != want.ip || l.Source != "wtmp" || now.Sub(l.Time) < 239*time.Hour || now.Sub(l.Time) > 241*time.Hour {
			t.Errorf("login %d = %+v, want %s from %s 10 days ago", i, l, want.user, want.ip)
		}
	}
}
