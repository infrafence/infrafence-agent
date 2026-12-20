package main

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// Another tool rewriting the same rules every minute (a Docker host): the
// first three restores are reported as usual, the next ones are still
// repaired but logged once and summarized once an hour, not an event a
// minute.
func TestGuardRecurringRestoresSummarizedHourly(t *testing.T) {
	buf := guardLog(t)
	f := newFakeGuard()
	f.repairs = []string{"jump-order:DOCKER-USER"}
	f.everyMinute(2*time.Hour + 5*time.Minute)
	out := buf.String()

	if f.repaired < 120 {
		t.Fatalf("repaired %d times, want one a minute", f.repaired)
	}
	if n := strings.Count(out, "guard: restored [jump-order:DOCKER-USER]\n"); n != guardRecurAfter {
		t.Errorf("%d restores logged one by one, want %d:\n%s", n, guardRecurAfter, out)
	}
	if n := strings.Count(out, "again, 4 times in a row"); n != 1 {
		t.Errorf("run not logged once:\n%s", out)
	}
	if n := strings.Count(out, "times in the last hour"); n != 2 {
		t.Errorf("%d hourly summaries in 2 hours, want 2:\n%s", n, out)
	}
	if n, _ := f.count("firewall_conflict"); n != 1 {
		t.Errorf("%d firewall_conflict events, want 1", n)
	}
	single, total, summaries := 0, 0, 0
	for _, e := range f.events {
		if e.Type != "firewall_rules_restored" {
			continue
		}
		c, _ := strconv.Atoi(e.Details["count"])
		total += c
		if e.Details["recurring"] == "true" {
			summaries++
			if e.Severity != "warning" || e.Details["restored"] != "jump-order:DOCKER-USER" {
				t.Errorf("summary %+v", e)
			}
		} else {
			single += c
		}
	}
	if single != guardRecurAfter || summaries != 2 {
		t.Errorf("%d restores reported one by one, %d summaries", single, summaries)
	}
	// Two summaries so far; the rest is still counted for the next one.
	if total+f.recN != f.repaired {
		t.Errorf("events count %d (+%d pending), repaired %d", total, f.recN, f.repaired)
	}
	if f.backoff != 0 {
		t.Errorf("back-off %v for restores a minute apart", f.backoff)
	}

	// Something else repaired: reported at once, and the run starts again.
	buf.Reset()
	f.repairs = []string{"chain"}
	f.missing = true
	f.run(time.Minute)
	if !strings.Contains(buf.String(), "guard: restored [chain]\n") {
		t.Errorf("a different restore not reported at once:\n%s", buf.String())
	}
	if f.recRun != 1 {
		t.Errorf("run %d after a different restore", f.recRun)
	}
}

// The same restore far apart (a reload now and then) is never a run.
func TestGuardRecurringNeedsATimer(t *testing.T) {
	buf := guardLog(t)
	f := newFakeGuard()
	f.repairs = []string{"jump:DOCKER-USER"}
	for range 6 {
		f.missing = true
		f.run(guardRecurGap + time.Minute)
	}
	if n := strings.Count(buf.String(), "guard: restored [jump:DOCKER-USER]\n"); n != 6 {
		t.Errorf("%d of 6 restores reported:\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), "in a row") {
		t.Errorf("restores 11 minutes apart taken for a timer:\n%s", buf.String())
	}
}

// During a run, another rule ahead of the jump (a new ACCEPT) is not the
// same restore: reported at once.
func TestGuardRecurringEndsOnAnotherRuleAhead(t *testing.T) {
	buf := guardLog(t)
	f := newFakeGuard()
	f.repairs = []string{"jump-order:DOCKER-USER"}
	f.ahead = map[string]string{"jump-order:DOCKER-USER": "customer-chain"}
	f.everyMinute(10 * time.Minute)
	if !strings.Contains(buf.String(), "in a row") {
		t.Fatalf("no run:\n%s", buf.String())
	}
	buf.Reset()
	f.ahead = map[string]string{"jump-order:DOCKER-USER": "ACCEPT"}
	f.missing = true
	f.run(time.Minute)
	if !strings.Contains(buf.String(), "guard: restored [jump-order:DOCKER-USER]\n") || f.recRun != 1 {
		t.Errorf("another rule ahead hidden in the run (run %d):\n%s", f.recRun, buf.String())
	}
}

// A counted restore still counts for back-to-back: the same restore again
// 10 s later is reported and starts the back-off.
func TestGuardRecurringKeepsBackToBack(t *testing.T) {
	guardLog(t)
	f := newFakeGuard()
	f.repairs = []string{"jump-order:DOCKER-USER"}
	f.everyMinute(10 * time.Minute)
	if f.recN == 0 {
		t.Fatal("nothing counted")
	}
	n := f.recN
	f.missing = true
	for f.recN == n {
		f.run(time.Second) // the next one, counted
	}
	f.run(3 * time.Second) // its follow-up, 2 s later, found nothing
	f.missing = true
	f.run(10 * time.Second)
	if f.backoff == 0 {
		t.Error("no back-off for a restore 10 s after a counted one")
	}
}

// Seen on Coolify hosts: scripts re-insert their chains at position 1 every
// minute, alternating two names (MIGRABOX-IN-A and -B in INPUT) or a new
// chain renamed afterwards (TLMEDIA-IN-NUOVA, then TLMEDIA-IN, in
// DOCKER-USER). The names ahead change every minute, but it is the same
// restore: summarized, not an event a minute.
func TestGuardRecurringAlternatingChains(t *testing.T) {
	buf := guardLog(t)
	f := newFakeGuard()
	f.repairs = []string{"jump-order:INPUT", "jump-order:ip6tables:INPUT", "jump-order:DOCKER-USER"}
	names := []map[string]string{
		{"jump-order:INPUT": "MIGRABOX-IN-A", "jump-order:ip6tables:INPUT": "MIGRABOX-IN-A", "jump-order:DOCKER-USER": "MIGRABOX-FWD-A,TLMEDIA-IN-NUOVA"},
		{"jump-order:INPUT": "MIGRABOX-IN-B", "jump-order:ip6tables:INPUT": "MIGRABOX-IN-B", "jump-order:DOCKER-USER": "MIGRABOX-FWD-B,TLMEDIA-IN"},
	}
	for i := range 2*60 + 5 {
		f.ahead = names[i%2]
		f.missing = true
		f.run(time.Minute)
	}
	if n := strings.Count(buf.String(), "guard: restored [jump-order:INPUT"); n != guardRecurAfter+1 {
		t.Errorf("%d restore lines, want the first %d and the run's:\n%s", n, guardRecurAfter, buf.String())
	}
	if n := strings.Count(buf.String(), "times in the last hour"); n != 2 {
		t.Errorf("%d hourly summaries in 2 hours", n)
	}
}
