package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testJournal opens a journal in a new directory with plenty of free space.
func testJournal(t *testing.T, maxBytes int64) (*journal, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), eventJournalDir)
	j := reopen(t, dir, maxBytes)
	return j, dir
}

func reopen(t *testing.T, dir string, maxBytes int64) *journal {
	t.Helper()
	j, err := openJournal(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	j.free = func(string) (int64, error) { return 1 << 40, nil }
	t.Cleanup(j.close)
	return j
}

var journalT0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

// numbered returns queued events n0..n1-1: integrity events (never dropped)
// with their number in details.
func numbered(n0, n1 int) []queuedEvent {
	var qs []queuedEvent
	for i := n0; i < n1; i++ {
		e := EventRequest{Type: "agent_test", Severity: "info", Details: map[string]string{"n": strconv.Itoa(i)},
			OccurredAt: journalT0.Add(time.Duration(i) * time.Second).Format(time.RFC3339)}
		qs = append(qs, queued(e, journalT0.Add(time.Duration(i)*time.Second)))
	}
	return qs
}

func queued(e EventRequest, at time.Time) queuedEvent {
	return queuedEvent{ev: e, urgent: urgentEvent(e), attack: attackEvent(e), size: eventSize(e), at: at}
}

// drain reads and commits the whole journal, returning the "n" details.
func drain(t *testing.T, j *journal) []string {
	t.Helper()
	var out []string
	for i := 0; i < 100000; i++ {
		qs, pos, err := j.peek(eventBatchMax)
		if err != nil {
			t.Fatal(err)
		}
		if len(qs) == 0 {
			return out
		}
		for _, q := range qs {
			out = append(out, q.ev.Details["n"])
		}
		if err := j.commit(pos); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("journal never drained")
	return nil
}

func checkSequence(t *testing.T, got []string, n0, n1 int) {
	t.Helper()
	if len(got) != n1-n0 {
		t.Fatalf("%d events, want %d", len(got), n1-n0)
	}
	for i, n := range got {
		if n != strconv.Itoa(n0+i) {
			t.Fatalf("event %d is n=%s, want %d (order lost)", i, n, n0+i)
		}
	}
}

func appendAll(t *testing.T, j *journal, qs []queuedEvent) {
	t.Helper()
	rest, _, dropped, err := j.append(qs)
	if err != nil || len(rest) != 0 || dropped != 0 {
		t.Fatalf("append: rest %d, dropped %d, %v", len(rest), dropped, err)
	}
}

func TestJournalKeepsOrderAcrossSegmentsAndRestarts(t *testing.T) {
	// 1 MiB: segments of 64 KiB, so 3000 events span several of them.
	j, dir := testJournal(t, 1<<20)
	for n := 0; n < 3000; n += 500 {
		appendAll(t, j, numbered(n, n+500))
	}
	if len(j.segs) < 3 {
		t.Fatalf("%d segments, want several", len(j.segs))
	}
	// Half delivered, then a restart.
	var got []string
	for len(got) < 1500 {
		qs, pos, _ := j.peek(eventBatchMax)
		for _, q := range qs {
			got = append(got, q.ev.Details["n"])
		}
		_ = j.commit(pos)
	}
	// A batch read but not committed is sent again after the restart.
	_, _, _ = j.peek(eventBatchMax)
	j.close()
	j = reopen(t, dir, 1<<20)
	if st := j.stats(); st.records != 1500 || !st.oldest.Equal(journalT0.Add(1500*time.Second)) {
		t.Fatalf("after the restart %d records, oldest %v; want 1500 and event 1500's time", st.records, st.oldest)
	}
	// New events go after the old ones.
	appendAll(t, j, numbered(3000, 3100))
	got = append(got, drain(t, j)...)
	checkSequence(t, got, 0, 3100)
	if st := j.stats(); st.records != 0 || st.bytes != 0 {
		t.Fatalf("drained journal holds %d records, %d bytes", st.records, st.bytes)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "seg-*"))
	if len(left) != 0 {
		t.Fatalf("segments left after delivery: %v", left)
	}
}

func TestJournalSkipsTornAndCorruptRecords(t *testing.T) {
	j, dir := testJournal(t, 1<<20)
	appendAll(t, j, numbered(0, 10))
	j.close()
	segs, _ := filepath.Glob(filepath.Join(dir, "seg-*"))
	if len(segs) != 1 {
		t.Fatalf("segments %v", segs)
	}
	data, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	// Damage the third record (a byte of its JSON) and cut a record short at
	// the end, as a crash in the middle of a write would.
	lines := 0
	for i, b := range data {
		if b == '\n' {
			lines++
			if lines == 2 {
				data[i+20] ^= 0x20
				break
			}
		}
	}
	torn, _ := encodeRecord(numbered(10, 11)[0])
	data = append(data, torn[:len(torn)/2]...)
	if err := os.WriteFile(segs[0], data, 0o600); err != nil {
		t.Fatal(err)
	}
	j = reopen(t, dir, 1<<20)
	if st := j.stats(); st.records != 9 {
		t.Fatalf("%d records counted, want 9 (one damaged, one torn)", st.records)
	}
	// Appends after the restart go to a new segment, never after the torn
	// record.
	appendAll(t, j, numbered(11, 13))
	got := drain(t, j)
	want := []string{"0", "1", "3", "4", "5", "6", "7", "8", "9", "11", "12"}
	if len(got) != len(want) {
		t.Fatalf("read %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("read %v, want %v", got, want)
		}
	}
}

func TestJournalStartsWithGarbage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), eventJournalDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"seg-0000000000000001.log":      "not a record\n\x00\x01\x02",
		"cursor":                        "{broken",
		".seg-0000000000000002.log.123": "left by a crash",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	j := reopen(t, dir, 1<<20)
	if st := j.stats(); st.records != 0 {
		t.Fatalf("%d records in garbage", st.records)
	}
	appendAll(t, j, numbered(0, 3))
	checkSequence(t, drain(t, j), 0, 3)
	if _, err := os.Stat(filepath.Join(dir, ".seg-0000000000000002.log.123")); !os.IsNotExist(err) {
		t.Fatal("temporary file left by a crash not removed")
	}
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("journal directory mode %v (%v), want 0700", fi.Mode().Perm(), err)
	}
}

func TestJournalFilesArePrivate(t *testing.T) {
	j, dir := testJournal(t, 1<<20)
	appendAll(t, j, numbered(0, 5))
	_, pos, _ := j.peek(2)
	_ = j.commit(pos)
	entries, _ := os.ReadDir(dir)
	if len(entries) < 2 {
		t.Fatalf("journal holds %v, want a segment and the cursor", entries)
	}
	for _, e := range entries {
		fi, _ := e.Info()
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", e.Name(), fi.Mode().Perm())
		}
	}
}

func TestJournalRefusesALink(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, eventJournalDir)
	if err := os.Symlink(target, dir); err != nil {
		t.Skip(err)
	}
	if _, err := openJournal(dir, 1<<20); err == nil {
		t.Fatal("journal opened through a link")
	}
}

// attackAt is a non-urgent attack event from the n-th address.
func attackAt(n int, at time.Time) queuedEvent {
	e := EventRequest{Type: "port_scan", Severity: "medium", SourceIP: "198.51." + strconv.Itoa(n/250) + "." + strconv.Itoa(n%250),
		Details: map[string]string{"n": strconv.Itoa(n), "pad": string(make([]byte, 200))}, OccurredAt: at.Format(time.RFC3339)}
	return queued(e, at)
}

func TestJournalByteCapMergesThenDropsAttacksNeverOthers(t *testing.T) {
	const limit = 256 << 10
	j, _ := testJournal(t, limit)
	var merged, dropped, system int
	at := journalT0
	for round := 0; round < 40; round++ {
		var qs []queuedEvent
		// One address repeating (merged), many addresses (dropped), and
		// integrity events (kept).
		for i := 0; i < 50; i++ {
			qs = append(qs, attackAt(0, at), attackAt(round*50+i+1, at))
		}
		for _, q := range numbered(round*5, round*5+5) {
			q.at = at
			qs = append(qs, q)
			system++
		}
		rest, m, d, err := j.append(qs)
		if err != nil || len(rest) != 0 {
			t.Fatalf("round %d: rest %d, %v", round, len(rest), err)
		}
		merged, dropped = merged+m, dropped+d
		if st := j.stats(); st.bytes > limit {
			t.Fatalf("round %d: journal holds %d bytes, limit %d", round, st.bytes, limit)
		}
		at = at.Add(10 * time.Second)
	}
	if merged == 0 || dropped == 0 {
		t.Fatalf("merged %d, dropped %d: want both", merged, dropped)
	}
	var integrity, aggregated int
	for {
		qs, pos, _ := j.peek(eventBatchMax)
		if len(qs) == 0 {
			break
		}
		for _, q := range qs {
			if !q.attack {
				integrity++
			} else if q.ev.Details["aggregated_count"] != "" {
				aggregated++
			}
		}
		_ = j.commit(pos)
	}
	if integrity != system {
		t.Fatalf("%d integrity events left, want all %d", integrity, system)
	}
	if aggregated == 0 {
		t.Fatal("no merged attack event left (with aggregated_count)")
	}
}

func TestJournalFullOfOtherEventsDropsNone(t *testing.T) {
	const limit = 64 << 10
	j, _ := testJournal(t, limit)
	n := 0
	var rest []queuedEvent
	for len(rest) == 0 && n < 10000 {
		var d int
		var err error
		rest, _, d, err = j.append(numbered(n, n+50))
		if err != nil || d != 0 {
			t.Fatalf("dropped %d, %v: integrity events must never be dropped", d, err)
		}
		n += 50
	}
	if len(rest) == 0 {
		t.Fatal("the journal took everything past its limit")
	}
	// What did not fit is returned in order, what was written is all there.
	if first := rest[0].ev.Details["n"]; first == "" {
		t.Fatal("rest without its events")
	}
	got := drain(t, j)
	if len(got)+len(rest) != n {
		t.Fatalf("%d written + %d returned, want %d", len(got), len(rest), n)
	}
	checkSequence(t, got, 0, len(got))
	if rest[0].ev.Details["n"] != strconv.Itoa(len(got)) {
		t.Fatalf("returned events start at %s, want %d", rest[0].ev.Details["n"], len(got))
	}
}

func TestJournalLimitFollowsFreeSpace(t *testing.T) {
	j, _ := testJournal(t, 256<<20)
	j.free = func(string) (int64, error) { return 4 << 20, nil } // 5%: ~200 KiB
	at := journalT0
	for i := 0; i < 4000; i += 50 {
		var qs []queuedEvent
		for k := i; k < i+50; k++ {
			qs = append(qs, attackAt(k, at))
			at = at.Add(time.Minute) // nothing to merge
		}
		if _, _, _, err := j.append(qs); err != nil {
			t.Fatal(err)
		}
	}
	st := j.stats()
	if st.limit > (4<<20+st.bytes)*journalFreeShare/100 || st.bytes > st.limit {
		t.Fatalf("journal holds %d bytes, limit %d, with 4 MiB free", st.bytes, st.limit)
	}
	if st.limit >= 1<<20 {
		t.Fatalf("limit %d ignores the free space", st.limit)
	}
}

func TestJournalCommitAfterCompactionResendsNotLoses(t *testing.T) {
	j, _ := testJournal(t, 1<<20)
	// Integrity events, each followed by an attack of one address that
	// compact merges (so it rewrites the head segment).
	var qs []queuedEvent
	for _, q := range numbered(0, 150) {
		qs = append(qs, q, attackAt(0, journalT0))
	}
	appendAll(t, j, qs)
	_, pos, _ := j.peek(eventBatchMax) // integrity 0..49
	_ = j.commit(pos)
	_, pos, _ = j.peek(eventBatchMax) // integrity 50..99, delivered...
	if _, _, err := j.peek(1); err != nil {
		t.Fatal(err)
	}
	// ...but a compaction rewrote the head before the commit.
	if merged, _ := j.compact(0, 1<<20, false); merged == 0 {
		t.Fatal("nothing merged: the test does not rewrite the head")
	}
	_ = j.commit(pos) // stale: ignored, the batch is sent again
	got := map[string]bool{}
	for _, n := range drain(t, j) {
		got[n] = true
	}
	for i := 50; i < 150; i++ {
		if !got[strconv.Itoa(i)] {
			t.Fatalf("integrity event %d lost after a commit raced a compaction", i)
		}
	}
}

// Sender with a journal: an outage moves the events to disk, the reconnect
// sends them back in order.

func startJournalSender(t *testing.T, maxBytes int64) (*eventSender, *recorder, *fakeClock, *journal) {
	t.Helper()
	s, rec, clock := startSender(t)
	j, _ := testJournal(t, maxBytes)
	s.mu.Lock()
	s.journal = j
	s.mu.Unlock()
	return s, rec, clock, j
}

func ev(n int) EventRequest {
	return EventRequest{Type: "integrity_change", Severity: "medium", Details: map[string]string{"n": strconv.Itoa(n)}}
}

func sentNumbers(rec *recorder) []string {
	var out []string
	for _, b := range rec.got() {
		for _, e := range b {
			if n := e.Details["n"]; n != "" {
				out = append(out, n)
			}
		}
	}
	return out
}

func onDisk(s *eventSender) int {
	s.mu.Lock()
	j := s.journal
	s.mu.Unlock()
	return j.stats().records
}

func TestOutageMovesEventsToDiskAndReplaysThemInOrder(t *testing.T) {
	s, rec, clock, _ := startJournalSender(t, 16<<20)
	down := errors.New("connection refused")
	rec.setFail(func([]EventRequest) error { return down })
	n := 0
	// Ten minutes of outage, an event every second.
	for i := 0; i < 600; i++ {
		_ = s.add([]EventRequest{ev(n)})
		n++
		clock.Advance(time.Second)
		if i%50 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	eventually(t, "the events on disk", func() bool { return onDisk(s) >= 500 })
	if d := s.depth(); d > eventBatchMax+100 {
		t.Fatalf("%d events still in memory during the outage", d)
	}
	// The dashboard is back.
	rec.setFail(nil)
	drive(t, clock, 100*time.Millisecond, "the replay", func() bool { return len(sentNumbers(rec)) >= n })
	got := sentNumbers(rec)
	seen := map[string]bool{}
	last := -1
	for _, g := range got {
		k, _ := strconv.Atoi(g)
		if seen[g] {
			t.Fatalf("event %s sent twice", g)
		}
		seen[g] = true
		if k < last {
			t.Fatalf("event %d sent after %d: order lost (%v)", k, last, got)
		}
		last = k
	}
	if len(seen) != n {
		t.Fatalf("%d events delivered, want %d", len(seen), n)
	}
	if onDisk(s) != 0 {
		t.Fatalf("%d events left on disk", onDisk(s))
	}
}

func TestUrgentEventsDoNotWaitForTheReplay(t *testing.T) {
	s, rec, clock, j := startJournalSender(t, 16<<20)
	var qs []queuedEvent
	for i := 0; i < 2000; i++ {
		qs = append(qs, queued(ev(i), clock.Now()))
	}
	appendAll(t, j, qs)
	s.poke()
	eventually(t, "the replay to start", func() bool { return len(rec.got()) >= 1 })
	_ = s.add([]EventRequest{{Type: "malware_detected", Severity: "critical", Details: map[string]string{"urgent": "1"}}})
	drive(t, clock, 100*time.Millisecond, "the urgent event", func() bool {
		for _, b := range rec.got() {
			for _, e := range b {
				if e.Details["urgent"] == "1" {
					return true
				}
			}
		}
		return false
	})
	if left := onDisk(s); left < 1000 {
		t.Fatalf("urgent event sent only after the replay (%d left on disk)", left)
	}
}

func TestReplayHonorsRetryAfter(t *testing.T) {
	s, rec, clock, j := startJournalSender(t, 16<<20)
	var qs []queuedEvent
	for i := 0; i < 300; i++ {
		qs = append(qs, queued(ev(i), clock.Now()))
	}
	appendAll(t, j, qs)
	var tries atomic.Int32
	rec.setFail(func([]EventRequest) error {
		if tries.Add(1) == 2 {
			return &statusError{code: http.StatusTooManyRequests, retryAfter: time.Minute}
		}
		return nil
	})
	s.poke()
	drive(t, clock, 100*time.Millisecond, "the 429", func() bool { return tries.Load() == 2 })
	at429 := clock.Now()
	drive(t, clock, 100*time.Millisecond, "the try after the 429", func() bool { return tries.Load() == 3 })
	if d := clock.Now().Sub(at429); d < time.Minute {
		t.Fatalf("tried again %s after a 429 asking for 1m", d)
	}
	drive(t, clock, 100*time.Millisecond, "the replay", func() bool { return len(sentNumbers(rec)) == 300 })
	checkSequence(t, sentNumbers(rec), 0, 300)
}

func TestAttackFloodDuringOutageKeepsIntegrityEvents(t *testing.T) {
	s, rec, clock, _ := startJournalSender(t, 512<<10)
	rec.setFail(func([]EventRequest) error { return errors.New("connection refused") })
	integrity := 0
	at := 0
	for minute := 0; minute < 20; minute++ {
		var batch []EventRequest
		for i := 0; i < 400; i++ {
			e := attackAt(at, clock.Now()).ev
			batch = append(batch, e)
			at++
		}
		batch = append(batch, EventRequest{Type: "malware_detected", Severity: "high", Details: map[string]string{"n": strconv.Itoa(integrity)}})
		integrity++
		_ = s.add(batch)
		for k := 0; k < 6; k++ {
			clock.Advance(10 * time.Second)
			time.Sleep(time.Millisecond)
		}
	}
	eventually(t, "the journal to fill", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.droppedTotal > 0 || s.mergedTotal > 0
	})
	rec.setFail(nil)
	drive(t, clock, 100*time.Millisecond, "every integrity event", func() bool {
		n := 0
		for _, b := range rec.got() {
			for _, e := range b {
				if e.Type == "malware_detected" {
					n++
				}
			}
		}
		return n == integrity && onDisk(s) == 0
	})
	warned := false
	for _, b := range rec.got() {
		for _, e := range b {
			if e.Type == "event_queue_overflow" && e.Details["dropped"] != "" {
				warned = true
			}
		}
	}
	if !warned {
		t.Fatal("no overflow warning reported the dropped events")
	}
}

// eventServer is a fake dashboard: it records the events (their "n") and
// answers with status().
func eventServer(t *testing.T, status func() int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := status()
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		var body struct {
			Events []EventRequest `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		for _, e := range body.Events {
			got = append(got, e.Type+":"+e.Details["n"])
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestRestartDuringOutageKeepsEveryEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsent-events.json")
	// One dashboard address (the journal belongs to it), down then up.
	var isUp atomic.Bool
	srv, got := eventServer(t, func() int {
		if isUp.Load() {
			return http.StatusOK
		}
		return http.StatusBadGateway
	})
	c := New(srv.URL, "tok")
	c.SetEventSpool(path, 1)
	var events []EventRequest
	for i := 0; i < 250; i++ {
		events = append(events, EventRequest{Type: "port_scan", Severity: "low", Details: map[string]string{"n": strconv.Itoa(i)}})
	}
	_ = c.ReportEvents(events)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.CloseEvents(ctx); err == nil {
		t.Fatal("close reported success with the dashboard down")
	}
	if info := c.EventQueueInfo(); info.OnDisk != 250 || info.DiskBytes == 0 || info.Oldest.IsZero() {
		t.Fatalf("after shutdown: %+v, want the 250 events on disk", info)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the old spool file was written although the journal took the events")
	}
	// The next start, the dashboard is back.
	isUp.Store(true)
	c2 := New(srv.URL, "tok")
	c2.SetEventSpool(path, 1)
	eventually5s(t, "the replay", func() bool { return len(got()) >= 250 })
	for i, g := range got() {
		if g != "port_scan:"+strconv.Itoa(i) {
			t.Fatalf("event %d is %s: order lost", i, g)
		}
	}
	eventually5s(t, "the journal to empty", func() bool { return c2.EventQueueInfo().OnDisk == 0 })
	_ = c2.CloseEvents(context.Background())
}

func TestOldSpoolFileIsReadOnceWithTheJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsent-events.json")
	if err := writeSpool(path, []EventRequest{{Type: "update_completed", Severity: "info", Details: map[string]string{"n": "1"}}}); err != nil {
		t.Fatal(err)
	}
	up, got := eventServer(t, func() int { return http.StatusOK })
	c := New(up.URL, "tok")
	c.SetEventSpool(path, 1)
	if err := c.CloseEvents(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := got(); len(g) != 1 || g[0] != "update_completed:1" {
		t.Fatalf("sent %v, want the old spool's event", g)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("old spool still there: it would be sent again")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), eventJournalDir)); err != nil {
		t.Fatalf("journal not created next to the spool: %v", err)
	}
	c2 := New(up.URL, "tok")
	c2.SetEventSpool(path, 1)
	_ = c2.CloseEvents(context.Background())
	if g := got(); len(g) != 1 {
		t.Fatalf("sent %v at the second start, want nothing new", g)
	}
}

func TestNoJournalFallsBackToTheSpoolFile(t *testing.T) {
	base := t.TempDir()
	// A file where the journal directory should be: no journal.
	if err := os.WriteFile(filepath.Join(base, eventJournalDir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "unsent-events.json")
	down, _ := eventServer(t, func() int { return http.StatusBadGateway })
	c := New(down.URL, "tok")
	c.SetEventSpool(path, 1)
	_ = c.ReportEvents([]EventRequest{{Type: "quarantine_completed", Severity: "info"}, {Type: "port_scan", Severity: "low"}})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = c.CloseEvents(ctx)
	events, err := readSpool(path)
	if err != nil || len(events) != 1 || events[0].Type != "quarantine_completed" {
		t.Fatalf("spooled %v (%v), want the urgent event in the old file", events, err)
	}
}

func eventually5s(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestJournalOfAnotherAgentOrDashboardDiscarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsent-events.json")
	dir := filepath.Join(filepath.Dir(path), eventJournalDir)
	down, _ := eventServer(t, func() int { return http.StatusBadGateway })
	c := New(down.URL, "tok")
	c.SetEventSpool(path, 5)
	_ = c.ReportEvents([]EventRequest{{Type: "port_scan", Severity: "low", Details: map[string]string{"n": "1"}}})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = c.CloseEvents(ctx)
	if c.EventQueueInfo().OnDisk != 1 {
		t.Fatal("event not kept")
	}
	owner, err := os.ReadFile(filepath.Join(dir, journalOwnerFile))
	if err != nil || strings.Contains(string(owner), "tok") || strings.Contains(string(owner), "127.0.0.1") {
		t.Fatalf("owner %s %v", owner, err)
	}
	if err := writeSpool(path, []EventRequest{{Type: "update_completed", Severity: "info"}}); err != nil {
		t.Fatal(err)
	}

	// The same dashboard, another agent id (a new registration that kept
	// the files): nothing of the earlier agent is sent.
	_, got := eventServer(t, func() int { return http.StatusOK })
	c2 := New(down.URL, "tok2")
	c2.SetEventSpool(path, 6)
	if info := c2.EventQueueInfo(); info.OnDisk != 0 {
		t.Fatalf("events of agent 5 kept for agent 6: %+v", info)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("spool of the earlier agent not removed")
	}
	if len(got()) != 0 {
		t.Fatal("events sent")
	}
	_ = c2.CloseEvents(context.Background())

	// Another dashboard, same id.
	if o, _ := os.ReadFile(filepath.Join(dir, journalOwnerFile)); !strings.Contains(string(o), `"agent_id":6`) {
		t.Fatalf("owner not rewritten: %s", o)
	}
	if c.Owner(6) == New("https://other.example", "").Owner(6) {
		t.Fatal("dashboards not told apart")
	}
	if DashboardID("https://Dash.example/") != DashboardID("https://dash.example") {
		t.Fatal("trailing slash or case changes the dashboard id")
	}
}

func TestJournalOneOtherTypeCappedForAttacks(t *testing.T) {
	const limit = 128 << 10
	j, _ := testJournal(t, limit)
	// A flood of realtime malware findings fills the journal on its own:
	// all kept (nothing to make room for).
	n := 0
	for {
		var qs []queuedEvent
		for i := 0; i < 50; i++ {
			e := EventRequest{Type: "malware_realtime", Severity: "high", Details: map[string]string{"n": strconv.Itoa(n), "pad": string(make([]byte, 200))}}
			qs = append(qs, queued(e, journalT0.Add(time.Duration(n)*time.Second)))
			n++
		}
		rest, _, d, err := j.append(qs)
		if err != nil || d != 0 {
			t.Fatalf("dropped %d, %v", d, err)
		}
		if len(rest) > 0 {
			break
		}
	}
	// A few integrity events of another type, then attacks: the malware
	// type is cut down to its share so attack events still fit.
	if rest, _, _, _ := j.append(numbered(0, 5)); len(rest) != 0 {
		t.Log("integrity events left in memory (journal full)")
	}
	at := journalT0.Add(time.Hour)
	for k := 0; k < 100; k++ {
		if _, _, _, err := j.append([]queuedEvent{attackAt(k, at)}); err != nil {
			t.Fatal(err)
		}
		at = at.Add(time.Minute)
	}
	var malwareBytes int64
	attacks := 0
	for {
		qs, pos, _ := j.peek(eventBatchMax)
		if len(qs) == 0 {
			break
		}
		for _, q := range qs {
			switch {
			case q.attack:
				attacks++
			case q.ev.Type == "malware_realtime":
				line, _ := encodeRecord(q)
				malwareBytes += int64(len(line))
			}
		}
		_ = j.commit(pos)
	}
	if attacks == 0 {
		t.Fatal("the malware flood kept every attack event out")
	}
	share := int64(limit * journalTypeShare / 100)
	if malwareBytes < share-share/10 || malwareBytes > limit {
		t.Fatalf("malware events %d bytes, share %d: cut below its share or not at all", malwareBytes, share)
	}
}
