package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	refusal "github.com/infrafence/infrafence-agent/internal/backoff"
)

// Event delivery. Events are queued and sent in batches, one request per
// batch, so a busy host does not make one request per event:
//
//   - urgent events (see urgentEvent) are sent at once, together with every
//     event queued before them (order is kept); after an urgent send the
//     next one waits eventUrgentGap, so a burst shares one request;
//   - the others wait at most eventFlushEvery, or until eventBatchMax are
//     queued;
//   - events are not merged: each one keeps its own type, details and time
//     (the dashboard counts them), except attack events when their quota is
//     full (below);
//   - a failed send is retried with backoff, the batch first; a batch the
//     server refuses is split in halves until the refused event is found;
//   - at most eventQueueMax events and eventQueueBytes wait, of them at
//     most eventAttackMax attack events (see attackEvent: those an address
//     outside causes) and eventAttackBytes. When the attack events fill
//     their quota, those of one type, address and severity queued in the
//     same eventAggregateWindow are merged into one (the newest, with
//     aggregated_count and aggregated_since in its details); if that is not
//     enough the oldest attack events are dropped, non-urgent ones first.
//     A full queue drops attack events first: an attack event never makes
//     room by dropping another event, so a flood never drops the malware,
//     quarantine, update and agent events. One warning event reports what
//     was dropped and merged;
//   - with a journal (journal.go, set by SetEventSpool), events do not wait
//     in memory while the dashboard is unreachable: once it has been for
//     eventSpillOffline, every event queued eventSpillAge ago goes to disk,
//     and so do the oldest events whenever the queue is half full. The
//     journal is sent back in order, a batch at least eventBacklogGap after
//     the last one, taking turns with the events queued since (urgent ones
//     go first), through the same retries and backoff. It has its own caps
//     and makes room by merging and dropping attack events, never others;
//   - on shutdown, the events not delivered are written to the journal (all
//     of them) or, without one, the urgent ones to a file, and sent at the
//     next start.
//
// Detection and blocking never wait for delivery: they happen before the
// event is queued.
const (
	eventFlushEvery = 5 * time.Second
	eventUrgentGap  = time.Second
	eventBatchMax   = 100
	eventQueueMax   = 5000
	eventQueueBytes = 16 << 20
	// eventDropChunk events (and a tenth of eventQueueBytes) are dropped at
	// once when the queue is full, so a flood against a dashboard that is
	// down does not compact the queue for every new event.
	eventDropChunk = eventQueueMax / 10
	// The attack events' share of the queue: the rest is kept for the
	// others (malware, quarantine, updates, the agent's own events).
	eventAttackMax   = eventQueueMax * 4 / 5
	eventAttackBytes = eventQueueBytes * 3 / 4
	// eventAggregateWindow: attack events of one type, address and severity
	// queued within the same window may be merged when their quota is full.
	eventAggregateWindow = time.Minute

	eventRetryMin = time.Second
	eventRetryMax = 30 * time.Second
	// eventRetryAfterMax bounds the wait a 429 reply asks for.
	eventRetryAfterMax = 5 * time.Minute
	// eventFlushRetry is the delay between tries while a shutdown or update
	// flush waits.
	eventFlushRetry = 500 * time.Millisecond
	// After eventPoisonTries server errors in a row the batch is split, in
	// case one event makes the server fail.
	eventPoisonTries = 10
	// eventSplitGap separates the requests that follow a refusal, so a
	// server that refuses everything is not flooded.
	eventSplitGap = 200 * time.Millisecond
	// eventDropLogEvery limits the "queue full" log line.
	eventDropLogEvery = 30 * time.Second

	// Size limits of an event's details.
	eventDetailMax      = 2048
	eventDetailShortMax = 512 // uri, user_agent
	eventDetailKeys     = 64
	eventDetailKeyMax   = 128
	eventSpoolMaxBytes  = 32 << 20

	// The journal: events go there once the dashboard has been unreachable
	// for eventSpillOffline and they have waited eventSpillAge (the memory
	// queue sends them at eventFlushEvery when it is back).
	eventSpillOffline = 30 * time.Second
	eventSpillAge     = 2 * eventFlushEvery
	// eventBacklogGap separates the batches sent from the journal.
	eventBacklogGap = 500 * time.Millisecond
	// eventJournalRetry: after a write to the journal failed or found it
	// full, the next one waits this long.
	eventJournalRetry = time.Minute
)

var errEventsStopped = errors.New("event delivery stopped")

// eventClock is replaced in tests.
type eventClock interface {
	Now() time.Time
	// At fires at t (at once if t has passed).
	At(t time.Time) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                  { return time.Now() }
func (realClock) At(t time.Time) <-chan time.Time { return time.After(time.Until(t)) }

type queuedEvent struct {
	ev     EventRequest
	urgent bool
	attack bool // attackEvent
	size   int
	at     time.Time
}

type flushWaiter struct {
	ctx context.Context
	ch  chan error
}

type eventSender struct {
	send  func(context.Context, []EventRequest) error
	clock eventClock
	// standalone, if set, says there is no dashboard (shutdown log wording).
	standalone func() bool
	mu         sync.Mutex
	// spoolPath, if set, keeps the urgent events not delivered at shutdown
	// when there is no journal.
	spoolPath string
	// journal, if set, keeps the events the dashboard cannot take yet.
	journal *journal
	// spilling: events taken from queue and being written to the journal.
	spilling int
	// offlineSince is when sends started failing; zero: the last succeeded.
	offlineSince time.Time
	// backlogAt: the next batch from the journal is not sent before.
	backlogAt time.Time
	// journalBusyUntil: no write to the journal before (it failed or was
	// full).
	journalBusyUntil time.Time
	journalLogAt     time.Time
	queue            []queuedEvent
	urgent           int // urgent events in queue
	bytes            int // estimated size of queue
	// attack and attackBytes: the attack events in queue, their size.
	attack      int
	attackBytes int
	sending     int // events taken from queue and not delivered yet
	stopped     bool
	// lastUrgent is when the last batch with an urgent event was taken.
	lastUrgent time.Time
	// dropped counts the events dropped (refused: of them, refused by the
	// server; system: of them, not attack events) since the last warning
	// event, droppedTotal since the start; aggregated the attack events
	// merged into others since the last warning event.
	dropped       int
	refused       int
	droppedSystem int
	aggregated    int
	firstDrop     time.Time
	droppedTotal  uint64
	mergedTotal   uint64
	dropLogAt     time.Time
	dropLogN      int
	mergeLogAt    time.Time
	mergeLogN     int

	// ctx ends when the sender stops: a send in progress is abandoned.
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	flush  chan flushWaiter
	stop   chan struct{}
	done   chan struct{}
	// spillWake wakes spillLoop, which closes spillDone as it ends.
	spillWake chan struct{}
	spillDone chan struct{}
}

func newEventSender(send func(context.Context, []EventRequest) error, clock eventClock) *eventSender {
	ctx, cancel := context.WithCancel(context.Background())
	return &eventSender{
		send:   send,
		clock:  clock,
		ctx:    ctx,
		cancel: cancel,
		wake:   make(chan struct{}, 1),
		flush:  make(chan flushWaiter),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),

		spillWake: make(chan struct{}, 1),
		spillDone: make(chan struct{}),
	}
}

// add queues events; urgent ones wake the sender.
func (s *eventSender) add(events []EventRequest) error {
	now := s.clock.Now()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return errEventsStopped
	}
	wake := false
	for _, e := range events {
		size := eventSize(e)
		a := attackEvent(e)
		if !s.makeRoom(now, size, a) {
			continue
		}
		u := urgentEvent(e)
		if u {
			s.urgent++
		}
		if a {
			s.attack++
			s.attackBytes += size
		}
		s.queue = append(s.queue, queuedEvent{ev: e, urgent: u, attack: a, size: size, at: now})
		s.bytes += size
		wake = wake || u || len(s.queue) == 1 || len(s.queue) >= eventBatchMax
	}
	// While the dashboard is unreachable spillLoop times the move of each
	// event to the journal.
	spill := s.journal != nil && (s.pressed() || !s.offlineSince.IsZero() || s.backlogged())
	s.mu.Unlock()
	if wake {
		s.poke()
	}
	if spill {
		s.pokeSpill()
	}
	return nil
}

func (s *eventSender) pokeSpill() {
	select {
	case s.spillWake <- struct{}{}:
	default:
	}
}

// pressed reports a queue half full: its oldest events go to the journal.
// Called with mu held.
func (s *eventSender) pressed() bool {
	return len(s.queue) >= eventQueueMax/2 || s.bytes >= eventQueueBytes/2
}

func (s *eventSender) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Which queued events a pass of drop may take.
var (
	attackNotUrgent = func(q queuedEvent) bool { return q.attack && !q.urgent }
	attackAny       = func(q queuedEvent) bool { return q.attack }
	systemNotUrgent = func(q queuedEvent) bool { return !q.attack && !q.urgent }
	anyEvent        = func(queuedEvent) bool { return true }
)

// makeRoom makes room for one more event of size, an attack event if
// attack, and reports whether it may be queued. When the attack events fill
// their quota, they are merged (aggregate), then the oldest dropped until
// eventDropChunk events and a tenth of the byte budget are free in it. When
// the queue is full, the oldest events are dropped until as much is free in
// it: attack events first (non-urgent ones first), then for an event that is
// not an attack the other non-urgent ones, then the others. An attack event
// never drops another kind: when only those fill the queue, it is dropped
// itself. Called with mu held.
func (s *eventSender) makeRoom(now time.Time, size int, attack bool) bool {
	merged := false
	if attack && (s.attack >= eventAttackMax || s.attackBytes+size > eventAttackBytes) {
		s.aggregate(now)
		merged = true
		s.drop(now, func(_, _, an, ab int) bool {
			return an <= eventAttackMax-eventDropChunk && ab+size <= eventAttackBytes-eventQueueBytes/10
		}, attackNotUrgent, attackAny)
	}
	if len(s.queue) < eventQueueMax && s.bytes+size <= eventQueueBytes {
		return true
	}
	roomy := func(n, b, _, _ int) bool {
		return n <= eventQueueMax-eventDropChunk && b+size <= eventQueueBytes-eventQueueBytes/10
	}
	if !attack {
		s.drop(now, roomy, attackNotUrgent, attackAny, systemNotUrgent, anyEvent)
		return true
	}
	if s.attack > 0 {
		// None to merge or drop: the event is dropped at once, without a
		// pass over the queue for each event of a flood.
		if !merged {
			s.aggregate(now)
		}
		s.drop(now, roomy, attackNotUrgent, attackAny)
	}
	if len(s.queue) < eventQueueMax && s.bytes+size <= eventQueueBytes {
		return true
	}
	s.noteDropped(now, 1, 0)
	return false
}

// drop drops the oldest queued events until roomy (given the events, bytes,
// attack events and their bytes that would remain) is true: those the first
// pass takes, then those of the next pass. Called with mu held.
func (s *eventSender) drop(now time.Time, roomy func(n, b, an, ab int) bool, passes ...func(queuedEvent) bool) {
	n, b, an, ab := len(s.queue), s.bytes, s.attack, s.attackBytes
	if roomy(n, b, an, ab) {
		return
	}
	drop := make([]bool, len(s.queue))
	for _, take := range passes {
		for i, q := range s.queue {
			if roomy(n, b, an, ab) {
				break
			}
			if drop[i] || !take(q) {
				continue
			}
			drop[i] = true
			n--
			b -= q.size
			if q.attack {
				an--
				ab -= q.size
			}
		}
	}
	kept := s.queue[:0]
	system := 0
	for i, q := range s.queue {
		switch {
		case !drop[i]:
			kept = append(kept, q)
			continue
		case q.urgent:
			s.urgent--
		}
		if !q.attack {
			system++
		}
	}
	clear(s.queue[len(kept):])
	dropped := len(s.queue) - len(kept)
	s.queue, s.bytes, s.attack, s.attackBytes = kept, b, an, ab
	s.droppedSystem += system
	s.noteDropped(now, dropped, 0)
}

// aggregate merges the queued attack events of one type, address, severity
// and urgency, queued within the same eventAggregateWindow: the group keeps
// the place of its oldest event and the newest event (its details are the
// most recent, such as a brute force's attempts), with aggregated_count, the
// events it stands for, and aggregated_since, the time of the oldest. Called
// with mu held.
func (s *eventSender) aggregate(now time.Time) {
	kept, merged, urgent, delta := mergeAttacks(s.queue)
	clear(s.queue[len(kept):])
	s.queue = kept
	s.bytes += delta
	s.attackBytes += delta
	s.attack -= merged
	s.urgent -= urgent
	if merged == 0 {
		return
	}
	s.noteMerged(now, merged)
	s.mergeLogN += merged
	if now.Sub(s.mergeLogAt) >= eventDropLogEvery {
		log.Printf("[api] attack events fill their share of the event queue: merged %d of one type and address", s.mergeLogN)
		s.mergeLogAt, s.mergeLogN = now, 0
	}
}

// noteMerged counts attack events merged into others. Called with mu held.
func (s *eventSender) noteMerged(now time.Time, n int) {
	if n == 0 {
		return
	}
	if s.dropped == 0 && s.aggregated == 0 {
		s.firstDrop = now
	}
	s.aggregated += n
	s.mergedTotal += uint64(n)
}

// mergeAttacks merges the attack events of q as aggregate describes, in
// place, and returns the events kept (a prefix of q), how many were merged,
// how many of those were urgent and the change in the events' size.
func mergeAttacks(q []queuedEvent) (kept []queuedEvent, merged, urgent, delta int) {
	type key struct {
		typ, ip, severity string
		urgent            bool
		window            int64
	}
	group := map[key]int{} // index in kept
	kept = q[:0]
	for _, e := range q {
		if !e.attack {
			kept = append(kept, e)
			continue
		}
		k := key{e.ev.Type, e.ev.SourceIP, e.ev.Severity, e.urgent, e.at.Truncate(eventAggregateWindow).Unix()}
		i, ok := group[k]
		if !ok {
			group[k] = len(kept)
			kept = append(kept, e)
			continue
		}
		g := &kept[i]
		ev := mergeEvents(g.ev, e.ev)
		size := eventSize(ev)
		delta += size - g.size - e.size
		if e.urgent {
			urgent++
		}
		g.ev, g.size = ev, size
		merged++
	}
	return kept, merged, urgent, delta
}

// mergeEvents returns newer standing for older too (see aggregate). The
// details of newer belong to the queue and are changed.
func mergeEvents(older, newer EventRequest) EventRequest {
	count := aggregatedCount(older) + aggregatedCount(newer)
	since := aggregatedSince(older)
	if t := aggregatedSince(newer); t != "" && (since == "" || earlier(t, since)) {
		since = t
	}
	if newer.Details == nil {
		newer.Details = map[string]string{}
	}
	newer.Details["aggregated_count"] = strconv.Itoa(count)
	if since != "" {
		newer.Details["aggregated_since"] = since
	}
	limitEvent(&newer)
	return newer
}

// aggregatedCount: the events e stands for.
func aggregatedCount(e EventRequest) int {
	if n, err := strconv.Atoi(e.Details["aggregated_count"]); err == nil && n > 1 {
		return n
	}
	return 1
}

// aggregatedSince: the time of the oldest event e stands for.
func aggregatedSince(e EventRequest) string {
	if t := e.Details["aggregated_since"]; t != "" {
		return t
	}
	return e.OccurredAt
}

// earlier reports whether the RFC 3339 time a is before b (false when one
// does not parse).
func earlier(a, b string) bool {
	ta, err1 := time.Parse(time.RFC3339, a)
	tb, err2 := time.Parse(time.RFC3339, b)
	return err1 == nil && err2 == nil && ta.Before(tb)
}

// noteDropped counts events lost, refused of them by the server. Called with
// mu held.
func (s *eventSender) noteDropped(now time.Time, n, refused int) {
	if n == 0 {
		return
	}
	if s.dropped == 0 && s.aggregated == 0 {
		s.firstDrop = now
	}
	s.dropped += n
	s.refused += refused
	s.droppedTotal += uint64(n)
	s.dropLogN += n
	if refused == 0 && now.Sub(s.dropLogAt) >= eventDropLogEvery {
		log.Printf("[api] event queue full (%d events, %d MB): dropped the %d oldest events", eventQueueMax, eventQueueBytes>>20, s.dropLogN)
		s.dropLogAt, s.dropLogN = now, 0
	}
}

func (s *eventSender) refusedOne(now time.Time) {
	s.mu.Lock()
	s.noteDropped(now, 1, 1)
	s.mu.Unlock()
}

// take returns the next batch when one is due (or force is set), otherwise
// nil and when the next one is due (zero: queue empty). While the journal
// holds events, only urgent ones are taken: the others go behind the
// journal's (spillTake), so they are delivered in order.
func (s *eventSender) take(now time.Time, force bool) ([]EventRequest, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dropped > 0 || s.aggregated > 0 {
		details := map[string]string{
			"dropped":     strconv.Itoa(s.dropped),
			"since":       s.firstDrop.UTC().Format(time.RFC3339),
			"queue_limit": strconv.Itoa(eventQueueMax),
		}
		if s.refused > 0 {
			details["refused"] = strconv.Itoa(s.refused)
		}
		if s.droppedSystem > 0 {
			details["dropped_system"] = strconv.Itoa(s.droppedSystem)
		}
		if s.aggregated > 0 {
			details["aggregated"] = strconv.Itoa(s.aggregated)
		}
		warn := EventRequest{
			Type:       "event_queue_overflow",
			Severity:   "warning",
			Details:    details,
			OccurredAt: s.firstDrop.UTC().Format(time.RFC3339),
		}
		size := eventSize(warn)
		s.queue = append(s.queue, queuedEvent{ev: warn, size: size, at: s.firstDrop})
		s.bytes += size
		s.dropped, s.refused, s.droppedSystem, s.aggregated = 0, 0, 0, 0
	}
	if len(s.queue) == 0 {
		s.queue = nil
		return nil, time.Time{}
	}
	if s.backlogged() {
		if s.urgent == 0 {
			return nil, time.Time{}
		}
		if due := s.lastUrgent.Add(eventUrgentGap); !force && now.Before(due) {
			return nil, due
		}
		qs := s.extract(func(q queuedEvent) bool { return q.urgent }, eventBatchMax)
		batch := make([]EventRequest, len(qs))
		for i, q := range qs {
			batch[i] = q.ev
		}
		s.lastUrgent = now
		s.sending = len(qs)
		return batch, time.Time{}
	}
	due := s.queue[0].at.Add(eventFlushEvery)
	if gap := s.lastUrgent.Add(eventUrgentGap); s.urgent > 0 && gap.Before(due) {
		due = gap
	}
	if !force && len(s.queue) < eventBatchMax && now.Before(due) {
		return nil, due
	}
	n := min(len(s.queue), eventBatchMax)
	batch := make([]EventRequest, n)
	for i, q := range s.queue[:n] {
		batch[i] = q.ev
		s.bytes -= q.size
		if q.urgent {
			s.urgent--
			s.lastUrgent = now
		}
		if q.attack {
			s.attack--
			s.attackBytes -= q.size
		}
	}
	m := copy(s.queue, s.queue[n:])
	clear(s.queue[m:])
	s.queue = s.queue[:m]
	s.sending = n
	return batch, time.Time{}
}

// backlogged reports a journal holding events. Called with mu held.
func (s *eventSender) backlogged() bool {
	return s.journal != nil && s.journal.nonEmpty.Load()
}

// extract removes from the queue, in order, the first max events pick
// accepts and returns them. Called with mu held.
func (s *eventSender) extract(pick func(queuedEvent) bool, max int) []queuedEvent {
	var out []queuedEvent
	kept := s.queue[:0]
	for _, q := range s.queue {
		if len(out) >= max || !pick(q) {
			kept = append(kept, q)
			continue
		}
		out = append(out, q)
		s.bytes -= q.size
		if q.urgent {
			s.urgent--
		}
		if q.attack {
			s.attack--
			s.attackBytes -= q.size
		}
	}
	clear(s.queue[len(kept):])
	s.queue = kept
	return out
}

func (s *eventSender) sent(n int) {
	s.mu.Lock()
	s.sending -= n
	s.mu.Unlock()
}

func (s *eventSender) depth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue) + s.sending + s.spilling
}

// urgentDue reports an urgent event queued that may be sent now.
func (s *eventSender) urgentDue(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.urgent > 0 && !now.Before(s.lastUrgent.Add(eventUrgentGap))
}

// setOffline records whether the last send failed (the dashboard is
// unreachable or refuses the agent) or succeeded.
func (s *eventSender) setOffline(now time.Time, offline bool) {
	s.mu.Lock()
	was := !s.offlineSince.IsZero()
	switch {
	case offline && !was:
		s.offlineSince = now
	case !offline:
		s.offlineSince = time.Time{}
	}
	spill := offline && !was && s.journal != nil
	s.mu.Unlock()
	if spill {
		s.pokeSpill()
	}
}

// backlog returns the next batch of the journal when one may be sent (see
// eventBacklogGap), otherwise nil and when it may (zero: none).
func (s *eventSender) backlog(now time.Time) ([]EventRequest, journalPos, time.Time) {
	s.mu.Lock()
	j, at := s.journal, s.backlogAt
	s.mu.Unlock()
	if j == nil || j.empty() {
		return nil, journalPos{}, time.Time{}
	}
	if now.Before(at) {
		return nil, journalPos{}, at
	}
	qs, pos, err := j.peek(eventBatchMax)
	if err != nil {
		log.Printf("[api] event journal not readable, next try in %s: %v", eventJournalRetry, err)
		at = now.Add(eventJournalRetry)
		s.mu.Lock()
		s.backlogAt = at
		s.mu.Unlock()
		return nil, journalPos{}, at
	}
	if len(qs) == 0 {
		return nil, journalPos{}, time.Time{}
	}
	batch := make([]EventRequest, len(qs))
	for i, q := range qs {
		batch[i] = q.ev
	}
	return batch, pos, time.Time{}
}

// spillLoop moves queued events to the journal (see events.go) until the
// sender stops.
func (s *eventSender) spillLoop() {
	defer close(s.spillDone)
	for {
		batch, j, next := s.spillTake(s.clock.Now())
		if batch != nil {
			s.spillWrite(j, batch)
			continue
		}
		var due <-chan time.Time
		if !next.IsZero() {
			due = s.clock.At(next)
		}
		select {
		case <-s.spillWake:
		case <-due:
		case <-s.stop:
			return
		}
	}
}

// spillTake takes from the queue the events due for the journal, at most
// eventDropChunk, in order, otherwise returns nil and when to look again
// (zero: when woken). They are, once the dashboard has been unreachable for
// eventSpillOffline, every event queued eventSpillAge ago; while the journal
// holds events, the others than urgent queued eventUrgentGap ago (written a
// few at a time); and when the queue is half full, the oldest down to a
// quarter.
func (s *eventSender) spillTake(now time.Time) ([]queuedEvent, *journal, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.journal == nil || s.stopped {
		return nil, nil, time.Time{}
	}
	if now.Before(s.journalBusyUntil) {
		return nil, nil, s.journalBusyUntil
	}
	var next time.Time
	later := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	offline := false
	switch {
	case s.offlineSince.IsZero():
	case now.Sub(s.offlineSince) < eventSpillOffline:
		later(s.offlineSince.Add(eventSpillOffline))
	default:
		offline = true
	}
	backlog := s.backlogged()
	// pressed: the oldest events to move so a quarter of the queue is left.
	pressed := 0
	if s.pressed() {
		left, b := len(s.queue), s.bytes
		for _, q := range s.queue {
			if left <= eventQueueMax/4 && b <= eventQueueBytes/4 {
				break
			}
			left--
			b -= q.size
			pressed++
		}
	}
	i := 0
	batch := s.extract(func(q queuedEvent) bool {
		i++
		switch {
		case i <= pressed:
			return true
		case offline && !q.at.After(now.Add(-eventSpillAge)):
			return true
		case backlog && !q.urgent && !q.at.After(now.Add(-eventUrgentGap)):
			return true
		case offline:
			later(q.at.Add(eventSpillAge))
		case backlog && !q.urgent:
			later(q.at.Add(eventUrgentGap))
		}
		return false
	}, eventDropChunk)
	if len(batch) == 0 {
		return nil, nil, next
	}
	s.spilling += len(batch)
	return batch, s.journal, time.Time{}
}

// spillWrite writes batch to the journal; what it cannot take goes back to
// the head of the queue.
func (s *eventSender) spillWrite(j *journal, batch []queuedEvent) {
	rest, merged, dropped, err := j.append(batch)
	// run sends the journal: it may be idle.
	defer s.poke()
	now := s.clock.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spilling -= len(batch)
	s.noteMerged(now, merged)
	s.noteDropped(now, dropped, 0)
	if err == nil && len(rest) == 0 {
		return
	}
	s.journalBusyUntil = now.Add(eventJournalRetry)
	if now.Sub(s.journalLogAt) >= eventDropLogEvery {
		if err != nil {
			log.Printf("[api] event journal not writable, events kept in memory: %v", err)
		} else {
			log.Printf("[api] event journal full of events that are not attacks: %d kept in memory", len(rest))
		}
		s.journalLogAt = now
	}
	for _, q := range rest {
		s.bytes += q.size
		if q.urgent {
			s.urgent++
		}
		if q.attack {
			s.attack++
			s.attackBytes += q.size
		}
	}
	s.queue = append(rest[:len(rest):len(rest)], s.queue...)
	s.drop(now, func(n, b, _, _ int) bool {
		return n <= eventQueueMax && b <= eventQueueBytes
	}, attackNotUrgent, attackAny, systemNotUrgent, anyEvent)
}

// run delivers the queue until stop is closed.
func (s *eventSender) run() {
	defer close(s.done)
	go s.spillLoop()
	var (
		pending []EventRequest // taken from the queue, not delivered yet
		// fromJournal: pending was read from the journal, at jpos.
		fromJournal bool
		jpos        journalPos
		// backlogTurn: the next batch is the journal's, unless an urgent
		// event waits.
		backlogTurn bool
		// parts are the sizes of the parts of pending still to send: one
		// normally, halves after a refusal.
		parts []int
		fails int // failures of the current part in a row
		// someDelivered: a part of pending was delivered.
		someDelivered bool
		backoff       time.Duration
		retry         <-chan time.Time
		waiters       []flushWaiter // Flush callers
	)
	release := func(err error) {
		for _, w := range waiters {
			w.ch <- err
		}
		waiters = nil
	}
	// sent: n events of pending are done with.
	sent := func(n int) {
		if !fromJournal {
			s.sent(n)
		}
		pending, parts, fails = pending[n:], parts[1:], 0
		if len(parts) == 0 {
			if fromJournal {
				s.mu.Lock()
				j := s.journal
				s.backlogAt = s.clock.Now().Add(eventBacklogGap)
				s.mu.Unlock()
				if err := j.commit(jpos); err != nil {
					log.Printf("[api] event journal cursor not saved (the batch may be sent again): %v", err)
				}
			}
			pending, fromJournal = nil, false
		}
	}
	stop := func() {
		<-s.spillDone
		if fromJournal {
			pending = nil // still in the journal
		}
		s.spool(pending)
		release(errEventsStopped)
	}
	for {
		// Flush callers that gave up stop the fast shutdown retries.
		live := waiters[:0]
		for _, w := range waiters {
			if err := w.ctx.Err(); err != nil {
				w.ch <- err
				continue
			}
			live = append(live, w)
		}
		waiters = live

		var due <-chan time.Time
		if retry == nil {
			if pending == nil {
				now := s.clock.Now()
				force := len(waiters) > 0
				var at, bat time.Time
				if !force && backlogTurn && !s.urgentDue(now) {
					pending, jpos, bat = s.backlog(now)
					fromJournal = pending != nil
				}
				if pending == nil {
					pending, at = s.take(now, force)
					backlogTurn = pending != nil
				}
				if pending == nil && !force && bat.IsZero() {
					// A Flush does not wait for the journal: it is kept
					// across restarts.
					pending, jpos, bat = s.backlog(now)
					fromJournal = pending != nil
				}
				if !bat.IsZero() && (at.IsZero() || bat.Before(at)) {
					at = bat
				}
				if pending != nil {
					parts, fails, someDelivered = []int{len(pending)}, 0, false
				} else if !at.IsZero() {
					due = s.clock.At(at)
				}
			}
			if pending != nil {
				n := parts[0]
				err := s.send(s.ctx, pending[:n])
				if err != nil && s.ctx.Err() != nil {
					// Stopping: what was not delivered is kept in the spool.
					stop()
					return
				}
				var se *statusError
				isStatus := errors.As(err, &se)
				delivered := err == nil
				refused := isStatus && se.permanent()
				// A server error is blamed on an event only when it persists
				// and another part of the batch was delivered meanwhile.
				poisoned := isStatus && se.serverFault() && fails+1 >= eventPoisonTries
				switch {
				case delivered:
					backoff = 0
					someDelivered = true
					s.setOffline(s.clock.Now(), false)
				case (refused || poisoned) && n > 1:
					log.Printf("[api] %d events not accepted (%v): sending them in halves", n, err)
					parts = append([]int{n / 2, n - n/2}, parts[1:]...)
					fails = 0
					retry = s.clock.At(s.clock.Now().Add(eventSplitGap))
				case refused || poisoned && someDelivered:
					if pending[0].Type == "event_queue_overflow" {
						// Not counted: that would queue a new warning.
						log.Printf("[api] overflow warning not accepted, dropped: %v", err)
					} else {
						log.Printf("[api] event %s not accepted, dropped: %v", pending[0].Type, err)
						s.refusedOne(s.clock.Now())
					}
					sent(n)
					retry = s.clock.At(s.clock.Now().Add(eventSplitGap))
				default:
					fails++
					s.setOffline(s.clock.Now(), true)
					backoff = min(max(2*backoff, eventRetryMin), eventRetryMax)
					wait := backoff
					if isStatus && se.retryAfter > wait {
						// A refusal (401, 403) waits for the shared backoff,
						// up to 30 minutes; a 429 or 503 at most 5.
						limit := eventRetryAfterMax
						if refusal.Refusal(se.code) {
							limit = refusal.Max
						}
						wait = min(se.retryAfter, limit)
					}
					if len(waiters) > 0 {
						if se.isHeld() {
							// Nothing can be sent before the refusal
							// backoff ends: the flush gives up now (urgent
							// events are spooled at shutdown).
							release(err)
						} else {
							wait = eventFlushRetry
						}
					}
					if !se.isHeld() {
						log.Printf("[api] event delivery failed (%d events), retrying in %s: %v", n, wait, err)
					}
					retry = s.clock.At(s.clock.Now().Add(wait))
				}
				if delivered {
					sent(n)
					continue
				}
			} else if len(waiters) > 0 {
				release(nil)
				continue
			}
		}
		select {
		case <-s.wake:
		case <-due:
		case <-retry:
			retry = nil
		case w := <-s.flush:
			waiters = append(waiters, w)
			retry = nil
		case <-s.stop:
			stop()
			return
		}
	}
}

// Flush sends every queued event now and waits until they are delivered or
// ctx ends; failed sends are retried every eventFlushRetry meanwhile.
func (s *eventSender) Flush(ctx context.Context) error {
	w := flushWaiter{ctx: ctx, ch: make(chan error, 1)}
	select {
	case s.flush <- w:
	case <-s.done:
		return errEventsStopped
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-w.ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes the queue (within ctx), then stops the sender: the urgent
// events still not delivered are written to the spool. Events reported
// afterwards are refused.
func (s *eventSender) Close(ctx context.Context) error {
	err := s.Flush(ctx)
	s.mu.Lock()
	already := s.stopped
	s.stopped = true
	s.mu.Unlock()
	if !already {
		close(s.stop)
		s.cancel()
	}
	<-s.done
	return err
}

// spool keeps the events of pending and of the queue for the next start:
// all of them in the journal, if there is one (and it takes them), else the
// urgent ones in spoolPath (0600, replaced atomically), at most
// eventQueueMax (spoolLimit). Called by run as it stops.
func (s *eventSender) spool(pending []EventRequest) {
	now := s.clock.Now()
	s.mu.Lock()
	all := make([]queuedEvent, 0, len(pending)+len(s.queue))
	for _, e := range pending {
		all = append(all, queuedEvent{ev: e, urgent: urgentEvent(e), attack: attackEvent(e), size: eventSize(e), at: now})
	}
	all = append(all, s.queue...)
	path, j := s.spoolPath, s.journal
	s.mu.Unlock()
	if j != nil {
		defer j.close()
		if len(all) == 0 {
			return
		}
		rest, _, dropped, err := j.append(all)
		if err == nil && len(rest) == 0 {
			if s.standalone != nil && s.standalone() {
				log.Printf("[api] %d events kept in %s (standalone: no dashboard to send them to)", len(all)-dropped, j.dir)
			} else {
				log.Printf("[api] %d events not delivered: kept in %s, sent when the dashboard takes them", len(all)-dropped, j.dir)
			}
			return
		}
		log.Printf("[api] event journal did not take %d events (%v): the urgent ones go to %s", len(rest), err, path)
		all = rest
	}
	var keep []EventRequest
	for _, q := range all {
		if q.urgent {
			keep = append(keep, q.ev)
		}
	}
	if len(keep) == 0 || path == "" {
		return
	}
	keep = spoolLimit(keep)
	if err := writeSpool(path, keep); err != nil {
		log.Printf("[api] %d urgent events not delivered and not saved: %v", len(keep), err)
		return
	}
	log.Printf("[api] %d urgent events not delivered: saved to %s, sent at the next start", len(keep), path)
}

// spoolLimit keeps at most eventQueueMax of events, in order: the oldest
// attack events are dropped first, then the oldest others.
func spoolLimit(events []EventRequest) []EventRequest {
	over := len(events) - eventQueueMax
	if over <= 0 {
		return events
	}
	attacks := 0
	for _, e := range events {
		if attackEvent(e) {
			attacks++
		}
	}
	dropAttacks := min(over, attacks)
	dropOthers := over - dropAttacks
	kept := make([]EventRequest, 0, eventQueueMax)
	for _, e := range events {
		switch {
		case attackEvent(e) && dropAttacks > 0:
			dropAttacks--
		case !attackEvent(e) && dropOthers > 0:
			dropOthers--
		default:
			kept = append(kept, e)
		}
	}
	return kept
}

func writeSpool(path string, events []EventRequest) error {
	data, err := json.Marshal(events)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// readSpool returns the events saved at the last shutdown and removes the
// file, so they are queued once.
func readSpool(path string) ([]EventRequest, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer os.Remove(path)
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, eventSpoolMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > eventSpoolMaxBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", path, eventSpoolMaxBytes>>20)
	}
	var events []EventRequest
	if err := json.Unmarshal(data, &events); err != nil {
		return nil, err
	}
	if len(events) > eventQueueMax {
		events = events[len(events)-eventQueueMax:]
	}
	for i := range events {
		limitEvent(&events[i])
	}
	return events, nil
}

// limitEvent bounds the size of an event's details: values are cut to
// eventDetailMax bytes (uri and user_agent to eventDetailShortMax), keys to
// eventDetailKeyMax (as the other fields), and at most eventDetailKeys keys are kept (the first in
// sort order). The details map must belong to the event (copied).
func limitEvent(e *EventRequest) {
	e.Type = truncateUTF8(e.Type, eventDetailKeyMax)
	e.Severity = truncateUTF8(e.Severity, eventDetailKeyMax)
	e.SourceIP = truncateUTF8(e.SourceIP, eventDetailKeyMax)
	e.Protocol = truncateUTF8(e.Protocol, eventDetailKeyMax)
	e.OccurredAt = truncateUTF8(e.OccurredAt, eventDetailKeyMax)
	if len(e.Details) == 0 {
		return
	}
	keys := make([]string, 0, len(e.Details))
	for k := range e.Details {
		keys = append(keys, k)
	}
	if len(keys) > eventDetailKeys {
		sort.Strings(keys)
		for _, k := range keys[eventDetailKeys:] {
			delete(e.Details, k)
		}
		keys = keys[:eventDetailKeys]
	}
	for _, k := range keys {
		v := e.Details[k]
		limit := eventDetailMax
		if k == "uri" || k == "user_agent" {
			limit = eventDetailShortMax
		}
		short := truncateUTF8(k, eventDetailKeyMax)
		if short != k {
			delete(e.Details, k)
		}
		e.Details[short] = truncateUTF8(v, limit)
	}
}

// truncateUTF8 cuts s to at most n bytes, not inside a UTF-8 sequence.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// eventSize estimates the memory an event holds.
func eventSize(e EventRequest) int {
	n := 128 + len(e.Type) + len(e.Severity) + len(e.SourceIP) + len(e.Protocol) + len(e.OccurredAt)
	for k, v := range e.Details {
		n += 32 + len(k) + len(v)
	}
	return n
}

// urgentEvent reports the events sent without waiting for the next batch:
// critical ones, and whatever their severity, brute force and ban
// detections, malware detections and quarantine results, web attacks of
// high severity, the results of firewall changes, virtual patches and
// restores, everything that failed or was rolled back, and agent updates.
func urgentEvent(e EventRequest) bool {
	t := e.Type
	switch {
	case e.Severity == "critical",
		strings.Contains(t, "brute"),
		strings.Contains(t, "ban"),
		strings.HasSuffix(t, "_failed"),
		strings.HasSuffix(t, "_rolled_back"),
		strings.HasPrefix(t, "quarantine_"),
		strings.HasPrefix(t, "firewall_"),
		strings.HasPrefix(t, "virtual_patch_"),
		strings.HasPrefix(t, "trust_token_"),
		strings.HasPrefix(t, "update_"),
		strings.HasSuffix(t, "_after_update"):
		return true
	case strings.HasPrefix(t, "malware_"):
		return t != "malware_scan_started" && t != "malware_scan_progress"
	case e.Severity == "high" && e.SourceIP != "":
		// Web attacks: reported by ModSecurity or the access log watcher.
		return e.Details["source"] == "modsecurity" || e.Details["domain"] != "" || e.Details["uri"] != ""
	}
	return false
}

// attackEvent reports the events an address outside causes, which an
// attacker can make as many of as they like: those with a source address,
// except the agent's own results and system events (integrityEvent). They
// share eventAttackMax of the queue.
func attackEvent(e EventRequest) bool {
	return e.SourceIP != "" && !integrityEvent(e)
}

// integrityEvent reports the events about the host and the agent
// themselves, never merged nor dropped to make room for attack events:
// malware and quarantine, file integrity, agent updates and recoveries,
// protection state, successful logins, and the results of the actions the
// dashboard asked for (firewall, virtual patches, hardening, package
// updates).
func integrityEvent(e EventRequest) bool {
	t := e.Type
	switch {
	case strings.HasPrefix(t, "malware_"),
		strings.HasPrefix(t, "quarantine_"),
		strings.HasPrefix(t, "update_"),
		strings.HasSuffix(t, "_after_update"),
		strings.HasPrefix(t, "yara_"),
		strings.HasPrefix(t, "protection_"),
		strings.HasPrefix(t, "firewall_"),
		strings.HasPrefix(t, "virtual_patch_"),
		strings.HasPrefix(t, "hardening_"),
		strings.HasPrefix(t, "package_update_"),
		strings.HasPrefix(t, "trust_token_"),
		strings.HasPrefix(t, "agent_"):
		return true
	}
	switch t {
	case "integrity_change", "binary_recovered", "rootkit", "crypto_miner",
		"event_queue_overflow", "ban_capacity_reached", "db_exposed",
		// Successful logins: each one matters (who, from where).
		"ssh_session", "system_audit", "admin_login":
		return true
	}
	return false
}

// statusError is an HTTP error reply.
type statusError struct {
	code int
	body string
	// retryAfter is the wait a 429 or 503 reply asked for, or the backoff
	// after a refusal (401, 403); zero: none.
	retryAfter time.Duration
	// held: not sent at all, the dashboard refused the agent earlier and
	// the backoff is still running (code is that refusal's).
	held bool
	// standalone: not sent, the agent has no dashboard (SetStandalone).
	standalone bool
}

// IsHeld reports whether err is a request held back because the dashboard
// refused the agent and the backoff is still running: nothing was sent, and
// the refusal was already logged once.
func IsHeld(err error) bool {
	var se *statusError
	return errors.As(err, &se) && se.held
}

// IsNotFound reports a 404 reply (an endpoint an older dashboard lacks).
func IsNotFound(err error) bool {
	var se *statusError
	return errors.As(err, &se) && !se.held && se.code == http.StatusNotFound
}

func newStatusError(resp *http.Response) *statusError {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	e := &statusError{code: resp.StatusCode, body: string(b)}
	if v := strings.TrimSpace(resp.Header.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
			e.retryAfter = time.Duration(secs) * time.Second
		} else if t, err := http.ParseTime(v); err == nil {
			e.retryAfter = max(time.Until(t), 0)
		}
	}
	return e
}

func (e *statusError) isHeld() bool { return e != nil && e.held }

func (e *statusError) Error() string {
	if e.standalone {
		return ErrStandalone.Error()
	}
	if e.held {
		return "not sent: the dashboard refused the agent (" + strconv.Itoa(e.code) + "), next try in " + e.retryAfter.Round(time.Second).String()
	}
	return "server returned " + strconv.Itoa(e.code) + ": " + e.body
}

// permanent reports a refusal of the events themselves, which sending them
// again would not change. Other errors (401 after a token change, 403 from a
// proxy, 404 during a deploy...) are retried.
func (e *statusError) permanent() bool {
	switch e.code {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// serverFault reports an error of the server itself, which one event may
// cause; not a proxy that cannot reach it (502, 503, 504: a dashboard that
// is down or moving).
func (e *statusError) serverFault() bool {
	switch e.code {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return false
	}
	return e.code >= 500
}
