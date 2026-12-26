package api

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The event journal keeps on disk the events the dashboard could not take
// yet, so an outage of days or weeks, or a restart meanwhile, loses none of
// them (see events.go for when events go there).
//
// It is a directory (0700) of segment files (0600) seg-<n>.log, appended in
// order, and a cursor file: the segment and offset of the first event not
// delivered. A record is one line: the CRC-32 of its JSON in 8 hex digits, a
// space, the JSON ({"q": when it was queued, unix seconds; "e": the event})
// and a newline. A segment is never appended to after a restart, so a record
// a crash cut short is the last of its segment; it, and any record whose CRC
// does not match, is skipped. The cursor moves once a batch is delivered: a
// crash in between sends that batch again.
//
// The journal holds at most maxBytes, and never more than journalFreeShare
// percent of the space free on its filesystem (counting its own). When an
// append does not fit, compact makes room as the memory queue does: attack
// events are merged first (aggregate), then the oldest dropped, non-urgent
// ones first, until a tenth of the limit is free. Before attack events are
// dropped, the events of one type that is not an attack holding more than
// journalTypeShare percent of the limit (a flood of malware_realtime, say)
// lose their oldest down to that share, so one such type cannot push every
// attack event out. Within their share the other events are never dropped
// for room: when only they fill the journal, the append takes what fits and
// the rest stays in memory.
const (
	eventJournalDir      = "event-journal"
	eventJournalMaxBytes = 256 << 20
	journalFreeShare     = 5 // percent
	// journalTypeShare: the most of the limit one type of event that is
	// not an attack may keep when the journal is full (percent).
	journalTypeShare = 25
	journalSegMin    = 16 << 10
	journalSegMax    = 4 << 20
	// journalRecordMax bounds one record; limitEvent keeps events far below.
	journalRecordMax = 1 << 20
	journalCursor    = "cursor"
)

var errJournalPath = errors.New("not a directory")

type journalSeg struct {
	seq  uint64
	size int64 // bytes in the file
	// records: the records not delivered yet (after the cursor in the head).
	records int
	// merged: aggregated by compact, nothing left to merge in it;
	// noAttack: no attack event left in it to drop.
	merged, noAttack bool
}

// journalPos is where a batch read by peek ends, for commit.
type journalPos struct {
	gen uint64
	seq uint64
	off int64
	n   int
}

type journal struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	segs     []*journalSeg // oldest first; the cursor is in segs[0]
	off      int64         // the cursor's offset in segs[0]
	active   *os.File      // the last segment while it is appended to
	nextSeq  uint64
	bytes    int64
	records  int
	// gen changes when compact rewrites a segment: a batch read before is
	// not committed (it is sent again).
	gen    uint64
	oldest time.Time // queued time of the first record; zero: unknown
	// nonEmpty mirrors records > 0, for readers that must not wait for mu
	// (the sender, which holds its own lock).
	nonEmpty atomic.Bool
	// free returns the bytes available on dir's filesystem (replaced in
	// tests).
	free func(dir string) (int64, error)
}

// openJournal opens (or creates) the journal in dir and counts the records
// a previous run left there.
func openJournal(dir string, maxBytes int64) (*journal, error) {
	fi, err := os.Lstat(dir)
	switch {
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	case !fi.IsDir():
		return nil, fmt.Errorf("%s: %w", dir, errJournalPath)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	j := &journal{dir: dir, maxBytes: maxBytes, free: freeBytes}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			// A temporary file a crash left.
			os.Remove(filepath.Join(dir, name))
			continue
		}
		seq, ok := segSeq(name)
		if !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		j.segs = append(j.segs, &journalSeg{seq: seq, size: info.Size()})
	}
	sort.Slice(j.segs, func(a, b int) bool { return j.segs[a].seq < j.segs[b].seq })
	cseq, coff := j.readCursor()
	for len(j.segs) > 0 && j.segs[0].seq < cseq {
		os.Remove(j.segPath(j.segs[0].seq))
		j.segs = j.segs[1:]
	}
	if len(j.segs) > 0 && j.segs[0].seq == cseq && coff <= j.segs[0].size {
		j.off = coff
	}
	for i, seg := range j.segs {
		off := int64(0)
		if i == 0 {
			off = j.off
		}
		_ = readRecords(j.segPath(seg.seq), off, func(queuedEvent, int64) bool {
			seg.records++
			return true
		})
		j.bytes += seg.size
		j.records += seg.records
		j.nextSeq = seg.seq + 1
	}
	if j.records == 0 {
		j.reset()
	}
	j.mark()
	return j, nil
}

// mark updates nonEmpty. Called with mu held, after every change.
func (j *journal) mark() {
	j.nonEmpty.Store(j.records > 0)
}

func segSeq(name string) (uint64, bool) {
	s, ok := strings.CutPrefix(name, "seg-")
	if !ok {
		return 0, false
	}
	s, ok = strings.CutSuffix(s, ".log")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

func (j *journal) segPath(seq uint64) string {
	return filepath.Join(j.dir, fmt.Sprintf("seg-%016d.log", seq))
}

func (j *journal) readCursor() (uint64, int64) {
	data, err := readRegular(filepath.Join(j.dir, journalCursor), 4096)
	if err != nil {
		return 0, 0
	}
	var c struct {
		Seg uint64 `json:"seg"`
		Off int64  `json:"off"`
	}
	if json.Unmarshal(data, &c) != nil || c.Off < 0 {
		return 0, 0
	}
	return c.Seg, c.Off
}

func (j *journal) writeCursor() error {
	if len(j.segs) == 0 {
		err := os.Remove(filepath.Join(j.dir, journalCursor))
		if os.IsNotExist(err) {
			err = nil
		}
		return err
	}
	data, _ := json.Marshal(map[string]any{"seg": j.segs[0].seq, "off": j.off})
	return writeFileAtomic(filepath.Join(j.dir, journalCursor), data)
}

// reset removes every segment: nothing is left to deliver.
func (j *journal) reset() {
	j.closeActive()
	for _, seg := range j.segs {
		os.Remove(j.segPath(seg.seq))
	}
	j.segs, j.off, j.bytes, j.records, j.oldest = nil, 0, 0, 0, time.Time{}
	_ = j.writeCursor()
}

func (j *journal) closeActive() {
	if j.active != nil {
		j.active.Close()
		j.active = nil
	}
}

// close closes the segment appended to.
func (j *journal) close() {
	j.mu.Lock()
	j.closeActive()
	j.mu.Unlock()
}

// limit is the most the journal may hold now (see journalFreeShare).
func (j *journal) limit() int64 {
	lim := j.maxBytes
	if avail, err := j.free(j.dir); err == nil {
		lim = min(lim, (avail+j.bytes)*journalFreeShare/100)
	}
	return lim
}

func (j *journal) segMax(limit int64) int64 {
	return min(max(limit/16, journalSegMin), journalSegMax)
}

// journalStats is what status and the heartbeat report.
type journalStats struct {
	records int
	bytes   int64
	limit   int64
	oldest  time.Time
}

func (j *journal) stats() journalStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.records > 0 && j.oldest.IsZero() && len(j.segs) > 0 {
		for i, seg := range j.segs {
			off := int64(0)
			if i == 0 {
				off = j.off
			}
			_ = readRecords(j.segPath(seg.seq), off, func(q queuedEvent, _ int64) bool {
				j.oldest = q.at
				return false
			})
			if !j.oldest.IsZero() {
				break
			}
		}
	}
	return journalStats{records: j.records, bytes: j.bytes, limit: j.limit(), oldest: j.oldest}
}

func (j *journal) empty() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.records == 0
}

// append writes qs at the end of the journal, compacting it first if they do
// not fit. It returns the events it could not write, in order (only events
// that are not attacks when the journal is full: attack events that do not
// fit are dropped and counted), and the attack events merged and dropped.
func (j *journal) append(qs []queuedEvent) (rest []queuedEvent, merged, dropped int, err error) {
	if len(qs) == 0 {
		return nil, 0, 0, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	defer j.mark()
	lines := make([][]byte, len(qs))
	need := int64(0)
	for i, q := range qs {
		if lines[i], err = encodeRecord(q); err != nil {
			return qs, 0, 0, err
		}
		need += int64(len(lines[i]))
	}
	limit := j.limit()
	if j.bytes+need > limit {
		incoming := slices.ContainsFunc(qs, func(q queuedEvent) bool { return q.attack })
		merged, dropped = j.compact(limit-limit/10-need, limit, incoming)
	}
	if j.bytes+need > limit {
		// Still full: the attack events of qs are dropped, then the others
		// are written as far as they fit.
		kq, kl := qs[:0:0], lines[:0:0]
		need = 0
		for i, q := range qs {
			if q.attack {
				dropped++
				continue
			}
			kq, kl = append(kq, q), append(kl, lines[i])
			need += int64(len(lines[i]))
		}
		n := 0
		for room := limit - j.bytes; n < len(kl) && int64(len(kl[n])) <= room; n++ {
			room -= int64(len(kl[n]))
		}
		qs, lines, rest = kq[:n], kl[:n], kq[n:]
	}
	if len(qs) == 0 {
		return rest, merged, dropped, nil
	}
	if err := j.write(qs, lines, limit); err != nil {
		return append(qs, rest...), merged, dropped, err
	}
	return rest, merged, dropped, nil
}

// write appends lines (the records of qs) to the active segment, starting a
// new one when it is full, and syncs them.
func (j *journal) write(qs []queuedEvent, lines [][]byte, limit int64) error {
	if j.active != nil && j.segs[len(j.segs)-1].size >= j.segMax(limit) {
		j.closeActive()
	}
	if j.active == nil {
		seq := j.nextSeq
		f, err := os.OpenFile(j.segPath(seq), os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		syncDir(j.dir)
		j.active = f
		j.nextSeq++
		j.segs = append(j.segs, &journalSeg{seq: seq})
		if len(j.segs) == 1 {
			j.off = 0
			if err := j.writeCursor(); err != nil {
				return err
			}
		}
	}
	seg := j.segs[len(j.segs)-1]
	size := 0
	for _, l := range lines {
		size += len(l)
	}
	buf := make([]byte, 0, size)
	for _, l := range lines {
		buf = append(buf, l...)
	}
	_, err := j.active.Write(buf)
	if err == nil {
		err = j.active.Sync()
	}
	if err != nil {
		// No half record is left behind (it would be skipped anyway), and
		// the next append starts a new segment.
		_ = j.active.Truncate(seg.size)
		j.closeActive()
		return err
	}
	if j.records == 0 {
		j.oldest = qs[0].at
	}
	seg.size += int64(len(buf))
	seg.records += len(qs)
	seg.merged, seg.noAttack = false, false
	j.bytes += int64(len(buf))
	j.records += len(qs)
	return nil
}

// peek returns the oldest events not delivered, at most n, from one segment,
// and where they end, for commit. Segments left with nothing to deliver are
// removed.
func (j *journal) peek(n int) ([]queuedEvent, journalPos, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	defer j.mark()
	for len(j.segs) > 0 {
		seg := j.segs[0]
		var out []queuedEvent
		end := j.off
		err := readRecords(j.segPath(seg.seq), j.off, func(q queuedEvent, next int64) bool {
			out = append(out, q)
			end = next
			return len(out) < n
		})
		if err != nil && !os.IsNotExist(err) {
			return nil, journalPos{}, err
		}
		if len(out) > 0 {
			return out, journalPos{gen: j.gen, seq: seg.seq, off: end, n: len(out)}, nil
		}
		j.dropHead()
	}
	// Nothing left (a count that drifted, a segment damaged since it was
	// counted, is corrected here).
	j.reset()
	return nil, journalPos{}, nil
}

// dropHead removes the first segment.
func (j *journal) dropHead() {
	seg := j.segs[0]
	if len(j.segs) == 1 {
		j.closeActive()
	}
	os.Remove(j.segPath(seg.seq))
	j.bytes -= seg.size
	j.records -= seg.records
	j.segs = j.segs[1:]
	j.off = 0
	j.oldest = time.Time{}
	_ = j.writeCursor()
}

// commit records that the batch peek returned at p was delivered. A batch
// read before a compaction is not committed: it is sent again.
func (j *journal) commit(p journalPos) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	defer j.mark()
	if p.gen != j.gen || len(j.segs) == 0 || j.segs[0].seq != p.seq {
		return nil
	}
	seg := j.segs[0]
	j.off = p.off
	seg.records = max(seg.records-p.n, 0)
	j.records = max(j.records-p.n, 0)
	j.oldest = time.Time{}
	if j.records == 0 {
		j.reset()
		return nil
	}
	return j.writeCursor()
}

// compact merges, then drops, attack events from the oldest segments until
// the journal holds at most target bytes, and returns how many it merged and
// dropped. Before dropping attack events, when there are attack events to
// keep (in the journal or incoming: being appended), a type that is not an
// attack over its share loses its oldest (capTypes). The segment appended to
// is closed first.
func (j *journal) compact(target, limit int64, incoming bool) (merged, dropped int) {
	j.closeActive()
	target = max(target, 0)
	load := func(i int) []queuedEvent {
		off := int64(0)
		if i == 0 {
			off = j.off
		}
		var qs []queuedEvent
		_ = readRecords(j.segPath(j.segs[i].seq), off, func(q queuedEvent, _ int64) bool {
			qs = append(qs, q)
			return true
		})
		return qs
	}
	for i := 0; i < len(j.segs) && j.bytes > target; i++ {
		if j.segs[i].merged {
			continue
		}
		qs := load(i)
		kept, m, _, _ := mergeAttacks(qs)
		if m > 0 && j.rewrite(i, kept) == nil {
			merged += m
		}
		j.segs[i].merged = true
	}
	if j.bytes > target {
		dropped += j.capTypes(target, limit, incoming, load)
	}
	capped := dropped
	for _, take := range []func(queuedEvent) bool{attackNotUrgent, attackAny} {
		for i := 0; i < len(j.segs) && j.bytes > target; i++ {
			if j.segs[i].noAttack {
				continue
			}
			qs := load(i)
			over := j.bytes - target
			kept := qs[:0:0]
			n, attacks := 0, 0
			for _, q := range qs {
				if over > 0 && take(q) {
					if line, err := encodeRecord(q); err == nil {
						over -= int64(len(line))
					}
					n++
					continue
				}
				if q.attack {
					attacks++
				}
				kept = append(kept, q)
			}
			if n > 0 {
				if j.rewrite(i, kept) != nil {
					continue
				}
				dropped += n
			}
			j.segs[i].noAttack = attacks == 0
		}
	}
	if merged > 0 || dropped > capped {
		log.Printf("[api] event journal full (%d MB): merged %d and dropped %d attack events", limit>>20, merged, dropped-capped)
	}
	return merged, dropped
}

// capTypes drops the oldest events of each type that is not an attack and
// holds more than journalTypeShare percent of limit, down to that share or
// until the journal holds target bytes, and returns how many it dropped.
// Only when there are attack events to make room for (incoming, or in the
// journal): a journal of such events alone keeps them all.
func (j *journal) capTypes(target, limit int64, incoming bool, load func(int) []queuedEvent) int {
	share := limit * journalTypeShare / 100
	size := map[string]int64{}
	attacks := incoming
	for i := range j.segs {
		for _, q := range load(i) {
			if q.attack {
				attacks = true
			} else {
				if line, err := encodeRecord(q); err == nil {
					size[q.ev.Type] += int64(len(line))
				}
			}
		}
	}
	if !attacks {
		return 0
	}
	excess := map[string]int64{}
	for t, n := range size {
		if n > share {
			excess[t] = n - share
		}
	}
	if len(excess) == 0 {
		return 0
	}
	dropped := 0
	byType := map[string]int{}
	for i := 0; i < len(j.segs) && j.bytes > target && len(excess) > 0; i++ {
		qs := load(i)
		over := j.bytes - target
		kept := qs[:0:0]
		n := 0
		for _, q := range qs {
			if ex := excess[q.ev.Type]; !q.attack && ex > 0 && over > 0 {
				if line, err := encodeRecord(q); err == nil {
					l := int64(len(line))
					over -= l
					if ex -= l; ex > 0 {
						excess[q.ev.Type] = ex
					} else {
						delete(excess, q.ev.Type)
					}
				}
				n++
				byType[q.ev.Type]++
				continue
			}
			kept = append(kept, q)
		}
		if n > 0 && j.rewrite(i, kept) == nil {
			dropped += n
		}
	}
	for t, n := range byType {
		log.Printf("[api] event journal full (%d MB): dropped the %d oldest %s events, over %d%% of the journal", limit>>20, n, t, journalTypeShare)
	}
	return dropped
}

// rewrite replaces segment i with qs (for the head, from the cursor on, and
// the cursor goes back to its start).
func (j *journal) rewrite(i int, qs []queuedEvent) error {
	seg := j.segs[i]
	var buf []byte
	for _, q := range qs {
		line, err := encodeRecord(q)
		if err != nil {
			return err
		}
		buf = append(buf, line...)
	}
	path := j.segPath(seg.seq)
	tmp, err := writeTemp(path, buf)
	if err != nil {
		return err
	}
	j.gen++
	if i == 0 && j.off > 0 {
		// The cursor is moved first: a crash before the rename sends the
		// delivered part of the old segment again, never skips events.
		j.off = 0
		if err := j.writeCursor(); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	j.bytes += int64(len(buf)) - seg.size
	j.records += len(qs) - seg.records
	seg.size, seg.records = int64(len(buf)), len(qs)
	j.oldest = time.Time{}
	return nil
}

type journalRecord struct {
	Q int64        `json:"q"`
	E EventRequest `json:"e"`
}

func encodeRecord(q queuedEvent) ([]byte, error) {
	data, err := json.Marshal(journalRecord{Q: q.at.Unix(), E: q.ev})
	if err != nil {
		return nil, err
	}
	line := make([]byte, 0, len(data)+10)
	line = fmt.Appendf(line, "%08x ", crc32.ChecksumIEEE(data))
	line = append(line, data...)
	return append(line, '\n'), nil
}

// decodeRecord parses a line without its newline.
func decodeRecord(line []byte) (queuedEvent, bool) {
	if len(line) < 10 || line[8] != ' ' {
		return queuedEvent{}, false
	}
	sum, err := strconv.ParseUint(string(line[:8]), 16, 32)
	if err != nil || uint32(sum) != crc32.ChecksumIEEE(line[9:]) {
		return queuedEvent{}, false
	}
	var r journalRecord
	if json.Unmarshal(line[9:], &r) != nil {
		return queuedEvent{}, false
	}
	limitEvent(&r.E)
	return queuedEvent{
		ev:     r.E,
		urgent: urgentEvent(r.E),
		attack: attackEvent(r.E),
		size:   eventSize(r.E),
		at:     time.Unix(r.Q, 0),
	}, true
}

// readRecords calls fn with every valid record of the segment at path from
// off on, and the offset after it, until fn returns false. A last line
// without its newline (cut by a crash) and lines that do not decode are
// skipped.
func readRecords(path string, off int64, fn func(q queuedEvent, next int64) bool) error {
	f, err := openRegular(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	pos := off
	var line []byte
	long := false
	for {
		chunk, err := r.ReadSlice('\n')
		pos += int64(len(chunk))
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !long && len(line)+len(chunk) <= journalRecordMax {
				line = append(line, chunk...)
			} else {
				long, line = true, line[:0]
			}
			continue
		case err == io.EOF:
			return nil
		case err != nil:
			return err
		}
		if !long {
			line = append(line, chunk[:len(chunk)-1]...)
			if q, ok := decodeRecord(line); ok && !fn(q, pos) {
				return nil
			}
		}
		line, long = line[:0], false
	}
}

// openRegular opens path for reading, refusing anything but a regular file.
func openRegular(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path)
}

func readRegular(path string, limit int64) ([]byte, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// writeTemp writes data to a new 0600 file next to path, synced, and returns
// its name.
func writeTemp(path string, data []byte) (string, error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return "", err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// writeFileAtomic replaces path with data (0600).
func writeFileAtomic(path string, data []byte) error {
	tmp, err := writeTemp(path, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// syncDir makes a new file's name durable; errors are ignored (some
// filesystems cannot sync a directory).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
