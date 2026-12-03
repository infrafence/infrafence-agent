// Package logtail follows a log file line by line within fixed bounds: the
// file must be a regular file (a FIFO would block the reader, a device such
// as /dev/zero would never end), it is read at most MaxRead bytes at a time
// (a backlog, or a file grown or made sparse with truncate -s, is read over
// several polls, never into memory at once), and a line longer than MaxLine
// is dropped up to its end.
//
// Several watchers read files another account may write to (a database or
// FTP server's own log, a web server's audit log, a custom path): none of
// them may make the agent run out of memory or wait forever.
package logtail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

// Defaults for Tail's bounds.
const (
	DefaultMaxRead = 1 << 20
	DefaultMaxLine = 64 << 10
	DefaultPoll    = 500 * time.Millisecond
)

// ErrNotRegular is returned for a path that is not a regular file.
var ErrNotRegular = errors.New("not a regular file")

// Open opens path for reading only if it is a regular file. It never blocks:
// a FIFO put in a log's place is opened without waiting for a writer, then
// refused.
func Open(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	// A regular file: back to blocking reads.
	if rc, err := f.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = syscall.SetNonblock(int(fd), false) })
	}
	return f, nil
}

// Tail follows one file. The zero value is not usable: use New.
type Tail struct {
	Path    string
	MaxRead int64 // bytes read per poll at most
	MaxLine int   // longer lines are dropped up to their end
	// OnReset, when set, runs when the file is read again from its start
	// (replaced or truncated): what the caller kept of an unfinished
	// record of the old file is no longer to be continued.
	OnReset func()

	offset   int64
	ino      uint64
	partial  []byte
	skipLine bool
}

// New returns a tail of path with the default bounds.
func New(path string) *Tail {
	return &Tail{Path: path, MaxRead: DefaultMaxRead, MaxLine: DefaultMaxLine}
}

// Start places the tail at the end of the file: only lines written from now
// on are read.
func (t *Tail) Start() error {
	f, err := Open(t.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	t.offset, t.ino = fi.Size(), inode(fi)
	t.partial, t.skipLine = t.partial[:0], false
	return nil
}

// Poll reads what was written since the last poll (at most MaxRead bytes)
// and calls onLine for every complete line, without its line feed. A file
// replaced (another inode, as after a rotation) or truncated is read again
// from its start.
func (t *Tail) Poll(onLine func(string)) error {
	f, err := Open(t.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	if ino := inode(fi); ino != t.ino || size < t.offset {
		t.ino, t.offset = ino, 0
		t.partial, t.skipLine = t.partial[:0], false
		if t.OnReset != nil {
			t.OnReset()
		}
	}
	if size <= t.offset {
		return nil
	}
	maxRead := t.MaxRead
	if maxRead <= 0 {
		maxRead = DefaultMaxRead
	}
	buf := make([]byte, min(size-t.offset, maxRead))
	n, err := f.ReadAt(buf, t.offset)
	if n > 0 {
		t.offset += int64(n)
		t.feed(buf[:n], onLine)
	}
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}

func (t *Tail) feed(data []byte, onLine func(string)) {
	maxLine := t.MaxLine
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			if !t.skipLine {
				t.partial = append(t.partial, data...)
				if len(t.partial) > maxLine {
					t.partial, t.skipLine = t.partial[:0], true
				}
			}
			return
		}
		chunk := data[:i]
		data = data[i+1:]
		if t.skipLine {
			// The end of a line dropped as too long.
			t.skipLine = false
			continue
		}
		if len(t.partial)+len(chunk) > maxLine {
			t.partial = t.partial[:0]
			continue
		}
		if len(t.partial) > 0 {
			t.partial = append(t.partial, chunk...)
			onLine(string(t.partial))
			t.partial = t.partial[:0]
			continue
		}
		onLine(string(chunk))
	}
}

// Follow tails path from its end until ctx is done or the file can't be
// read (the caller retries), polling every poll (DefaultPoll when 0).
func Follow(ctx context.Context, path string, poll time.Duration, onLine func(string)) error {
	return New(path).Follow(ctx, poll, onLine)
}

// Follow is the package's Follow with the tail's own bounds.
func (t *Tail) Follow(ctx context.Context, poll time.Duration, onLine func(string)) error {
	if err := t.Start(); err != nil {
		return err
	}
	if poll <= 0 {
		poll = DefaultPoll
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		if err := t.Drain(onLine); err != nil {
			return err
		}
	}
}

// maxDrain bounds the polls Drain makes at once: a log written faster than
// that is read on the next ticks.
const maxDrain = 16

// Drain polls until the file is read to its end, at most maxDrain times
// (MaxRead bytes each): a burst of lines (a local program flooding syslog)
// does not hold the tail behind for long.
func (t *Tail) Drain(onLine func(string)) error {
	maxRead := t.MaxRead
	if maxRead <= 0 {
		maxRead = DefaultMaxRead
	}
	for range maxDrain {
		before := t.offset
		if err := t.Poll(onLine); err != nil {
			return err
		}
		if t.offset-before < maxRead {
			return nil
		}
	}
	return nil
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
