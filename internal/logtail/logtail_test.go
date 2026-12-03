package logtail

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func collect(t *testing.T, tl *Tail) []string {
	t.Helper()
	var got []string
	if err := tl.Poll(func(l string) { got = append(got, l) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTailReadsNewLinesOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendFile(t, p, "old line\n")
	tl := New(p)
	if err := tl.Start(); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, "one\ntw")
	if got := collect(t, tl); len(got) != 1 || got[0] != "one" {
		t.Fatalf("got %q", got)
	}
	appendFile(t, p, "o\n")
	if got := collect(t, tl); len(got) != 1 || got[0] != "two" {
		t.Fatalf("got %q", got)
	}
}

func TestTailBoundedReadAndLongLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendFile(t, p, "")
	tl := &Tail{Path: p, MaxRead: 64, MaxLine: 32}
	if err := tl.Start(); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 200) + " from 9.9.9.9\n"
	appendFile(t, p, "a\n"+long+"b\n")
	var got []string
	for i := 0; i < 10; i++ {
		got = append(got, collect(t, tl)...)
	}
	if strings.Join(got, ",") != "a,b" {
		t.Fatalf("got %q: the long line must be dropped up to its end", got)
	}
}

func TestTailSparseFileIsReadInChunks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendFile(t, p, "")
	tl := New(p)
	if err := tl.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, 1<<40); err != nil {
		t.Skip("no sparse files here:", err)
	}
	// One poll reads at most MaxRead bytes, not a terabyte.
	if got := collect(t, tl); len(got) != 0 {
		t.Fatalf("got %d lines", len(got))
	}
	if tl.offset != DefaultMaxRead {
		t.Fatalf("offset %d, want %d", tl.offset, DefaultMaxRead)
	}
}

func TestTailRefusesFIFOAndDevices(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := Open(fifo); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocked")
	}
	link := filepath.Join(dir, "zero")
	if err := os.Symlink("/dev/zero", link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("/dev/zero: %v", err)
	}
}

func TestTailRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log")
	appendFile(t, p, "before rotation, a long first file\n")
	tl := New(p)
	if err := tl.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, "new file line one, and longer than the old file was\n")
	if got := collect(t, tl); len(got) != 1 || !strings.HasPrefix(got[0], "new file") {
		t.Fatalf("got %q", got)
	}
}

// Drain reads a backlog of several MaxRead chunks at once, within its bound.
func TestTailDrain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendFile(t, p, "")
	tl := &Tail{Path: p, MaxRead: 100, MaxLine: 1000}
	if err := tl.Start(); err != nil {
		t.Fatal(err)
	}
	appendFile(t, p, strings.Repeat("0123456789\n", 50)) // 550 bytes
	n := 0
	if err := tl.Drain(func(string) { n++ }); err != nil {
		t.Fatal(err)
	}
	if n != 50 {
		t.Fatalf("%d lines in one drain", n)
	}
	appendFile(t, p, strings.Repeat("0123456789\n", 500)) // 5500 bytes > 16 polls
	n = 0
	_ = tl.Drain(func(string) { n++ })
	if n == 0 || n >= 500 {
		t.Fatalf("%d lines: the drain must stop at its bound", n)
	}
}
