package watcher

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCacheFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "cache.json")
	if err := writeCacheFile(p, []byte(`[1]`)); err != nil {
		t.Fatal(err)
	}
	if err := writeCacheFile(p, []byte(`[1,2]`)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != `[1,2]` {
		t.Fatalf("%s %v", data, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
	// A failed write leaves the previous copy.
	if err := writeCacheFile(filepath.Join(p, "x"), []byte(`[]`)); err == nil {
		t.Fatal("write under a file succeeded")
	}
	if data, _ := os.ReadFile(p); string(data) != `[1,2]` {
		t.Fatalf("previous copy changed: %s", data)
	}
}
