package intel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A cached list is returned however old it is: callers keep it in use
// until a newer one is downloaded, never drop it for its age.
func TestLoadCacheKeepsOldLists(t *testing.T) {
	old := cacheDir
	SetCacheDir(t.TempDir())
	t.Cleanup(func() { SetCacheDir(old) })
	if err := SaveCache("list.json", []string{"192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(cacheDir, "list.json")
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	// Ninety days old.
	ancient := time.Now().Add(-90 * 24 * time.Hour).UTC()
	data, _ := json.Marshal(cached[string]{FetchedAt: ancient, Items: []string{"192.0.2.0/24"}})
	os.WriteFile(p, data, 0o600)
	items, at := LoadCache[string]("list.json")
	if len(items) != 1 || !at.Equal(ancient) {
		t.Fatalf("%v %v", items, at)
	}
	// Missing or corrupt: nothing, no error.
	os.WriteFile(p, []byte("{"), 0o600)
	if items, at := LoadCache[string]("list.json"); items != nil || !at.IsZero() {
		t.Fatal("corrupt cache read")
	}
}
