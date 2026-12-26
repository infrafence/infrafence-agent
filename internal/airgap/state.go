package airgap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StatePath keeps what the last bundle import did (0600, replaced
// atomically): its version is the floor below which a bundle is refused as
// a downgrade.
var StatePath = "/var/lib/infrafence/bundle-state.json"

// State is the last bundle imported, and the version floors.
type State struct {
	Version        uint64    `json:"version"`
	CreatedAt      time.Time `json:"created_at"`
	ImportedAt     time.Time `json:"imported_at"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	KeyID          string    `json:"key_id"`
	// Applied: the payloads installed by that import ("threat_feeds",
	// "agent_binary 1.0.54"...); Refused: those left out (no licence).
	Applied []string `json:"applied,omitempty"`
	Refused []string `json:"refused,omitempty"`
	// Incomplete: the import was stopped before it ended (the state is
	// saved before anything is installed, so the floor is never behind
	// what is installed; the same bundle can be imported again).
	Incomplete bool `json:"incomplete,omitempty"`
	// Floors: for each signing key (Key.ID), the newest bundle imported
	// with it. Each key has its own sequence: a bundle of one key never
	// blocks another key's.
	Floors map[string]Floor `json:"floors,omitempty"`
}

// Floor is the newest bundle imported with one key.
type Floor struct {
	Version        uint64 `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
}

// Started returns the state to save before an import installs anything:
// this bundle as the last one, incomplete, and its key's floor raised.
func (st *State) Started(m Manifest, manifestSHA256, keyID string, now time.Time) State {
	next := State{Version: m.Version, CreatedAt: m.CreatedAt, ImportedAt: now.UTC(), ManifestSHA256: manifestSHA256,
		KeyID: keyID, Incomplete: true, Floors: map[string]Floor{}}
	if st != nil {
		for k, f := range st.Floors {
			next.Floors[k] = f
		}
	}
	next.Floors[keyID] = Floor{Version: m.Version, ManifestSHA256: manifestSHA256}
	return next
}

// LoadState reads the state; nil, nil when no bundle was imported.
func LoadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &st, nil
}

// SaveState writes st atomically.
func SaveState(path string, st State) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, data, 0o600)
}

// maxCreatedAhead: a bundle made further than this in the future (by this
// server's clock) is refused: its version would raise the floor too far.
const maxCreatedAhead = 30 * 24 * time.Hour

// CheckDowngrade refuses a bundle older than the last one imported with
// the same key, and another bundle with the same version and key
// (importing the same bundle again is allowed); and a bundle made in the
// future, which would set the floor out of reach of the bundles to come.
func CheckDowngrade(last *State, m Manifest, manifestSHA256, keyID string, now time.Time) error {
	if m.CreatedAt.After(now.Add(maxCreatedAhead)) {
		return fmt.Errorf("bundle made %s, in the future by this server's clock: refused (check the clock)", m.CreatedAt.UTC().Format(time.RFC3339))
	}
	if last == nil {
		return nil
	}
	f, ok := last.Floors[keyID]
	if !ok {
		return nil
	}
	switch {
	case m.Version < f.Version:
		return fmt.Errorf("bundle version %d is older than version %d already imported with key %s: refused (downgrade)", m.Version, f.Version, keyID)
	case m.Version == f.Version && manifestSHA256 != f.ManifestSHA256:
		return fmt.Errorf("another bundle with version %d was already imported with key %s: refused", m.Version, keyID)
	}
	return nil
}

// WriteFileAtomic writes data to path through a temporary file in the same
// directory, synced and renamed over path: a crash leaves the old file or
// the new one, never a mix.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(perm)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
