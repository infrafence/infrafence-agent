package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// The events a run could not deliver belong to the agent that queued them:
// the journal keeps in its directory a small owner file with the agent's id
// and DashboardID of the dashboard it reports to (never the token). At
// start, a journal (and the spool file next to it) owned by another agent
// or dashboard, left by an earlier installation, is discarded rather than
// sent to the wrong place. A journal without an owner file (an agent before
// 1.0.53) is kept and gets one: a new registration clears the state anyway
// (ClearEventSpool).

const journalOwnerFile = "owner"

// SpoolOwner says whose state a file holds.
type SpoolOwner struct {
	AgentID   int64  `json:"agent_id"`
	Dashboard string `json:"dashboard"`
}

// DashboardID identifies a dashboard by its URL without keeping the URL: a
// SHA-256 of it, lower case and without a trailing slash, first 16 bytes in
// hex.
func DashboardID(serverURL string) string {
	u := strings.TrimRight(strings.ToLower(strings.TrimSpace(serverURL)), "/")
	sum := sha256.Sum256([]byte(u))
	return hex.EncodeToString(sum[:16])
}

// Owner is the SpoolOwner of this client's state, for agentID.
func (c *Client) Owner(agentID int64) SpoolOwner {
	return SpoolOwner{AgentID: agentID, Dashboard: DashboardID(c.baseURL)}
}

// checkJournalOwner discards the journal in dir and the spool file when the
// owner file names another agent or dashboard (or cannot be read), and
// returns whether it did.
func checkJournalOwner(dir, spool string, want SpoolOwner) bool {
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return false // no journal (openJournal says why it cannot use one)
	}
	data, err := readRegular(filepath.Join(dir, journalOwnerFile), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	var got SpoolOwner
	if err == nil {
		err = json.Unmarshal(data, &got)
	}
	if err == nil && got == want {
		return false
	}
	reason := "unreadable owner"
	if err == nil {
		reason = fmt.Sprintf("left by agent %d of dashboard %s, this is agent %d of dashboard %s", got.AgentID, got.Dashboard, want.AgentID, want.Dashboard)
	}
	log.Printf("[api] events left by another installation in %s (%s): discarded", dir, reason)
	if err := ClearEventSpool(spool); err != nil {
		log.Printf("[api] discard %s: %v", dir, err)
	}
	return true
}

// writeJournalOwner records who owns the journal in dir.
func writeJournalOwner(dir string, o SpoolOwner) error {
	data, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if cur, err := readRegular(filepath.Join(dir, journalOwnerFile), 4096); err == nil && string(cur) == string(data) {
		return nil
	}
	return writeFileAtomic(filepath.Join(dir, journalOwnerFile), data)
}

// ClearEventSpool removes the events not delivered kept for spool (the
// journal directory next to it and spool itself), for a new registration
// and the uninstall. A missing one is not an error; a journal path that is
// not a directory (a symlink) is left alone.
func ClearEventSpool(spool string) error {
	var errs []error
	dir := filepath.Join(filepath.Dir(spool), eventJournalDir)
	if fi, err := os.Lstat(dir); err == nil {
		if fi.IsDir() {
			errs = append(errs, os.RemoveAll(dir))
		} else {
			errs = append(errs, fmt.Errorf("%s: %w", dir, errJournalPath))
		}
	}
	if err := os.Remove(spool); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
