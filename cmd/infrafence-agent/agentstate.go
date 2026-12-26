package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"

	"github.com/infrafence/infrafence-agent/internal/api"
)

// unsentEventsPath is the server agent's spool of events not delivered;
// the event journal is the directory event-journal next to it.
var unsentEventsPath = "/var/lib/infrafence/unsent-events.json"

// clearAgentState removes what a run kept for the agent it was: the last
// sync (sync-cache.json and its .corrupt copy), the events not delivered
// (journal and spool) and the local status; on the appliance its saved
// settings, events and status too. Run at a new registration (a new agent,
// maybe of another dashboard, must start clean) and by "uninstall --clean".
// Returns the paths removed.
func clearAgentState() (removed []string, err error) {
	var errs []error
	rm := func(p string) {
		if e := os.Remove(p); e == nil {
			removed = append(removed, p)
		} else if !errors.Is(e, os.ErrNotExist) {
			errs = append(errs, e)
		}
	}
	spool := func(p string) {
		dir := filepath.Join(filepath.Dir(p), "event-journal")
		_, derr := os.Lstat(dir)
		_, serr := os.Lstat(p)
		if e := api.ClearEventSpool(p); e != nil {
			errs = append(errs, e)
			return
		}
		if derr == nil {
			removed = append(removed, dir)
		}
		if serr == nil {
			removed = append(removed, p)
		}
	}
	rm(syncCachePath)
	rm(syncCachePath + ".corrupt")
	spool(unsentEventsPath)
	rm(localStatusPath)
	if runtime.GOOS == "freebsd" {
		rm(applianceSettingsPath())
		spool(filepath.Join(applianceStateDir, "unsent-events.json"))
		rm(filepath.Join(applianceStateDir, "status.json"))
		rm(applianceStatusPath())
	}
	return removed, errors.Join(errs...)
}
