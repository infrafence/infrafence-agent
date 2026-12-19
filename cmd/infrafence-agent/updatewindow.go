package main

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"
	// Time zone names resolve on hosts and containers without a zoneinfo
	// database (+400 KB); the system's copy is still preferred.
	_ "time/tzdata"

	"github.com/infrafence/infrafence-agent/internal/api"
)

// Update window: automatic agent updates are installed only in the hours the
// organization chose in the dashboard (e.g. 02:00-05:00 Europe/Rome), so a
// new release does not restart the agent on every server in the middle of
// the working day. No window from the dashboard: installed as soon as they
// are offered, as before. An update a person asked for, or a security
// release, is installed at once.
var (
	updateWindowSetting atomic.Pointer[updateWindow]
	updateWindowLogMu   sync.Mutex
	updateWindowLogged  string
	waitingUpdate       sync.Map // version -> struct{}
)

type updateWindow struct {
	start, end int // hours, end excluded; end < start crosses midnight
	loc        *time.Location
}

// contains reports whether t falls inside the window, by the wall clock in
// the window's time zone, as the dashboard's AutoMode decides it. On the day
// clocks go forward a window inside the skipped hour does not open; on the
// day they go back, the repeated hour counts twice.
func (w *updateWindow) contains(t time.Time) bool {
	h := t.In(w.loc).Hour()
	if w.start < w.end {
		return h >= w.start && h < w.end
	}
	return h >= w.start || h < w.end
}

func (w *updateWindow) String() string {
	return fmt.Sprintf("%02d:00-%02d:00 %s", w.start, w.end, w.loc)
}

// parseUpdateWindow turns the dashboard setting into a window; nil means no
// window (missing or invalid hours). An empty or unknown time zone falls
// back to the server's own.
func parseUpdateWindow(s *api.UpdateWindow) (*updateWindow, string) {
	if s == nil || s.Start == nil || s.End == nil {
		return nil, "none"
	}
	start, end := *s.Start, *s.End
	if start < 0 || start > 23 || end < 0 || end > 23 || start == end {
		return nil, fmt.Sprintf("ignored (invalid hours %d-%d)", start, end)
	}
	w := &updateWindow{start: start, end: end, loc: time.Local}
	note := ""
	if s.Timezone != "" {
		if loc, err := time.LoadLocation(s.Timezone); err == nil {
			w.loc = loc
		} else {
			note = fmt.Sprintf(" (unknown time zone %q: server time)", s.Timezone)
		}
	}
	return w, w.String() + note
}

// applyUpdateWindow reads the update window from the sync, logging changes.
func applyUpdateWindow(s *api.UpdateWindow) {
	w, desc := parseUpdateWindow(s)
	updateWindowSetting.Store(w)
	updateWindowLogMu.Lock()
	defer updateWindowLogMu.Unlock()
	if desc != updateWindowLogged {
		updateWindowLogged = desc
		log.Printf("[updater] update window: %s", desc)
	}
}

// outsideUpdateWindow reports whether an automatic update must wait, and the
// window it waits for.
func outsideUpdateWindow(now time.Time) (*updateWindow, bool) {
	w := updateWindowSetting.Load()
	if w == nil {
		return nil, false
	}
	return w, !w.contains(now)
}
