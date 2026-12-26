package main

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
)

// The peer mesh is an Enterprise feature (docs/mesh.md, "Licence"): it
// starts only with an installed licence, signed with the built-in licence
// key, whose features include "mesh" (or "enterprise"), on standalone and
// connected agents alike.
//
// Only the signature and the feature gate the start. The dates never stop
// the mesh: a licence that expires while the mesh runs, or had expired at a
// restart, keeps it running (bans keep being shared and received, since
// protection never stops for a licence) with a warning in the status and
// in the log once a day. A licence removed or replaced by one without the
// feature while the mesh runs is reported the same way; the mesh then does
// not start at the next restart.

// meshLicenceNeeded starts every refusal (status, log, docs).
const meshLicenceNeeded = "mesh needs an Enterprise licence with the mesh feature"

// meshLicenceLogEvery: a warning that does not change is logged again after
// this long.
const meshLicenceLogEvery = 24 * time.Hour

// meshLicenceCheckEvery: how often the running mesh reads the licence again.
const meshLicenceCheckEvery = time.Hour

// Replaced in tests.
var meshLicenceStatus = func(now time.Time) airgap.LicenceStatus {
	return airgap.CheckLicence(airgap.LicencePath, trustedLicenceKeys(), now)
}

// meshLicenceGate checks st for the mesh: refuse is why it may not start
// ("" when it may); warn is the warning while it runs ("" when there is
// none), problem whether that warning is a problem (the licence is no
// longer valid, not only expiring soon).
func meshLicenceGate(st airgap.LicenceStatus) (refuse, warn string, problem bool) {
	l := st.Licence
	if l == nil {
		why := st.Problem
		if why == "" {
			why = "no licence installed"
		}
		return fmt.Sprintf("%s (%s): install one with: infrafence-agent license install <file>", meshLicenceNeeded, why), "", false
	}
	if !l.Has(airgap.FeatureMesh) {
		feats := "none"
		if len(l.Features) > 0 {
			feats = strings.Join(l.Features, ", ")
		}
		return fmt.Sprintf("%s: licence %s for %s does not include it (features: %s)", meshLicenceNeeded, l.LicenceID, l.Org, feats), "", false
	}
	switch {
	case !st.Valid:
		return "", fmt.Sprintf("mesh licence %s: %s: the mesh keeps sharing bans; renew it", l.LicenceID, st.Problem), true
	case st.DaysLeft <= licenceWarnDays:
		return "", fmt.Sprintf("mesh licence %s %s (%s): renew it", l.LicenceID, daysLeftText(st.DaysLeft), l.ExpiresAt.UTC().Format("2006-01-02")), false
	}
	return "", "", false
}

// meshLicenceWatch keeps the running mesh's licence warning, for the status
// and the log.
type meshLicenceWatch struct {
	mu        sync.Mutex
	warn      string
	problem   bool
	logged    string
	loggedAt  time.Time
	logf      func(format string, args ...any)
	statusFor func(time.Time) airgap.LicenceStatus
}

// meshLicence is the running mesh's watch (nil while it is off).
var (
	meshLicenceMu sync.Mutex
	meshLicence   *meshLicenceWatch
)

func newMeshLicenceWatch() *meshLicenceWatch {
	return &meshLicenceWatch{logf: log.Printf, statusFor: meshLicenceStatus}
}

// check reads the licence at now: the warning is kept for the status and
// logged when it changes, and again once a day while it stays.
func (w *meshLicenceWatch) check(now time.Time) {
	refuse, warn, problem := meshLicenceGate(w.statusFor(now))
	if refuse != "" {
		// Removed or replaced since the start: the mesh keeps running.
		warn, problem = "licence no longer valid for the mesh: "+refuse+"; the mesh keeps sharing bans but will not start at the next restart", true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.warn, w.problem = warn, problem
	switch {
	case warn == "":
		if w.logged != "" {
			w.logf("[mesh] licence valid again for the mesh")
		}
		w.logged = ""
	case warn != w.logged || now.Sub(w.loggedAt) >= meshLicenceLogEvery:
		w.logf("[mesh] WARNING: %s", warn)
		w.logged, w.loggedAt = warn, now
	}
}

// run checks the licence every meshLicenceCheckEvery until done.
func (w *meshLicenceWatch) run(done <-chan struct{}) {
	t := time.NewTicker(meshLicenceCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			w.check(now)
		}
	}
}

func (w *meshLicenceWatch) state() (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.warn, w.problem
}

func setMeshLicenceWatch(w *meshLicenceWatch) {
	meshLicenceMu.Lock()
	meshLicence = w
	meshLicenceMu.Unlock()
}

// meshLicenceState is the running mesh's licence warning ("" when none).
func meshLicenceState() (string, bool) {
	meshLicenceMu.Lock()
	w := meshLicence
	meshLicenceMu.Unlock()
	if w == nil {
		return "", false
	}
	return w.state()
}
