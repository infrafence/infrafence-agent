//go:debug fips140=off

package main

// FIPS 140-3. Release builds compile against the frozen Go Cryptographic
// Module (GOFIPS140=v1.26.0, CMVP certificate #5581). Building with
// GOFIPS140 also makes fips140=on the default GODEBUG; the directive above
// keeps FIPS mode off unless the service asks for it with
// GODEBUG=fips140=on (install.sh --fips, INFRAFENCE_FIPS=true in the
// container image), so existing installs behave as before.

import (
	"crypto/fips140"
	"runtime/debug"
	"slices"
)

// fipsEnabled reports whether the agent runs in FIPS 140-3 mode.
func fipsEnabled() bool { return fips140.Enabled() }

// fipsStatus describes FIPS 140-3 mode for the startup log.
func fipsStatus() string {
	return fipsStatusOf(fips140.Enabled(), fips140.Enforced(), fips140.Version(), fipsSnapshot())
}

// fipsSnapshot is the exact frozen module the binary was built with (the
// GOFIPS140 build setting, e.g. "v1.26.0-cd900eea"): Version() alone does
// not tell the validated v1.26.0 from the earlier iteration in Go before
// 1.26.12 / 1.27.5. "" when the build info does not say.
func fipsSnapshot() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range bi.Settings {
		if s.Key == "GOFIPS140" {
			return s.Value
		}
	}
	return ""
}

func fipsStatusOf(enabled, enforced bool, version, snapshot string) string {
	module := "Go Cryptographic Module " + version
	if snapshot != "" && snapshot != version {
		module += " (" + snapshot + ")"
	}
	if version == "latest" || version == "" {
		module = "Go Cryptographic Module from the Go toolchain (not the frozen validated module: a development build)"
	}
	switch {
	case enforced:
		return "FIPS 140-3 mode on, enforced (fips140=only); " + module
	case enabled:
		return "FIPS 140-3 mode on; " + module
	default:
		return "FIPS 140-3 mode off; " + module
	}
}

// withFIPSCapability adds "fips" to an appliance's capability list when FIPS
// mode is on (the dashboard ignores names it does not know). The server
// agent sends no capability list: one would hide its other features.
func withFIPSCapability(caps []string, enabled bool) []string {
	if !enabled || slices.Contains(caps, "fips") {
		return caps
	}
	return append(slices.Clip(caps), "fips")
}
