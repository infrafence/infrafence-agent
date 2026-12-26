package main

import (
	"crypto/fips140"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestFIPSStatusOf(t *testing.T) {
	for _, c := range []struct {
		enabled, enforced       bool
		version, snapshot, want string
	}{
		{false, false, "v1.26.0", "v1.26.0-cd900eea", "FIPS 140-3 mode off; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)"},
		{true, false, "v1.26.0", "v1.26.0-cd900eea", "FIPS 140-3 mode on; Go Cryptographic Module v1.26.0 (v1.26.0-cd900eea)"},
		{true, true, "v1.26.0", "", "FIPS 140-3 mode on, enforced (fips140=only); Go Cryptographic Module v1.26.0"},
		{true, false, "v1.26.0", "v1.26.0", "FIPS 140-3 mode on; Go Cryptographic Module v1.26.0"},
		{true, false, "latest", "", "FIPS 140-3 mode on; Go Cryptographic Module from the Go toolchain (not the frozen validated module: a development build)"},
	} {
		if got := fipsStatusOf(c.enabled, c.enforced, c.version, c.snapshot); got != c.want {
			t.Errorf("fipsStatusOf(%v, %v, %q, %q) = %q, want %q", c.enabled, c.enforced, c.version, c.snapshot, got, c.want)
		}
	}
}

// The running binary's status matches crypto/fips140: off unless GODEBUG
// turns it on (the //go:debug fips140=off default, also under GOFIPS140).
func TestFIPSStatusMatchesRuntime(t *testing.T) {
	got := fipsStatus()
	if !strings.Contains(got, fips140.Version()) && fips140.Version() != "latest" {
		t.Errorf("status %q does not name the module version %q", got, fips140.Version())
	}
	wantOn := strings.Contains(os.Getenv("GODEBUG"), "fips140=on") || strings.Contains(os.Getenv("GODEBUG"), "fips140=only")
	if fipsEnabled() != wantOn {
		t.Errorf("fipsEnabled() = %v with GODEBUG=%q, want %v", fipsEnabled(), os.Getenv("GODEBUG"), wantOn)
	}
	if strings.HasPrefix(got, "FIPS 140-3 mode on") != wantOn {
		t.Errorf("status %q, FIPS mode wanted %v", got, wantOn)
	}
}

func TestWithFIPSCapability(t *testing.T) {
	base := []string{"bans", "geoblock"}
	if got := withFIPSCapability(base, false); !slices.Equal(got, base) {
		t.Errorf("FIPS off: %v, want %v", got, base)
	}
	got := withFIPSCapability(base, true)
	if !slices.Equal(got, []string{"bans", "geoblock", "fips"}) {
		t.Errorf("FIPS on: %v", got)
	}
	if !slices.Equal(base, []string{"bans", "geoblock"}) {
		t.Errorf("the shared list changed: %v", base)
	}
	if got := withFIPSCapability(got, true); len(got) != 3 {
		t.Errorf("fips added twice: %v", got)
	}
}
