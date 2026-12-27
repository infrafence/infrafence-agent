//go:build freebsd

package main

import (
	"testing"

	"github.com/infrafence/infrafence-agent/internal/airgap"
)

// On the appliance the licence (read by bundle imports, status and the
// mesh gate alike) and the bundle state live in its own paths.
func TestAppliancePathsFreeBSD(t *testing.T) {
	if airgap.LicencePath != "/usr/local/etc/infrafence/license.json" ||
		airgap.ExtraBundleKeyPath != "/usr/local/etc/infrafence/bundle-signing.pub" ||
		airgap.StatePath != "/var/db/infrafence/bundle-state.json" ||
		bundleListsPath != "/var/db/infrafence/bundle-lists.json" ||
		geoipBundlePath != "/var/db/infrafence/country.mmdb" {
		t.Fatal(airgap.LicencePath, airgap.ExtraBundleKeyPath, airgap.StatePath, bundleListsPath, geoipBundlePath)
	}
}
