//go:build freebsd

package main

import (
	"path/filepath"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/intel"
)

// The appliance build (OPNsense/FreeBSD) keeps its configuration under
// /usr/local/etc and its state in its state directory (hier(7)), never in
// the Linux paths: the offline licence, the extra bundle key, the bundle
// state and staging, the bundle lists, the downloaded-list cache and the
// country database go where the appliance reads them (appliance.go).
// "bundle import" restarts the agent through its rc.d script.
func init() {
	airgap.LicencePath = "/usr/local/etc/infrafence/license.json"
	airgap.ExtraBundleKeyPath = "/usr/local/etc/infrafence/bundle-signing.pub"
	airgap.StatePath = filepath.Join(applianceStateDir, "bundle-state.json")
	bundleStagingDir = applianceStateDir
	bundleListsPath = filepath.Join(applianceStateDir, "bundle-lists.json")
	geoipBundlePath = applianceGeoPath()
	intel.SetCacheDir(filepath.Join(applianceStateDir, "intel"))
	// Through the rc.d script, not systemd.
	restartAgent = restartApplianceService
}
