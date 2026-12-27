package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/intel"
	"github.com/infrafence/infrafence-agent/internal/updater"
)

type fakeYara struct {
	rules, version string
	calls          int
}

func (f *fakeYara) InstallForgeRules(_ context.Context, rules, version string) (int, error) {
	f.rules, f.version = rules, version
	f.calls++
	return 1, nil
}

type bundleTest struct {
	dir        string
	bundleKey  ed25519.PrivateKey
	licenceKey ed25519.PrivateKey
	standalone bool
	yara       *fakeYara
	binaries   []string // versions installed
	restarts   int
}

// setBundleTest points every path the bundle and licence commands use into
// a temporary directory, trusts a new bundle key (the extra key file) and a
// new licence key, and fakes the YARA install, the binary install and the
// restart.
func setBundleTest(t *testing.T) *bundleTest {
	t.Helper()
	dir := t.TempDir()
	bt := &bundleTest{dir: dir, yara: &fakeYara{}}
	p := func(name string) string { return filepath.Join(dir, name) }

	saved := []func(){}
	save := func(restore func()) { saved = append(saved, restore) }
	{
		a, b, c, d, e, f := bundleStagingDir, botFingerprintsCachePath, wafRulesCachePath, geoipBundlePath, threatFeedCache, syncCachePath
		save(func() {
			bundleStagingDir, botFingerprintsCachePath, wafRulesCachePath, geoipBundlePath, threatFeedCache, syncCachePath = a, b, c, d, e, f
		})
		g, h, i, j, k, l, m := bundleListsPath, airgap.StatePath, airgap.LicencePath, airgap.ExtraBundleKeyPath, intel.CacheDir(), localStatusPath, bundleNow
		save(func() {
			bundleListsPath, airgap.StatePath, airgap.LicencePath, airgap.ExtraBundleKeyPath, localStatusPath, bundleNow = g, h, i, j, l, m
			intel.SetCacheDir(k)
		})
		y, ib, ra, bc, ar, lk, ik := bundleYara, installBundleBinary, restartAgent, bundleConfig, agentRunning, trustedLicenceKeys, bundleInKubernetes
		save(func() {
			bundleYara, installBundleBinary, restartAgent, bundleConfig, agentRunning, trustedLicenceKeys, bundleInKubernetes = y, ib, ra, bc, ar, lk, ik
		})
		ba, ip := bundleAppliance, installBundlePkgFn
		save(func() { bundleAppliance, installBundlePkgFn = ba, ip })
	}
	// The server agent's import unless a test says otherwise (the FreeBSD
	// build is the appliance's).
	bundleAppliance = false
	t.Cleanup(func() {
		for _, r := range saved {
			r()
		}
	})
	bundleStagingDir = p("state")
	botFingerprintsCachePath, wafRulesCachePath, geoipBundlePath = p("bot_fingerprints.json"), p("waf_rules.json"), p("geoip-country.mmdb")
	threatFeedCache, syncCachePath, bundleListsPath = p("threat_feed.json"), p("sync-cache.json"), p("bundle-lists.json")
	airgap.StatePath, airgap.LicencePath, airgap.ExtraBundleKeyPath = p("bundle-state.json"), p("license.json"), p("bundle-signing.pub")
	localStatusPath = p("status.json")
	intel.SetCacheDir(p("intel"))
	bundleNow = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }

	pub, priv, err := airgap.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bt.bundleKey = priv
	if err := os.WriteFile(airgap.ExtraBundleKeyPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
	lpub, lpriv, err := airgap.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bt.licenceKey = lpriv
	trustedLicenceKeys = func() []airgap.Key { return []airgap.Key{{Name: "test licence key", Pub: lpub}} }

	bundleYara = func() yaraInstaller { return bt.yara }
	installBundleBinary = func(current, v string, binary []byte, sig string, _ updater.EventReporter) error {
		if n := len(bt.binaries); n > 0 {
			current = bt.binaries[n-1] // the agent now installed
		}
		if !updater.IsNewer(current, v) {
			return updater.ErrNotNewer
		}
		if string(binary) != "binary "+v || sig != "sig "+v {
			return errors.New("wrong binary or signature")
		}
		bt.binaries = append(bt.binaries, v)
		return nil
	}
	restartAgent = func() error { bt.restarts++; return nil }
	agentRunning = func() bool { return true }
	bundleInKubernetes = func() bool { return false }
	bundleConfig = func() (*config.Config, error) {
		if bt.standalone {
			return &config.Config{Standalone: true}, nil
		}
		return &config.Config{ServerURL: "https://dash.example", AgentToken: "t"}, nil
	}
	return bt
}

const testLists = `{"threat_feed":[{"ip":"192.0.2.9","cidr":null,"source":"spamhaus-drop"}],
"bot_fingerprints":[{"slug":"gptbot","name":"GPTBot","ua_pattern":"GPTBot","is_regex":false,"category":"ai-crawler","action":"log"}],
"waf_rules":[{"id":7,"category":"rce_attempt","pattern":"/bin/sh","target":"uri","is_regex":false}],
"malware_signatures":[{"signature_id":"sig-1","name":"Shell","pattern":"eval(base64_decode(","severity":"critical","type":"webshell","is_regex":false,"php_only":true}]}`

// writeBundle builds a bundle of version v into the test directory.
func (bt *bundleTest) writeBundle(t *testing.T, name string, v uint64, extra ...airgap.Source) string {
	t.Helper()
	sources := append([]airgap.Source{
		{File: airgap.File{Path: "lists/sync-lists.json", Kind: airgap.KindSyncLists}, Data: []byte(testLists)},
		{File: airgap.File{Path: "intel/threat_feeds.json", Kind: airgap.KindThreatFeeds}, Data: []byte(`{"fetched_at":"2026-12-20T00:00:00Z","items":[{"ip":null,"cidr":"198.51.100.0/24","source":"et"}]}`)},
		{File: airgap.File{Path: "yara/yara-forge-web.yar", Kind: airgap.KindYaraRules, Version: "20261220"}, Data: []byte("rule webshell_x { condition: true }\n")},
	}, extra...)
	path := filepath.Join(bt.dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := airgap.Build(f, bt.bundleKey, airgap.BuildOptions{Version: v, CreatedAt: bundleNow()}, sources); err != nil {
		t.Fatal(err)
	}
	return path
}

func binarySources(v string) []airgap.Source {
	name := "agent/infrafence-agent-" + runtime.GOOS + "-" + runtime.GOARCH
	return []airgap.Source{
		{File: airgap.File{Path: name, Kind: airgap.KindAgentBinary, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: v}, Data: []byte("binary " + v)},
		{File: airgap.File{Path: name + ".sig", Kind: airgap.KindAgentSignature}, Data: []byte("sig " + v)},
	}
}

func (bt *bundleTest) installLicence(t *testing.T, days int) {
	t.Helper()
	now := bundleNow()
	data, err := airgap.IssueLicence(bt.licenceKey, airgap.Licence{Org: "Example Defence", LicenceID: "L-7", Servers: 3,
		IssuedAt: now.Add(-60 * 24 * time.Hour), ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(airgap.LicencePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBundleImportStandaloneWithLicence(t *testing.T) {
	bt := setBundleTest(t)
	bt.standalone = true
	bt.installLicence(t, 90)
	// An earlier sync cache: its other fields and owner stay.
	if err := os.WriteFile(syncCachePath, []byte(`{"saved_at":1,"agent_id":0,"dashboard":"d","rules":[{"id":3,"type":"block","protocol":"all","ip_address":"192.0.2.50","ip_range":null,"country_code":null,"port":null,"status":"synced","reason":null,"priority":0}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	path := bt.writeBundle(t, "b1.ifbundle", 100, binarySources("99.0.0")...)
	var out bytes.Buffer
	if err := importBundle(path, true, &out); err != nil {
		t.Fatalf("import: %v\n%s", err, out.String())
	}

	var feed []map[string]any
	readJSON(t, threatFeedCache, &feed)
	if len(feed) != 1 || feed[0]["ip"] != "192.0.2.9" {
		t.Fatalf("threat feed cache %v", feed)
	}
	var fps []map[string]any
	readJSON(t, botFingerprintsCachePath, &fps)
	if len(fps) != 1 || fps[0]["ua_pattern"] != "GPTBot" {
		t.Fatalf("bot cache %v", fps)
	}
	var waf []map[string]any
	readJSON(t, wafRulesCachePath, &waf)
	if len(waf) != 1 || waf[0]["pattern"] != "/bin/sh" {
		t.Fatalf("waf cache %v", waf)
	}
	var sc syncCache
	readJSON(t, syncCachePath, &sc)
	if len(sc.MalwareSignatures) != 1 || sc.MalwareSignatures[0].SignatureID != "sig-1" || len(sc.Rules) != 1 || sc.Dashboard != "d" || sc.SavedAt != 1 {
		t.Fatalf("sync cache %+v", sc)
	}
	if lists, err := loadBundleLists(); err != nil || len(lists.WafRules) != 1 || len(lists.ThreatFeed) != 1 {
		t.Fatalf("bundle lists %+v %v", lists, err)
	}
	feeds, at := intel.LoadCache[map[string]any]("threat_feeds.json")
	if len(feeds) != 1 || at.Format("2006-01-02") != "2026-12-20" {
		t.Fatalf("downloaded feeds %v %v", feeds, at)
	}
	if bt.yara.calls != 1 || bt.yara.version != "20261220" {
		t.Fatalf("yara %+v", bt.yara)
	}
	if len(bt.binaries) != 1 || bt.binaries[0] != "99.0.0" {
		t.Fatalf("binaries %v", bt.binaries)
	}
	if bt.restarts != 0 {
		t.Fatalf("restarted %d times after the binary install (it restarts itself)", bt.restarts)
	}
	st, err := airgap.LoadState(airgap.StatePath)
	if err != nil || st.Version != 100 || len(st.Applied) != 4 || len(st.Refused) != 0 {
		t.Fatalf("state %+v %v", st, err)
	}

	// The same bundle again: allowed (binary skipped, lists again, restart).
	out.Reset()
	if err := importBundle(path, true, &out); err != nil {
		t.Fatalf("same bundle again: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "SKIPPED agent_binary 99.0.0") || bt.restarts != 1 {
		t.Fatalf("reimport: restarts %d\n%s", bt.restarts, out.String())
	}
	// An older bundle, and another bundle with the same version: refused,
	// nothing changed.
	older := bt.writeBundle(t, "b0.ifbundle", 99)
	if err := importBundle(older, true, &out); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("older bundle: %v", err)
	}
	other := bt.writeBundle(t, "b1b.ifbundle", 100, airgap.Source{File: airgap.File{Path: "intel/bot_fingerprints.json", Kind: airgap.KindBotList}, Data: []byte(`{"fetched_at":"2026-12-21T00:00:00Z","items":[{"slug":"x","name":"x","ua_pattern":"x","is_regex":false,"category":"seo","action":"log"}]}`)})
	if err := importBundle(other, true, &out); err == nil {
		t.Fatal("another bundle with the same version imported")
	}
	if _, err := os.Stat(filepath.Join(intel.CacheDir(), "bot_fingerprints.json")); !os.IsNotExist(err) {
		t.Fatal("a refused bundle changed a list")
	}
	if left, _ := os.ReadDir(bundleStagingDir); len(left) != 1 || left[0].Name() != "bundle.lock" {
		t.Fatalf("staging left: %v", left)
	}
}

func TestBundleLock(t *testing.T) {
	bt := setBundleTest(t)
	// A staging directory a killed import left goes at the next run.
	stale := filepath.Join(bundleStagingDir, "bundle-123456")
	os.MkdirAll(filepath.Join(stale, "x"), 0o700)
	keep := filepath.Join(bundleStagingDir, "bundle-notes")
	os.MkdirAll(keep, 0o700)
	unlock, err := lockBundles()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale staging directory kept")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("a directory that is not a staging one was removed")
	}
	// A second import meanwhile (flock is per open file: another process
	// or this one) is refused.
	path := bt.writeBundle(t, "b.ifbundle", 100)
	var out bytes.Buffer
	if err := importBundle(path, false, &out); err == nil || !strings.Contains(err.Error(), "another bundle import") {
		t.Fatalf("concurrent import: %v", err)
	}
	unlock()
	if err := importBundle(path, false, &out); err != nil {
		t.Fatalf("after unlock: %v\n%s", err, out.String())
	}
}

// The state is saved before anything is installed: an import stopped
// halfway leaves the floor at its bundle, marked incomplete.
func TestBundleStateSavedFirst(t *testing.T) {
	bt := setBundleTest(t)
	var seen *airgap.State
	installBundleBinary = func(_, _ string, _ []byte, _ string, _ updater.EventReporter) error {
		seen, _ = airgap.LoadState(airgap.StatePath)
		return errors.New("killed")
	}
	path := bt.writeBundle(t, "b.ifbundle", 100, binarySources("99.0.0")...)
	var out bytes.Buffer
	_ = importBundle(path, false, &out)
	if seen == nil || seen.Version != 100 || !seen.Incomplete || len(seen.Floors) != 1 {
		t.Fatalf("state during the import: %+v", seen)
	}
	st, _ := airgap.LoadState(airgap.StatePath)
	if st.Incomplete || len(st.Applied) == 0 {
		t.Fatalf("state after: %+v", st)
	}
}

func TestBundleImportStandaloneWithoutLicence(t *testing.T) {
	bt := setBundleTest(t)
	bt.standalone = true
	path := bt.writeBundle(t, "b.ifbundle", 5, binarySources("99.0.1")...)
	var out bytes.Buffer
	if err := importBundle(path, true, &out); err != nil {
		t.Fatalf("binary-only import: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "no licence installed") || !strings.Contains(out.String(), "REFUSED sync_lists") {
		t.Fatalf("no warning:\n%s", out.String())
	}
	// The security update is installed; no list is touched.
	if len(bt.binaries) != 1 {
		t.Fatalf("binary not installed without a licence: %v", bt.binaries)
	}
	for _, p := range []string{threatFeedCache, wafRulesCachePath, bundleListsPath, syncCachePath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s written without a licence", p)
		}
	}
	if bt.yara.calls != 0 || bt.restarts != 0 {
		t.Fatalf("yara %d restarts %d", bt.yara.calls, bt.restarts)
	}
	st, _ := airgap.LoadState(airgap.StatePath)
	if st == nil || len(st.Refused) != 3 {
		t.Fatalf("state %+v", st)
	}
	// An expired licence is the same; lists only: an error, nothing done.
	bt.installLicence(t, -1)
	listsOnly := bt.writeBundle(t, "b2.ifbundle", 6)
	out.Reset()
	if err := importBundle(listsOnly, true, &out); err == nil || !strings.Contains(out.String(), "expired") {
		t.Fatalf("expired licence: %v\n%s", err, out.String())
	}
}

// In Kubernetes the agent binary is never taken from a bundle (the pod runs
// the image's): it is skipped with a pointer to the image archive, the
// lists are imported, nothing fails.
func TestBundleImportKubernetesSkipsBinary(t *testing.T) {
	detect := bundleInKubernetes
	for _, standalone := range []bool{false, true} {
		bt := setBundleTest(t)
		bt.standalone = standalone
		if standalone {
			bt.installLicence(t, 90)
		}
		bundleInKubernetes = func() bool { return true }
		path := bt.writeBundle(t, "b.ifbundle", 100, binarySources("99.0.0")...)
		var out bytes.Buffer
		if err := importBundle(path, true, &out); err != nil {
			t.Fatalf("standalone=%v: %v\n%s", standalone, err, out.String())
		}
		if len(bt.binaries) != 0 {
			t.Fatalf("binary installed in Kubernetes: %v", bt.binaries)
		}
		for _, want := range []string{"SKIPPED agent_binary: this agent runs in Kubernetes", "infrafence-agent-image-<version>-<arch>.tar", "image.repository", "OK      sync_lists"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("standalone=%v: missing %q in:\n%s", standalone, want, out.String())
			}
		}
		if _, err := os.Stat(wafRulesCachePath); err != nil {
			t.Error("lists not installed in Kubernetes")
		}
		if st, _ := airgap.LoadState(airgap.StatePath); st.Version != 100 || st.Incomplete {
			t.Errorf("state: %+v", st)
		}
	}
	// The build tag alone counts: the real detection is true in a
	// Kubernetes build.
	if kubernetesBuild && !detect() {
		t.Error("Kubernetes build not detected")
	}
}

func TestBundleImportConnectedIgnoresLicence(t *testing.T) {
	bt := setBundleTest(t)
	path := bt.writeBundle(t, "b.ifbundle", 9)
	var out bytes.Buffer
	if err := importBundle(path, false, &out); err != nil {
		t.Fatalf("connected import: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "licence") || !strings.Contains(out.String(), "Restart the agent") || bt.restarts != 0 {
		t.Fatalf("connected:\n%s", out.String())
	}
	if _, err := os.Stat(wafRulesCachePath); err != nil {
		t.Fatal("lists not installed on a connected agent")
	}
}

func TestBundleImportRefusesTampered(t *testing.T) {
	bt := setBundleTest(t)
	path := bt.writeBundle(t, "b.ifbundle", 9)
	data, _ := os.ReadFile(path)
	// Another key's bundle.
	_, other, _ := airgap.GenerateKey()
	bt.bundleKey = other
	foreign := bt.writeBundle(t, "foreign.ifbundle", 10)
	var out bytes.Buffer
	if err := importBundle(foreign, true, &out); err == nil || !strings.Contains(err.Error(), "trusted") {
		t.Fatalf("foreign bundle: %v", err)
	}
	// A flipped byte in the compressed stream.
	data[len(data)/2] ^= 0xff
	bad := filepath.Join(bt.dir, "bad.ifbundle")
	if err := os.WriteFile(bad, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importBundle(bad, true, &out); err == nil {
		t.Fatal("corrupt bundle imported")
	}
	for _, p := range []string{threatFeedCache, wafRulesCachePath, bundleListsPath, airgap.StatePath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s written by a refused bundle", p)
		}
	}
	// A key file others may write is not trusted.
	if err := os.Chmod(airgap.ExtraBundleKeyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := importBundle(path, true, &out); err == nil || !strings.Contains(out.String(), "not trusted") {
		t.Fatalf("writable key file: %v\n%s", err, out.String())
	}
}

func TestBundleImportBadGeoIPFailsAlone(t *testing.T) {
	bt := setBundleTest(t)
	path := bt.writeBundle(t, "b.ifbundle", 9, airgap.Source{File: airgap.File{Path: "geoip/geoip-country.mmdb", Kind: airgap.KindGeoIP}, Data: []byte("not a database")})
	var out bytes.Buffer
	err := importBundle(path, true, &out)
	if err == nil || !strings.Contains(out.String(), "FAILED  geoip") {
		t.Fatalf("bad country database: %v\n%s", err, out.String())
	}
	if _, err := os.Stat(geoipBundlePath); !os.IsNotExist(err) {
		t.Fatal("bad country database installed")
	}
	if _, err := os.Stat(wafRulesCachePath); err != nil {
		t.Fatal("the other lists were not installed")
	}
}

func TestBundleVerifyChangesNothing(t *testing.T) {
	bt := setBundleTest(t)
	bt.standalone = true
	path := bt.writeBundle(t, "b.ifbundle", 9)
	var out bytes.Buffer
	if err := bundleVerifyCmd([]string{path}, &out); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !strings.Contains(out.String(), "Bundle verified") || !strings.Contains(out.String(), "WARNING: offline licence") {
		t.Fatalf("verify output:\n%s", out.String())
	}
	entries, _ := os.ReadDir(bt.dir)
	for _, e := range entries {
		switch e.Name() {
		case "b.ifbundle", "bundle-signing.pub", "state":
		default:
			t.Fatalf("verify wrote %s", e.Name())
		}
	}
}

func TestBundleBuildFromSyncCacheRoundTrip(t *testing.T) {
	bt := setBundleTest(t)
	// The online machine's caches.
	if err := applySyncLists([]byte(testLists)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(intel.CacheDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := intel.SaveCache("threat_feeds.json", []map[string]any{{"cidr": "203.0.113.0/24", "source": "et"}}); err != nil {
		t.Fatal(err)
	}
	keyPrefix := filepath.Join(bt.dir, "signing")
	var out bytes.Buffer
	if err := keygenCmd("bundle", []string{"--out", keyPrefix}, &out); err != nil {
		t.Fatal(err)
	}
	pubData, _ := os.ReadFile(keyPrefix + ".pub")
	if err := os.WriteFile(airgap.ExtraBundleKeyPath, pubData, 0o644); err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Join(bt.dir, "release")
	os.MkdirAll(agentDir, 0o755)
	os.WriteFile(filepath.Join(agentDir, "infrafence-agent-linux-amd64"), []byte("binary 99.1.0"), 0o755)
	os.WriteFile(filepath.Join(agentDir, "infrafence-agent-linux-amd64.sig"), []byte("sig 99.1.0"), 0o644)
	os.WriteFile(filepath.Join(agentDir, "README"), []byte("ignored"), 0o644)
	bundlePath := filepath.Join(bt.dir, "out.ifbundle")
	if err := bundleBuildCmd([]string{"--out", bundlePath, "--key", keyPrefix + ".key", "--from-sync-cache", "--agent-dir", agentDir, "--agent-version", "99.1.0"}, &out); err != nil {
		t.Fatalf("build: %v\n%s", err, out.String())
	}
	if err := bundleBuildCmd([]string{"--out", bundlePath, "--key", keyPrefix + ".key", "--from-sync-cache"}, &out); err == nil {
		t.Fatal("existing bundle overwritten")
	}
	if err := bundleBuildCmd([]string{"--out", bundlePath + "2", "--key", keyPrefix + ".key", "--agent-dir", agentDir}, &out); err == nil {
		t.Fatal("binaries without --agent-version")
	}

	// The air-gapped machine: empty caches, then the import.
	for _, p := range []string{threatFeedCache, botFingerprintsCachePath, wafRulesCachePath, syncCachePath, bundleListsPath, filepath.Join(intel.CacheDir(), "threat_feeds.json")} {
		os.Remove(p)
	}
	out.Reset()
	if err := importBundle(bundlePath, true, &out); err != nil {
		t.Fatalf("import: %v\n%s", err, out.String())
	}
	lists, err := loadBundleLists()
	if err != nil || len(lists.ThreatFeed) != 1 || len(lists.BotFingerprints) != 1 || len(lists.WafRules) != 1 || len(lists.MalwareSignatures) != 1 {
		t.Fatalf("lists %+v %v", lists, err)
	}
	if feeds, _ := intel.LoadCache[map[string]any]("threat_feeds.json"); len(feeds) != 1 {
		t.Fatalf("downloaded feeds %v", feeds)
	}
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && len(bt.binaries) != 1 {
		t.Fatalf("binary %v", bt.binaries)
	}
}

func TestLicenseCommands(t *testing.T) {
	bt := setBundleTest(t)
	keyPrefix := filepath.Join(bt.dir, "lic")
	var out bytes.Buffer
	if err := keygenCmd("license", []string{"--out", keyPrefix}, &out); err != nil {
		t.Fatal(err)
	}
	pubData, _ := os.ReadFile(keyPrefix + ".pub")
	pub, err := airgap.ParsePublicKey(pubData)
	if err != nil {
		t.Fatal(err)
	}
	trustedLicenceKeys = func() []airgap.Key { return []airgap.Key{{Name: "k", Pub: pub}} }
	licPath := filepath.Join(bt.dir, "customer.lic")
	if err := licenseIssueCmd([]string{"--key", keyPrefix + ".key", "--org", "Example Defence", "--id", "L-9", "--servers", "4", "--features", "airgap, Mesh,mesh", "--days", "365", "--out", licPath}, &out); err != nil {
		t.Fatal(err)
	}
	if code, _ := licenseShowCmd(nil, &out); code != 1 {
		t.Fatal("show without a licence: exit 0")
	}
	if !strings.Contains(out.String(), "features airgapped, mesh") {
		t.Fatalf("issue output:\n%s", out.String())
	}
	if err := licenseIssueCmd([]string{"--key", keyPrefix + ".key", "--org", "X", "--id", "Y", "--features", "mesh,fips", "--days", "1", "--out", licPath + "4"}, &out); err == nil || !strings.Contains(err.Error(), `unknown feature "fips"`) {
		t.Fatalf("unknown feature: %v", err)
	}
	if _, err := os.Stat(licPath + "4"); err == nil {
		t.Fatal("licence with an unknown feature written")
	}
	out.Reset()
	if err := licenseInstallCmd([]string{licPath}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Example Defence") || !strings.Contains(out.String(), "365 day(s) left") || !strings.Contains(out.String(), "not standalone") ||
		!strings.Contains(out.String(), "Features: airgapped, mesh") || !strings.Contains(out.String(), "Mesh:     yes") {
		t.Fatalf("install output:\n%s", out.String())
	}
	if fi, _ := os.Stat(airgap.LicencePath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("licence mode %v", fi.Mode())
	}
	out.Reset()
	code, err := licenseShowCmd([]string{"--json"}, &out)
	var sl statusLicence
	if err != nil || code != 0 || json.Unmarshal(out.Bytes(), &sl) != nil || !sl.Valid || sl.Servers != 4 || len(sl.Features) != 2 || *sl.DaysLeft != 365 {
		t.Fatalf("show --json: %d %v %s", code, err, out.String())
	}
	// A tampered licence is not installed (the installed one stays).
	data, _ := os.ReadFile(licPath)
	bad := filepath.Join(bt.dir, "bad.lic")
	os.WriteFile(bad, bytes.Replace(data, []byte(`"servers": 4`), []byte(`"servers": 400`), 1), 0o600)
	if err := licenseInstallCmd([]string{bad}, &out); err == nil {
		t.Fatal("tampered licence installed")
	}
	if err := licenseIssueCmd([]string{"--key", keyPrefix + ".key", "--org", "X", "--id", "Y", "--out", licPath + "2"}, &out); err == nil {
		t.Fatal("licence without expiry issued")
	}
	if err := licenseIssueCmd([]string{"--key", keyPrefix + ".key", "--org", "X", "--id", "Y", "--expires", "2027-06-30", "--out", licPath + "3"}, &out); err != nil {
		t.Fatal(err)
	}
}

func TestStatusStandaloneLicence(t *testing.T) {
	bt := setBundleTest(t)
	now := bundleNow()
	st := localStatus{Version: version, Kind: "server", PID: os.Getpid(), UpdatedAt: now, Mode: "protect", Connection: "standalone",
		Protection: statusProtection{Enabled: true}, Dashboard: statusDashboard{Online: true, LastSync: &now}}
	data, _ := json.Marshal(st)
	path := filepath.Join(bt.dir, "status.json")
	os.WriteFile(path, data, 0o600)
	old := statusProcessRunning
	statusProcessRunning = func(int) bool { return true }
	defer func() { statusProcessRunning = old }()

	var out, errOut bytes.Buffer
	code := runStatus(nil, path, &out, &errOut, now)
	if code != healthDegraded || !strings.Contains(out.String(), "STANDALONE") || !strings.Contains(out.String(), "Licence:       NONE VALID") ||
		!strings.Contains(out.String(), "protection continues") {
		t.Fatalf("no licence: code %d\n%s", code, out.String())
	}
	bt.installLicence(t, 20)
	if err := airgap.SaveState(airgap.StatePath, airgap.State{Version: 42, CreatedAt: now, ImportedAt: now, Refused: []string{"geoip"}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = runStatus(nil, path, &out, &errOut, now)
	if code != healthOK || !strings.Contains(out.String(), "Example Defence") || !strings.Contains(out.String(), "WARNING: renew it") || !strings.Contains(out.String(), "Last bundle:   version 42") {
		t.Fatalf("licence: code %d\n%s", code, out.String())
	}
	out.Reset()
	runStatus([]string{"--json"}, path, &out, &errOut, now)
	var got struct {
		Connection string        `json:"connection"`
		Licence    statusLicence `json:"licence"`
		Bundle     statusBundle  `json:"bundle"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Connection != "standalone" || !got.Licence.Valid || got.Bundle.Version != 42 {
		t.Fatalf("json: %v %s", err, out.String())
	}
	// A connected agent never shows a licence.
	st.Connection = "connected"
	data, _ = json.Marshal(st)
	os.WriteFile(path, data, 0o600)
	out.Reset()
	runStatus(nil, path, &out, &errOut, now)
	if strings.Contains(out.String(), "Licence") {
		t.Fatalf("connected agent shows a licence:\n%s", out.String())
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func TestStatusStandalonePolicyPending(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	st := localStatus{Version: version, Kind: "server", UpdatedAt: now, Mode: "protect", Connection: "standalone",
		Protection: statusProtection{Enabled: true}}
	var out bytes.Buffer
	printStatus(&out, st, statusHealth{State: "healthy"}, now)
	if !strings.Contains(out.String(), "policy pending") || strings.Contains(out.String(), "never") {
		t.Fatalf("before the first sync:\n%s", out.String())
	}
}

// A bundle whose sync lists lack the WAF rules keeps the rules an earlier
// bundle gave (bundle-lists.json is merged, not replaced).
func TestApplySyncListsMerges(t *testing.T) {
	setBundleTest(t)
	if err := applySyncLists([]byte(testLists)); err != nil {
		t.Fatal(err)
	}
	if err := applySyncLists([]byte(`{"threat_feed":[{"ip":"192.0.2.10","cidr":null,"source":"x"},{"ip":"192.0.2.11","cidr":null,"source":"x"}]}`)); err != nil {
		t.Fatal(err)
	}
	l, err := loadBundleLists()
	if err != nil {
		t.Fatal(err)
	}
	if len(l.ThreatFeed) != 2 || len(l.WafRules) != 1 || l.WafRules[0].Pattern != "/bin/sh" || len(l.BotFingerprints) != 1 || len(l.MalwareSignatures) != 1 {
		t.Fatalf("merged lists %+v", l)
	}
	// An unreadable file is replaced by the new lists.
	os.WriteFile(bundleListsPath, []byte("{"), 0o600)
	if err := applySyncLists([]byte(testLists)); err != nil {
		t.Fatal(err)
	}
	if l, err := loadBundleLists(); err != nil || len(l.WafRules) != 1 {
		t.Fatalf("%v %+v", err, l)
	}
}

func TestBundleListsRefusedFailClosed(t *testing.T) {
	bt := setBundleTest(t)
	bt.installLicence(t, 10)
	// A config that cannot be read: the lists are refused, the binary is not.
	bundleConfig = func() (*config.Config, error) { return nil, errors.New("unexpected end of JSON input") }
	path := bt.writeBundle(t, "b1.ifbundle", 100, binarySources("99.0.0")...)
	var out bytes.Buffer
	if err := importBundle(path, false, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "cannot tell whether this agent is standalone") || !strings.Contains(out.String(), "REFUSED sync_lists") ||
		len(bt.binaries) != 1 {
		t.Fatalf("config error:\n%s", out.String())
	}
	if _, err := os.Stat(threatFeedCache); !os.IsNotExist(err) {
		t.Fatal("lists installed although the config could not be read")
	}

	// A bundle made after the licence expired (the licence still valid on
	// this server's clock).
	bt.standalone = true
	bundleConfig = func() (*config.Config, error) { return &config.Config{Standalone: true}, nil }
	now := bundleNow
	bundleNow = func() time.Time { return now().Add(20 * 24 * time.Hour) }
	late := bt.writeBundle(t, "late.ifbundle", 200)
	bundleNow = now
	out.Reset()
	if err := importBundle(late, false, &out); err == nil || !strings.Contains(out.String(), "after the licence's expiry") {
		t.Fatalf("late bundle: %v\n%s", err, out.String())
	}
}
