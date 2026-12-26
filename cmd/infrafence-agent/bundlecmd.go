package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/config"
	"github.com/infrafence/infrafence-agent/internal/geoip"
	"github.com/infrafence/infrafence-agent/internal/intel"
	"github.com/infrafence/infrafence-agent/internal/kubernetes"
	"github.com/infrafence/infrafence-agent/internal/malware"
	"github.com/infrafence/infrafence-agent/internal/updater"
	"github.com/infrafence/infrafence-agent/internal/watcher"
)

// "infrafence-agent bundle": signed offline update bundles (internal/airgap)
// for servers without the network.
//
//	bundle import [--no-restart] <file>   verify, then install what it holds
//	bundle verify <file>                  verify only, change nothing
//	bundle build --out <file> --key <private key> [...]
//	bundle keygen --out <prefix>
//
// import checks the whole bundle (signature, every file's SHA-256, the
// limits, a downgrade) before it touches anything, then swaps each payload
// atomically into the place the agent already reads it from:
//
//	sync_lists    bundleListsPath, and the caches of the sync's lists: the
//	              threat feed (threatFeedCache), the bot fingerprints and
//	              WAF rules (/etc/infrafence/*.json), the malware signatures
//	              (in the sync cache)
//	threat_feeds  /etc/infrafence/intel/threat_feeds.json
//	bot_list      /etc/infrafence/intel/bot_fingerprints.json
//	yara_rules    /etc/infrafence/yara-rules/yara-forge-web.yar
//	geoip         /etc/infrafence/geoip-country.mmdb
//	agent_binary  through the updater's install and rollback path; never
//	              in Kubernetes (bundleInKubernetes): the agent runs from
//	              its container image there, updated by loading the
//	              release's image archive into a registry (docs/airgapped.md)
//
// and restarts the running agent so it loads them. On a standalone agent
// the lists, rules and signatures need a valid offline licence; without
// one they are refused with a warning (agent binaries are still installed:
// security updates never wait for a licence) and protection goes on with
// what it has. A connected agent imports without a licence.

// Places the import writes to; replaced in tests.
var (
	bundleStagingDir         = "/var/lib/infrafence"
	botFingerprintsCachePath = "/etc/infrafence/bot_fingerprints.json"
	wafRulesCachePath        = "/etc/infrafence/waf_rules.json"
	geoipBundlePath          = geoip.DefaultPath
	bundleYara               = func() yaraInstaller { return malware.NewYaraScanner() }
	installBundleBinary      = updater.InstallBundleBinary
	restartAgent             = updater.RestartAgent
	bundleConfig             = config.LoadAny
	bundleNow                = time.Now
	agentRunning             = agentRunningNow
	trustedLicenceKeys       = airgap.LicenceKeys
	bundleInKubernetes       = func() bool { return kubernetesBuild || updater.IsKubernetes() || kubernetes.IsRunningInK8s() }
)

type yaraInstaller interface {
	InstallForgeRules(ctx context.Context, rules, version string) (int, error)
}

func cmdBundle(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, bundleUsage)
		os.Exit(2)
	}
	var err error
	switch args[0] {
	case "import":
		err = bundleImportCmd(args[1:], os.Stdout)
	case "verify":
		err = bundleVerifyCmd(args[1:], os.Stdout)
	case "build":
		err = bundleBuildCmd(args[1:], os.Stdout)
	case "keygen":
		err = keygenCmd("bundle", args[1:], os.Stdout)
	default:
		fmt.Fprintln(os.Stderr, bundleUsage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "infrafence-agent bundle %s: %v\n", args[0], err)
		os.Exit(1)
	}
}

const bundleUsage = `usage:
  infrafence-agent bundle import [--no-restart] <file.ifbundle>
  infrafence-agent bundle verify <file.ifbundle>
  infrafence-agent bundle build --out <file.ifbundle> --key <private key file> [--version N]
        [--min-agent-version x.y.z] [--from-sync-cache] [--agent-dir dir --agent-version x.y.z]
        [--yara dir] [--geoip file]
  infrafence-agent bundle keygen --out <prefix>     writes <prefix>.key (0600) and <prefix>.pub`

// ── import and verify ─────────────────────────────────────────────────

// staleStaging names the staging directories airgap.Open makes.
var staleStaging = regexp.MustCompile(`^bundle-[0-9]+$`)

// lockBundles takes the bundle lock (flock on bundleStagingDir/bundle.lock,
// across processes) for a whole import or verify, and removes the staging
// directories an earlier run left (killed before its cleanup): with the
// lock held no other run uses them.
func lockBundles() (func(), error) {
	if err := os.MkdirAll(bundleStagingDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(bundleStagingDir, "bundle.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another bundle import or verify is running: try again when it ends")
	}
	if entries, err := os.ReadDir(bundleStagingDir); err == nil {
		for _, e := range entries {
			if e.IsDir() && staleStaging.MatchString(e.Name()) {
				_ = os.RemoveAll(filepath.Join(bundleStagingDir, e.Name()))
			}
		}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func bundleImportCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("bundle import", flag.ContinueOnError)
	noRestart := fs.Bool("no-restart", false, "do not restart the agent after installing lists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("one bundle file expected\n" + bundleUsage)
	}
	return importBundle(fs.Arg(0), !*noRestart, out)
}

func bundleVerifyCmd(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("one bundle file expected\n" + bundleUsage)
	}
	unlock, err := lockBundles()
	if err != nil {
		return err
	}
	defer unlock()
	b, _, err := openBundle(args[0], out)
	if err != nil {
		return err
	}
	defer b.Close()
	printBundle(out, b)
	last, err := airgap.LoadState(airgap.StatePath)
	if err == nil {
		err = airgap.CheckDowngrade(last, b.Manifest, b.ManifestSHA256, b.Key.ID(), bundleNow())
	}
	if err != nil {
		return err
	}
	if lic := listsRefusal(b.Manifest); lic != "" {
		fmt.Fprintf(out, "WARNING: %s\n", lic)
	}
	fmt.Fprintln(out, "Bundle verified: signature and every file match. Nothing was changed.")
	return nil
}

// openBundle opens and verifies the bundle at path (staged under
// bundleStagingDir) and checks the agent is recent enough for it.
func openBundle(path string, out io.Writer) (*airgap.Bundle, []airgap.Key, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > airgap.MaxArchiveBytes {
		return nil, nil, fmt.Errorf("%s is %d bytes, a bundle is at most %d", path, st.Size(), int64(airgap.MaxArchiveBytes))
	}
	keys, kerr := airgap.BundleKeys()
	if kerr != nil {
		fmt.Fprintf(out, "WARNING: %v (only the built-in keys are trusted)\n", kerr)
	}
	if err := os.MkdirAll(bundleStagingDir, 0o700); err != nil {
		return nil, nil, err
	}
	b, err := airgap.Open(f, keys, bundleStagingDir)
	if err != nil {
		return nil, nil, err
	}
	if m := b.Manifest.MinAgentVersion; m != "" && updater.IsNewer(version, m) {
		b.Close()
		return nil, nil, fmt.Errorf("the bundle needs agent %s or later, this is %s", m, version)
	}
	return b, keys, nil
}

func printBundle(out io.Writer, b *airgap.Bundle) {
	m := b.Manifest
	fmt.Fprintf(out, "Bundle version %d, created %s, signed by %s (key %s)\n", m.Version, m.CreatedAt.UTC().Format(time.RFC3339), b.Key.Name, b.Key.ID())
	if m.MinAgentVersion != "" {
		fmt.Fprintf(out, "  needs agent %s or later\n", m.MinAgentVersion)
	}
	for _, f := range m.Files {
		line := fmt.Sprintf("  %-14s %-46s %10d bytes", f.Kind, f.Path, f.Size)
		if f.Version != "" {
			line += "  version " + f.Version
		}
		if f.OS != "" {
			line += "  " + f.OS + "/" + f.Arch
		}
		fmt.Fprintln(out, line)
	}
}

// listsRefusal says why lists cannot be imported here ("" when they can):
// only a standalone agent needs a valid licence.
// A config that cannot be read refuses them too (it may be a standalone
// one), and so does a licence that had expired when the bundle was made.
func listsRefusal(m airgap.Manifest) string {
	const tail = ". New lists, rules and signatures are not imported on a standalone agent without a valid licence " +
		"(agent updates are; protection goes on with the lists it has)."
	cfg, err := bundleConfig()
	if err != nil {
		return fmt.Sprintf("config %s: %v: cannot tell whether this agent is standalone%s", config.Path(), err, tail)
	}
	if cfg == nil || !cfg.Standalone {
		return ""
	}
	st := airgap.CheckLicence(airgap.LicencePath, trustedLicenceKeys(), bundleNow())
	if !st.Valid {
		return "offline licence: " + st.Problem + tail + " Install one with: infrafence-agent license install <file>"
	}
	if m.CreatedAt.After(st.Licence.ExpiresAt) {
		return fmt.Sprintf("offline licence: the bundle was made %s, after the licence's expiry (%s)%s",
			m.CreatedAt.UTC().Format("2006-01-02"), st.Licence.ExpiresAt.UTC().Format("2006-01-02"), tail)
	}
	return ""
}

func importBundle(path string, restart bool, out io.Writer) error {
	unlock, err := lockBundles()
	if err != nil {
		return err
	}
	defer unlock()
	b, _, err := openBundle(path, out)
	if err != nil {
		return err
	}
	defer b.Close()
	printBundle(out, b)
	last, err := airgap.LoadState(airgap.StatePath)
	if err != nil {
		return fmt.Errorf("%v: refusing to import without knowing the last bundle (check it, or remove it to accept any version)", err)
	}
	if err := airgap.CheckDowngrade(last, b.Manifest, b.ManifestSHA256, b.Key.ID(), bundleNow()); err != nil {
		return err
	}
	// The floor first: an import stopped halfway never leaves files newer
	// than the floor says (the same bundle can be imported again).
	st := last.Started(b.Manifest, b.ManifestSHA256, b.Key.ID(), bundleNow())
	if err := airgap.SaveState(airgap.StatePath, st); err != nil {
		return fmt.Errorf("%s: %w: nothing was installed", airgap.StatePath, err)
	}

	refusal := listsRefusal(b.Manifest)
	if refusal != "" {
		fmt.Fprintf(out, "WARNING: %s\n", refusal)
	}
	var applied, refused, failed []string
	note := func(what string, err error) {
		if err != nil {
			failed = append(failed, what)
			fmt.Fprintf(out, "  FAILED  %s: %v (what was there stays)\n", what, err)
			return
		}
		applied = append(applied, what)
		fmt.Fprintf(out, "  OK      %s\n", what)
	}
	listsChanged := false
	for _, f := range b.Manifest.Files {
		if f.Kind == airgap.KindAgentBinary || f.Kind == airgap.KindAgentSignature {
			continue
		}
		what := f.Kind
		if f.Version != "" {
			what += " " + f.Version
		}
		if refusal != "" {
			refused = append(refused, what)
			fmt.Fprintf(out, "  REFUSED %s: see the warning above\n", what)
			continue
		}
		err := applyBundleFile(b, f)
		note(what, err)
		if err == nil {
			listsChanged = true
		}
	}

	// The agent binary last: installing it restarts the agent.
	binaryRestarted := false
	if len(b.Files(airgap.KindAgentBinary)) > 0 && bundleInKubernetes() {
		// Replacing the binary inside a container is lost at the next pod
		// start, and the image's binary is the signed one.
		fmt.Fprintf(out, "  SKIPPED agent_binary: %s\n", bundleK8sBinaryNote)
	} else if bin, ok := bundleBinaryFor(b, runtime.GOOS, runtime.GOARCH); ok {
		what := "agent_binary " + bin.Version
		sigFile, _ := b.Lookup(bin.Path + ".sig")
		data, err := os.ReadFile(b.Path(bin))
		var sig []byte
		if err == nil {
			sig, err = b.ReadFile(sigFile)
		}
		if err == nil {
			err = installBundleBinary(version, bin.Version, data, string(sig), func(event, severity string, details map[string]string) {
				if event == "update_failed" {
					fmt.Fprintf(out, "  update failed: %s %s\n", details["reason"], statusText(details["error"], statusTextMax))
				}
			})
		}
		switch {
		case errors.Is(err, updater.ErrNotNewer):
			fmt.Fprintf(out, "  SKIPPED %s: this agent is %s\n", what, version)
		default:
			note(what, err)
			binaryRestarted = err == nil
		}
	} else if len(b.Files(airgap.KindAgentBinary)) > 0 {
		fmt.Fprintf(out, "  SKIPPED agent_binary: none for %s/%s in the bundle\n", runtime.GOOS, runtime.GOARCH)
	}

	st.Applied, st.Refused, st.Incomplete = applied, refused, false
	if err := airgap.SaveState(airgap.StatePath, st); err != nil {
		fmt.Fprintf(out, "WARNING: %s not saved: %v\n", airgap.StatePath, err)
	}

	switch {
	case binaryRestarted:
		fmt.Fprintln(out, "The new agent was installed and the service restarted.")
	case !listsChanged:
	case !restart:
		fmt.Fprintln(out, "Restart the agent to load the new lists: systemctl restart infrafence-agent")
	case agentRunning():
		if err := restartAgent(); err != nil {
			fmt.Fprintf(out, "WARNING: the agent was not restarted (%v): restart it to load the new lists\n", err)
		} else {
			fmt.Fprintln(out, "The agent was restarted to load the new lists.")
		}
	default:
		fmt.Fprintln(out, "The agent is not running: it loads the new lists when it starts.")
	}
	fmt.Fprintf(out, "Imported bundle version %d: %d installed, %d refused, %d failed.\n", st.Version, len(applied), len(refused), len(failed))
	if len(failed) > 0 {
		return fmt.Errorf("%d part(s) not installed: %s", len(failed), strings.Join(failed, ", "))
	}
	if len(applied) == 0 && len(refused) > 0 {
		return errors.New("nothing installed: no valid licence for the lists in this bundle")
	}
	return nil
}

// bundleK8sBinaryNote: why a Kubernetes agent takes no binary from a bundle.
const bundleK8sBinaryNote = "this agent runs in Kubernetes from its container image, which a bundle cannot replace. " +
	"Load the release's image archive (infrafence-agent-image-<version>-<arch>.tar) into your registry and set the " +
	"Helm values image.repository and image.tag (docs/airgapped.md, \"Kubernetes\"). Lists, rules and signatures are handled as usual."

// agentRunningNow: the agent's status file is fresh and its process alive.
func agentRunningNow() bool {
	data, err := os.ReadFile(statusFilePath())
	if err != nil {
		return false
	}
	var st localStatus
	if json.Unmarshal(data, &st) != nil {
		return false
	}
	return time.Since(st.UpdatedAt) <= statusStaleAfter && statusProcessRunning(st.PID)
}

// bundleBinaryFor is the bundle's agent binary for goos/goarch.
func bundleBinaryFor(b *airgap.Bundle, goos, goarch string) (airgap.File, bool) {
	for _, f := range b.Files(airgap.KindAgentBinary) {
		if f.OS == goos && f.Arch == goarch {
			return f, true
		}
	}
	return airgap.File{}, false
}

// applyBundleFile installs one verified payload.
func applyBundleFile(b *airgap.Bundle, f airgap.File) error {
	switch f.Kind {
	case airgap.KindSyncLists:
		data, err := b.ReadFile(f)
		if err != nil {
			return err
		}
		return applySyncLists(data)
	case airgap.KindThreatFeeds:
		data, err := b.ReadFile(f)
		if err != nil {
			return err
		}
		return applyIntelCache[api.ThreatEntry](data, "threat_feeds.json")
	case airgap.KindBotList:
		data, err := b.ReadFile(f)
		if err != nil {
			return err
		}
		return applyIntelCache[watcher.BotFingerprintInput](data, "bot_fingerprints.json")
	case airgap.KindYaraRules:
		data, err := b.ReadFile(f)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, err = bundleYara().InstallForgeRules(ctx, string(data), f.Version)
		return err
	case airgap.KindGeoIP:
		return applyGeoIP(b.Path(f))
	}
	return fmt.Errorf("unknown kind %q", f.Kind)
}

// applySyncLists installs the sync's lists: each list into the cache the
// agent loads at start, and into bundleListsPath for a standalone agent's
// local sync, merged there: a list this bundle does not carry (or carries
// empty) keeps the one an earlier bundle gave.
func applySyncLists(data []byte) error {
	var l bundleSyncLists
	if err := json.Unmarshal(data, &l); err != nil {
		return fmt.Errorf("lists: %w", err)
	}
	if len(l.ThreatFeed)+len(l.BotFingerprints)+len(l.WafRules)+len(l.MalwareSignatures) == 0 {
		return errors.New("lists: all empty")
	}
	if len(l.ThreatFeed) > 0 {
		if err := writeFileAtomic(threatFeedCache, l.ThreatFeed); err != nil {
			return err
		}
	}
	if len(l.BotFingerprints) > 0 {
		fps := make([]watcher.BotFingerprintInput, len(l.BotFingerprints))
		for i, fp := range l.BotFingerprints {
			fps[i] = watcher.BotFingerprintInput{Slug: fp.Slug, Name: fp.Name, Pattern: fp.Pattern, IsRegex: fp.IsRegex, Category: fp.Category, Action: fp.Action}
		}
		if err := writeFileAtomic(botFingerprintsCachePath, fps); err != nil {
			return err
		}
	}
	if len(l.WafRules) > 0 {
		rules := make([]watcher.WafRuleInput, len(l.WafRules))
		for i, r := range l.WafRules {
			rules[i] = watcher.WafRuleInput{ID: r.ID, Category: r.Category, Pattern: r.Pattern, Target: r.Target, IsRegex: r.IsRegex, CVE: r.CVE}
		}
		if err := writeFileAtomic(wafRulesCachePath, rules); err != nil {
			return err
		}
	}
	if len(l.MalwareSignatures) > 0 {
		if err := setCachedMalwareSignatures(l.MalwareSignatures); err != nil {
			return err
		}
	}
	merged, err := loadBundleLists()
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: %v: replaced by this bundle's lists\n", err)
		merged = bundleSyncLists{}
	}
	if len(l.ThreatFeed) > 0 {
		merged.ThreatFeed = l.ThreatFeed
	}
	if len(l.BotFingerprints) > 0 {
		merged.BotFingerprints = l.BotFingerprints
	}
	if len(l.WafRules) > 0 {
		merged.WafRules = l.WafRules
	}
	if len(l.MalwareSignatures) > 0 {
		merged.MalwareSignatures = l.MalwareSignatures
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	return airgap.WriteFileAtomic(bundleListsPath, out, 0o600)
}

// setCachedMalwareSignatures replaces the malware signatures in the sync
// cache file, keeping everything else in it as it is (its owner too).
func setCachedMalwareSignatures(sigs []api.MalwareSyncSignature) error {
	doc := map[string]json.RawMessage{}
	if data, err := os.ReadFile(syncCachePath); err == nil {
		if err := json.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", syncCachePath, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	raw, err := json.Marshal(sigs)
	if err != nil {
		return err
	}
	doc["malware_signatures"] = raw
	if _, ok := doc["saved_at"]; !ok {
		doc["saved_at"] = json.RawMessage(strconv.FormatInt(bundleNow().Unix(), 10))
	}
	return writeFileAtomic(syncCachePath, doc)
}

// applyIntelCache installs a list in the agent's download cache format
// (its fetched_at is the list's real age, kept as it came).
func applyIntelCache[T any](data []byte, name string) error {
	var c struct {
		FetchedAt time.Time `json:"fetched_at"`
		Items     []T       `json:"items"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if len(c.Items) == 0 || c.FetchedAt.IsZero() {
		return fmt.Errorf("%s: empty list or no date", name)
	}
	return airgap.WriteFileAtomic(filepath.Join(intel.CacheDir(), name), data, 0o600)
}

// applyGeoIP installs a country database once it passes the agent's own
// check (geoip.Check, as for a download).
func applyGeoIP(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, geoip.MaxSize+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(data) > geoip.MaxSize {
		return fmt.Errorf("country database larger than %d MB", geoip.MaxSize>>20)
	}
	if _, err := geoip.Check(data); err != nil {
		return fmt.Errorf("country database refused: %w", err)
	}
	return airgap.WriteFileAtomic(geoipBundlePath, data, 0o644)
}

// ── build and keygen ──────────────────────────────────────────────────

var agentBinaryName = regexp.MustCompile(`^infrafence-agent-(linux|freebsd)-(amd64|arm64)$`)

func bundleBuildCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("bundle build", flag.ContinueOnError)
	outPath := fs.String("out", "", "bundle file to write")
	keyPath := fs.String("key", "", "Ed25519 private key file (bundle keygen)")
	ver := fs.Uint64("version", 0, "bundle version (default: the UTC time as YYYYMMDDHHMMSS)")
	minAgent := fs.String("min-agent-version", "", "oldest agent that may import it")
	fromCache := fs.Bool("from-sync-cache", false, "the lists this (online) agent has in its caches")
	agentDir := fs.String("agent-dir", "", "directory with infrafence-agent-<os>-<arch> and their .sig files")
	agentVersion := fs.String("agent-version", "", "version of the binaries in --agent-dir")
	yaraDir := fs.String("yara", "", "YARA rules directory (with yara-forge-web.yar)")
	geoPath := fs.String("geoip", "", "country database (.mmdb)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outPath == "" || *keyPath == "" || fs.NArg() != 0 {
		return errors.New("--out and --key are required\n" + bundleUsage)
	}
	priv, err := airgap.ReadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	var sources []airgap.Source
	if *fromCache {
		s, err := syncCacheSources()
		if err != nil {
			return err
		}
		sources = append(sources, s...)
	}
	if *agentDir != "" {
		s, err := agentSources(*agentDir, *agentVersion)
		if err != nil {
			return err
		}
		sources = append(sources, s...)
	}
	if *yaraDir != "" {
		rules := filepath.Join(*yaraDir, malware.ForgeRulesFile)
		if _, err := os.Stat(rules); err != nil {
			return fmt.Errorf("--yara: %w", err)
		}
		v, _ := os.ReadFile(filepath.Join(*yaraDir, malware.ForgeVersionFile))
		sources = append(sources, airgap.Source{File: airgap.File{Path: "yara/" + malware.ForgeRulesFile, Kind: airgap.KindYaraRules, Version: strings.TrimSpace(string(v))}, FromPath: rules})
	}
	if *geoPath != "" {
		data, err := os.ReadFile(*geoPath)
		if err != nil {
			return err
		}
		if _, err := geoip.Check(data); err != nil {
			return fmt.Errorf("--geoip: %w", err)
		}
		sources = append(sources, airgap.Source{File: airgap.File{Path: "geoip/geoip-country.mmdb", Kind: airgap.KindGeoIP}, Data: data})
	}
	if len(sources) == 0 {
		return errors.New("nothing to put in the bundle: give --from-sync-cache, --agent-dir, --yara or --geoip")
	}
	if *ver == 0 {
		*ver, _ = strconv.ParseUint(bundleNow().UTC().Format("20060102150405"), 10, 64)
	}
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	m, err := airgap.Build(f, priv, airgap.BuildOptions{Version: *ver, CreatedAt: bundleNow(), MinAgentVersion: *minAgent}, sources)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*outPath)
		return err
	}
	fmt.Fprintf(out, "Wrote %s: bundle version %d, %d file(s), signed with key %s\n", *outPath, m.Version, len(m.Files), m.KeyID)
	for _, f := range m.Files {
		fmt.Fprintf(out, "  %-14s %s (%d bytes)\n", f.Kind, f.Path, f.Size)
	}
	return nil
}

// syncCacheSources collects the lists this agent has: the sync's (threat
// feed, bot fingerprints, WAF rules, malware signatures) and the downloaded
// threat feeds and bot lists.
func syncCacheSources() ([]airgap.Source, error) {
	var l bundleSyncLists
	l.ThreatFeed = loadThreatFeedCache()
	if data, err := os.ReadFile(botFingerprintsCachePath); err == nil {
		var fps []watcher.BotFingerprintInput
		if json.Unmarshal(data, &fps) == nil {
			for _, fp := range fps {
				l.BotFingerprints = append(l.BotFingerprints, api.BotFingerprint{Slug: fp.Slug, Name: fp.Name, Pattern: fp.Pattern, IsRegex: fp.IsRegex, Category: fp.Category, Action: fp.Action})
			}
		}
	}
	if data, err := os.ReadFile(wafRulesCachePath); err == nil {
		var rules []watcher.WafRuleInput
		if json.Unmarshal(data, &rules) == nil {
			for _, r := range rules {
				l.WafRules = append(l.WafRules, api.WafRule{ID: r.ID, Category: r.Category, Pattern: r.Pattern, Target: r.Target, IsRegex: r.IsRegex, CVE: r.CVE})
			}
		}
	}
	if data, err := os.ReadFile(syncCachePath); err == nil {
		var c syncCache
		if json.Unmarshal(data, &c) == nil {
			l.MalwareSignatures = c.MalwareSignatures
		}
	}
	var sources []airgap.Source
	if len(l.ThreatFeed)+len(l.BotFingerprints)+len(l.WafRules)+len(l.MalwareSignatures) > 0 {
		data, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		sources = append(sources, airgap.Source{File: airgap.File{Path: "lists/sync-lists.json", Kind: airgap.KindSyncLists}, Data: data})
	}
	for _, c := range []struct{ name, kind string }{{"threat_feeds.json", airgap.KindThreatFeeds}, {"bot_fingerprints.json", airgap.KindBotList}} {
		p := filepath.Join(intel.CacheDir(), c.name)
		if _, err := os.Stat(p); err == nil {
			sources = append(sources, airgap.Source{File: airgap.File{Path: "intel/" + c.name, Kind: c.kind}, FromPath: p})
		}
	}
	if len(sources) == 0 {
		return nil, errors.New("--from-sync-cache: no list found in this agent's caches")
	}
	return sources, nil
}

// agentSources takes the release binaries in dir with their signatures.
func agentSources(dir, ver string) ([]airgap.Source, error) {
	if ver == "" {
		return nil, errors.New("--agent-dir needs --agent-version")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var sources []airgap.Source
	for _, e := range entries {
		m := agentBinaryName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		bin := filepath.Join(dir, e.Name())
		sig := bin + ".sig"
		if _, err := os.Stat(sig); err != nil {
			return nil, fmt.Errorf("%s has no release signature %s", bin, sig)
		}
		sources = append(sources,
			airgap.Source{File: airgap.File{Path: "agent/" + e.Name(), Kind: airgap.KindAgentBinary, OS: m[1], Arch: m[2], Version: ver}, FromPath: bin},
			airgap.Source{File: airgap.File{Path: "agent/" + e.Name() + ".sig", Kind: airgap.KindAgentSignature}, FromPath: sig})
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("no infrafence-agent-<os>-<arch> binary in %s", dir)
	}
	return sources, nil
}

// keygenCmd writes a new Ed25519 key pair for bundles or licences.
func keygenCmd(what string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(what+" keygen", flag.ContinueOnError)
	prefix := fs.String("out", "", "writes <prefix>.key (private, 0600) and <prefix>.pub")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *prefix == "" || fs.NArg() != 0 {
		return errors.New("--out <prefix> is required")
	}
	pub, err := airgap.WriteKeyPair(*prefix+".key", *prefix+".pub")
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Wrote %s.key (private: keep it offline) and %s.pub\n", *prefix, *prefix)
	fmt.Fprintf(out, "Key id %s; public key (base64, for internal/airgap/keys.go): %s\n", airgap.KeyID(pub), base64.StdEncoding.EncodeToString(pub))
	return nil
}

// bundleStatus is the last import, for the status.
func bundleStatus() *statusBundle {
	st, err := airgap.LoadState(airgap.StatePath)
	if err != nil || st == nil {
		return nil
	}
	applied := append([]string(nil), st.Applied...)
	sort.Strings(applied)
	return &statusBundle{Version: st.Version, CreatedAt: timePtr(st.CreatedAt), ImportedAt: timePtr(st.ImportedAt), Applied: applied, Refused: st.Refused, Incomplete: st.Incomplete}
}
