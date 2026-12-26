package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/airgap"
	"github.com/infrafence/infrafence-agent/internal/updater"
)

// fakePkg plays pkg(8), tar, service and the agent binaries for
// installBundlePkg.
type fakePkg struct {
	t         *testing.T
	installed string // version pkg has installed
	query     string // pkg query -F answer
	newCheck  string // version the package's binary reports
	createErr bool
	addErr    bool
	starts    bool // the restarted agent writes its status
	enabled   bool
	calls     []string
}

func (p *fakePkg) run(_ context.Context, name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	p.calls = append(p.calls, call)
	switch {
	case name == pkgTool && args[0] == "query" && args[1] == "-F":
		return []byte(p.query + "\n"), nil
	case name == pkgTool && args[0] == "query":
		return []byte(p.installed + "\n"), nil
	case name == tarTool:
		dir := args[len(args)-1]
		bin := filepath.Join(dir, strings.TrimPrefix(applianceBinary, "/"))
		os.MkdirAll(filepath.Dir(bin), 0o755)
		return nil, os.WriteFile(bin, []byte("new"), 0o755)
	case strings.HasSuffix(name, "infrafence-agent") && name != applianceBinary:
		return []byte("infrafence-agent v" + p.newCheck + " OK\n"), nil
	case name == applianceBinary:
		return []byte("infrafence-agent v" + p.installed + " OK\n"), nil
	case name == pkgTool && args[0] == "create":
		if p.createErr {
			return []byte("pkg: cannot create"), errors.New("exit status 1")
		}
		return nil, os.WriteFile(filepath.Join(args[2], pkgName+"-"+p.installed+".pkg"), []byte("old pkg"), 0o644)
	case name == pkgTool && args[0] == "add":
		if p.addErr && args[len(args)-2] != "-f" {
			return []byte("pkg: failed"), errors.New("exit status 1")
		}
		if args[len(args)-2] == "-f" {
			p.installed = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(args[len(args)-1]), pkgName+"-"), ".pkg")
		} else {
			p.installed = p.newCheck
		}
		return nil, nil
	case name == serviceTool && args[1] == "enabled":
		if !p.enabled {
			return nil, errors.New("exit status 1")
		}
		return nil, nil
	case name == serviceTool && args[1] == "restart":
		if p.starts {
			data, _ := json.Marshal(localStatus{Version: p.installed, PID: os.Getpid(), UpdatedAt: time.Now().UTC()})
			os.MkdirAll(filepath.Dir(statusFilePath()), 0o750)
			os.WriteFile(statusFilePath(), data, 0o640)
		}
		return nil, nil
	}
	p.t.Fatalf("unexpected command %s", call)
	return nil, nil
}

func (p *fakePkg) called(prefix string) int {
	n := 0
	for _, c := range p.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func setPkgTest(t *testing.T) *fakePkg {
	t.Helper()
	dir := t.TempDir()
	oldExec, oldBin, oldWait, oldPoll, oldSleep := pkgExec, applianceBinary, pkgStartWait, pkgStartPoll, pkgSleep
	oldState, oldStaging, oldStatus := applianceStateDir, bundleStagingDir, localStatusPath
	t.Cleanup(func() {
		pkgExec, applianceBinary, pkgStartWait, pkgStartPoll, pkgSleep = oldExec, oldBin, oldWait, oldPoll, oldSleep
		applianceStateDir, bundleStagingDir, localStatusPath = oldState, oldStaging, oldStatus
	})
	applianceStateDir = filepath.Join(dir, "db")
	bundleStagingDir = applianceStateDir
	localStatusPath = filepath.Join(dir, "status.json")
	applianceBinary = filepath.Join(dir, "sbin", "infrafence-agent")
	os.MkdirAll(filepath.Dir(applianceBinary), 0o755)
	os.WriteFile(applianceBinary, []byte("old binary"), 0o755)
	pkgStartWait, pkgStartPoll = 50*time.Millisecond, time.Millisecond
	pkgSleep = func(d time.Duration) { time.Sleep(d) }
	p := &fakePkg{t: t, installed: "1.0.54", query: "infrafence-agent\t1.0.55\tFreeBSD:*:amd64", newCheck: "1.0.55", starts: true, enabled: true}
	pkgExec = p.run
	return p
}

func TestInstallBundlePkg(t *testing.T) {
	p := setPkgTest(t)
	var out bytes.Buffer
	if err := installBundlePkg("1.0.54", "1.0.55", "amd64", "/media/x.pkg", &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if p.installed != "1.0.55" || p.called(pkgTool+" add -I /media/x.pkg") != 1 || p.called(serviceTool+" infrafence restart") != 1 {
		t.Fatalf("%v", p.calls)
	}
	// The rollback copy was made before the install, and staging is gone.
	if _, err := os.Stat(filepath.Join(pkgRollbackDir(), "infrafence-agent-1.0.54.pkg")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(pkgRollbackDir(), "infrafence-agent.bak")); string(data) != "old binary" {
		t.Fatalf("binary copy %q", data)
	}
	if left, _ := filepath.Glob(filepath.Join(bundleStagingDir, "pkgcheck-*")); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

// A package that is not what the manifest says changes nothing.
func TestInstallBundlePkgRefusedBeforeAnyChange(t *testing.T) {
	for name, tc := range map[string]struct{ query, check, arch string }{
		"other package": {query: "nginx\t1.0.55\tFreeBSD:*:amd64", check: "1.0.55", arch: "amd64"},
		"other version": {query: "infrafence-agent\t1.0.56\tFreeBSD:*:amd64", check: "1.0.55", arch: "amd64"},
		"other arch":    {query: "infrafence-agent\t1.0.55\tFreeBSD:*:amd64", check: "1.0.55", arch: "arm64"},
		"bad binary":    {query: "infrafence-agent\t1.0.55\tFreeBSD:*:amd64", check: "1.0.53", arch: "amd64"},
	} {
		t.Run(name, func(t *testing.T) {
			p := setPkgTest(t)
			p.query, p.newCheck = tc.query, tc.check
			if err := installBundlePkg("1.0.54", "1.0.55", tc.arch, "/media/x.pkg", &bytes.Buffer{}); err == nil {
				t.Fatal("installed")
			}
			if p.called(pkgTool+" add") != 0 || p.called(pkgTool+" create") != 0 || p.called(serviceTool) != 0 || p.installed != "1.0.54" {
				t.Fatalf("changed something: %v", p.calls)
			}
		})
	}
	p := setPkgTest(t)
	if err := installBundlePkg("1.0.55", "1.0.55", "amd64", "/media/x.pkg", &bytes.Buffer{}); !errors.Is(err, updater.ErrNotNewer) || len(p.calls) != 0 {
		t.Fatalf("%v %v", err, p.calls)
	}
	if err := installBundlePkg("1.0.54", "1.0.55-rc1", "amd64", "/media/x.pkg", &bytes.Buffer{}); err == nil {
		t.Fatal("not a release version accepted")
	}
}

// The new agent does not come up: the saved package goes back.
func TestInstallBundlePkgRollsBack(t *testing.T) {
	p := setPkgTest(t)
	p.starts = false
	var out bytes.Buffer
	err := installBundlePkg("1.0.54", "1.0.55", "amd64", "/media/x.pkg", &out)
	if err == nil || !strings.Contains(err.Error(), "1.0.54 restored") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if p.installed != "1.0.54" || p.called(pkgTool+" add -I -f "+filepath.Join(pkgRollbackDir(), "infrafence-agent-1.0.54.pkg")) != 1 || p.called(serviceTool+" infrafence restart") != 2 {
		t.Fatalf("%v", p.calls)
	}
}

// pkg add fails and pkg create could not save the package: the saved
// binary goes back.
func TestInstallBundlePkgRollsBackBinary(t *testing.T) {
	p := setPkgTest(t)
	p.createErr, p.addErr = true, true
	var out bytes.Buffer
	err := installBundlePkg("1.0.54", "1.0.55", "amd64", "/media/x.pkg", &out)
	if err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if data, _ := os.ReadFile(applianceBinary); string(data) != "old binary" {
		t.Fatalf("binary %q", data)
	}
	if !strings.Contains(out.String(), "pkg create of the installed agent failed") {
		t.Fatal(out.String())
	}
}

// A service that is not enabled is not started.
func TestInstallBundlePkgServiceDisabled(t *testing.T) {
	p := setPkgTest(t)
	p.enabled = false
	var out bytes.Buffer
	if err := installBundlePkg("1.0.54", "1.0.55", "amd64", "/media/x.pkg", &out); err != nil {
		t.Fatal(err)
	}
	if p.called(serviceTool+" infrafence restart") != 0 || !strings.Contains(out.String(), "not enabled") {
		t.Fatalf("%v\n%s", p.calls, out.String())
	}
}

// On an appliance the import installs the package, skips what the
// appliance does not use, and writes no server cache.
func TestBundleImportAppliance(t *testing.T) {
	bt := setBundleTest(t)
	bundleAppliance = true
	var got []string
	installBundlePkgFn = func(cur, ver, arch, path string, _ io.Writer) error {
		data, _ := os.ReadFile(path)
		got = append(got, ver+" "+arch+" "+string(data))
		return nil
	}
	pkg := airgap.Source{File: airgap.File{Path: "agent/infrafence-agent-freebsd-" + goarchForTest() + "-99.1.0.pkg", Kind: airgap.KindAgentPkg, OS: "freebsd", Arch: goarchForTest(), Version: "99.1.0"}, Data: []byte("pkg 99.1.0")}
	path := bt.writeBundle(t, "a.ifbundle", 20261226000001, append(binarySources("99.1.0"), pkg)...)
	var out bytes.Buffer
	if err := importBundle(path, true, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(got) != 1 || got[0] != "99.1.0 "+goarchForTest()+" pkg 99.1.0" {
		t.Fatalf("pkg installs %v\n%s", got, out.String())
	}
	if len(bt.binaries) != 0 || bt.yara.calls != 0 || bt.restarts != 0 {
		t.Fatalf("binary %v, yara %d, restarts %d", bt.binaries, bt.yara.calls, bt.restarts)
	}
	if !strings.Contains(out.String(), "SKIPPED yara_rules 20261220: not used on a firewall appliance") {
		t.Fatal(out.String())
	}
	if _, err := os.Stat(threatFeedCache); !os.IsNotExist(err) {
		t.Fatal("server cache written on an appliance")
	}
	if l, err := loadBundleLists(); err != nil || len(l.ThreatFeed) != 1 {
		t.Fatalf("%+v %v", l, err)
	}

	// Only a binary for the appliance: skipped, the package owns it.
	out.Reset()
	path = bt.writeBundle(t, "b.ifbundle", 20261226000002, binarySources("99.2.0")...)
	if err := importBundle(path, false, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "no agent_pkg for freebsd/") || len(bt.binaries) != 0 {
		t.Fatal(out.String())
	}
	if !strings.Contains(out.String(), "service infrafence restart") {
		t.Fatal(out.String())
	}
}

// A server ignores the appliance's packages.
func TestBundleImportServerIgnoresPkg(t *testing.T) {
	bt := setBundleTest(t)
	installBundlePkgFn = func(string, string, string, string, io.Writer) error {
		t.Fatal("package installed on a server")
		return nil
	}
	pkg := airgap.Source{File: airgap.File{Path: "agent/infrafence-agent-freebsd-amd64-99.1.0.pkg", Kind: airgap.KindAgentPkg, OS: "freebsd", Arch: "amd64", Version: "99.1.0"}, Data: []byte("pkg")}
	path := bt.writeBundle(t, "a.ifbundle", 20261226000001, pkg)
	var out bytes.Buffer
	if err := importBundle(path, true, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

func goarchForTest() string { return runtime.GOARCH }

func TestPkgSource(t *testing.T) {
	dir := t.TempDir()
	zstd := []byte("\x28\xb5\x2f\xfd\x00\x00rest")
	mk := func(rel string, data []byte) string {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, data, 0o644)
		return p
	}
	amd := mk("FreeBSD:14:amd64/latest/All/infrafence-agent-1.0.55.pkg", zstd)
	arm := mk("pkgs-aarch64/infrafence-agent-1.0.55.pkg", zstd)
	plain := mk("plain/infrafence-agent-1.0.55.pkg", zstd)
	asset := mk("release/infrafence-agent-1.0.55-freebsd-arm64.pkg", zstd)
	notPkg := mk("x/infrafence-agent-1.0.55.pkg", []byte("#!/bin/sh\nexit 0\n"))
	other := mk("x/os-infrafence-0.2.pkg", zstd)
	for arg, want := range map[string]string{amd: "amd64", arm: "arm64", "arm64=" + plain: "arm64", "aarch64=" + plain: "arm64", "amd64=" + plain: "amd64", asset: "arm64", "aarch64=" + asset: "arm64"} {
		s, err := pkgSource(arg)
		if err != nil || s.File.Arch != want || s.File.Version != "1.0.55" || s.File.OS != "freebsd" || s.File.Kind != airgap.KindAgentPkg {
			t.Fatalf("%s: %+v %v", arg, s.File, err)
		}
	}
	for _, arg := range []string{plain, notPkg, other, "mips=" + plain, "amd64=" + asset, filepath.Join(dir, "missing", "infrafence-agent-1.0.55.pkg")} {
		if _, err := pkgSource(arg); err == nil {
			t.Fatalf("%s accepted", arg)
		}
	}
}

func TestBundleBuildWithPkg(t *testing.T) {
	bt := setBundleTest(t)
	keyPrefix := filepath.Join(bt.dir, "signing")
	var out bytes.Buffer
	if err := keygenCmd("bundle", []string{"--out", keyPrefix}, &out); err != nil {
		t.Fatal(err)
	}
	pubData, _ := os.ReadFile(keyPrefix + ".pub")
	os.WriteFile(airgap.ExtraBundleKeyPath, pubData, 0o644)
	pkgDir := filepath.Join(bt.dir, "pkgs-amd64")
	os.MkdirAll(pkgDir, 0o755)
	pkgFile := filepath.Join(pkgDir, "infrafence-agent-99.1.0.pkg")
	os.WriteFile(pkgFile, []byte("\xfd7zXZ\x00xz package"), 0o644)
	bundlePath := filepath.Join(bt.dir, "pkg.ifbundle")
	if err := bundleBuildCmd([]string{"--out", bundlePath, "--key", keyPrefix + ".key", "--pkg", pkgFile, "--pkg", "arm64=" + pkgFile}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	f, _ := os.Open(bundlePath)
	defer f.Close()
	keys, _ := airgap.BundleKeys()
	b, err := airgap.Open(f, keys, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Manifest.MinAgentVersion != agentPkgMinVersion || len(b.Files(airgap.KindAgentPkg)) != 2 {
		t.Fatalf("%+v", b.Manifest)
	}
	if p, ok := bundlePkgFor(b, "arm64"); !ok || p.Version != "99.1.0" {
		t.Fatalf("%+v", b.Manifest.Files)
	}
	// A newer min_agent_version given is kept.
	if err := bundleBuildCmd([]string{"--out", bundlePath + "2", "--key", keyPrefix + ".key", "--pkg", pkgFile, "--min-agent-version", "1.2.0"}, &out); err != nil {
		t.Fatal(err)
	}
	f2, _ := os.Open(bundlePath + "2")
	defer f2.Close()
	b2, err := airgap.Open(f2, keys, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if b2.Manifest.MinAgentVersion != "1.2.0" {
		t.Fatal(b2.Manifest.MinAgentVersion)
	}
}
