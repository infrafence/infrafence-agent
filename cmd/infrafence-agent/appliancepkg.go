package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/infrafence/infrafence-agent/internal/updater"
)

// Agent updates on a firewall appliance from an offline bundle (kind
// agent_pkg): the agent belongs to its FreeBSD package, so a bundle carries
// the package the release builds for the OPNsense repository and the
// import installs it with pkg(8), never by replacing the binary behind
// pkg's back.
//
// pkg signs repositories, not single package files, and "pkg add" of a
// local file checks no signature. The package therefore carries, like an
// agent binary, its InfraFence release signature (the release's .pkg.sig,
// cosign sign-blob), checked with the release key before anything reads
// the package: the bundle's signature alone (an organization may trust a
// bundle key of its own) never installs code. Then, before anything
// changes:
//
//   - the verified bytes are written to a private directory under a name
//     ending in .pkg (pkg add refuses a path without an extension; the
//     bundle's staged file has none);
//   - the package must be infrafence-agent, of the version the manifest
//     says, for this architecture (pkg query -F), and newer than the
//     running agent;
//   - its binary, unpacked into a staging directory, must pass "check"
//     and report that version.
//
// Then the installed package is saved for a rollback (pkg create, and a
// copy of the binary), the new one is installed with "pkg add -I -f" (no
// scripts: they would restart the agent before the checks below; -f so
// that pkg replaces the installed infrafence-agent whatever pkg version
// the firewall runs, the version being checked newer above), the installed
// binary must pass "check", and the service is restarted through its rc.d
// script and must come back on the new version (its status file) within
// pkgStartWait. Any failure reinstalls the saved package (pkg add -f) or,
// failing that, puts the saved binary back, and restarts the service:
// protection never stays down.
//
// Every command's output goes to a temporary file, never a pipe: the rc.d
// script starts the agent under daemon(8), which keeps the inherited
// descriptors open, so reading a pipe to its end would wait for the agent
// to exit.

// Programs and places; replaced in tests.
var (
	pkgExec          = runPkgCommand
	applianceBinary  = "/usr/local/sbin/infrafence-agent"
	pkgStartWait     = 90 * time.Second
	pkgStartPoll     = 2 * time.Second
	pkgNow           = time.Now
	pkgSleep         = time.Sleep
	verifyPkgRelease = updater.VerifyRelease
)

const (
	pkgTool     = "/usr/local/sbin/pkg"
	tarTool     = "/usr/bin/tar"
	serviceTool = "/usr/sbin/service"
	pkgService  = "infrafence"
	pkgName     = "infrafence-agent"
)

func pkgRollbackDir() string { return filepath.Join(applianceStateDir, "pkg-rollback") }
func pkgStageDir() string    { return filepath.Join(applianceStateDir, "pkg-stage") }

// runPkgCommand runs a program with a fixed environment and a time limit,
// returning its combined output (at most pkgOutputMax bytes). The output
// goes to a temporary file, not a pipe: a daemon the program starts may
// keep it open (see above), and the command must still return when the
// program exits.
func runPkgCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	f, err := os.CreateTemp("", "infrafence-cmd-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "ASSUME_ALWAYS_YES=yes", "IGNORE_OSVERSION=yes"}
	cmd.Stdout, cmd.Stderr = f, f
	runErr := cmd.Run()
	out, _ := io.ReadAll(io.LimitReader(io.NewSectionReader(f, 0, pkgOutputMax), pkgOutputMax))
	return out, runErr
}

const pkgOutputMax = 64 << 10

var releaseVersion = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$`)

// pkgArch is pkg's name for a Go architecture (the package's ABI suffix).
func pkgArch(goarch string) string {
	if goarch == "arm64" {
		return "aarch64"
	}
	return goarch
}

// installBundlePkg installs the agent package at path (version ver, for
// goarch, with its release signature sig) over the running agent cur.
// updater.ErrNotNewer when it is not newer. out gets one line per step.
func installBundlePkg(cur, ver, goarch, staged, sig string, out io.Writer) error {
	if !releaseVersion.MatchString(ver) {
		return fmt.Errorf("not a release version: %q", ver)
	}
	if !updater.IsNewer(cur, ver) {
		return updater.ErrNotNewer
	}
	// The release signature first: nothing reads the package before.
	data, err := os.ReadFile(staged)
	if err != nil {
		return err
	}
	if err := verifyPkgRelease(data, sig); err != nil {
		return fmt.Errorf("release signature: %w", err)
	}
	path, err := stagePkg(data, ver)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	ctx := context.Background()
	// What the package says it is.
	q, err := pkgExec(ctx, pkgTool, "query", "-F", path, "%n\t%v\t%q")
	if err != nil {
		return fmt.Errorf("pkg query: %v %s", err, oneLine(q))
	}
	f := strings.Split(strings.TrimSpace(string(q)), "\t")
	if len(f) != 3 || f[0] != pkgName || f[1] != ver || !strings.HasSuffix(f[2], ":"+pkgArch(goarch)) {
		return fmt.Errorf("the package is %q, expected %s %s for %s", oneLine(q), pkgName, ver, pkgArch(goarch))
	}
	// Its binary must run here and be that version, before anything changes.
	if err := checkPkgBinary(ctx, path, ver); err != nil {
		return err
	}
	rb := saveRollback(ctx, cur, out)
	if o, err := pkgExec(ctx, pkgTool, "add", "-I", "-f", path); err != nil {
		fmt.Fprintf(out, "  pkg add failed: %v %s\n", err, oneLine(o))
		return rollbackPkg(ctx, cur, rb, out, fmt.Errorf("pkg add: %v", err))
	}
	if err := installedIs(ctx, ver); err != nil {
		return rollbackPkg(ctx, cur, rb, out, err)
	}
	fmt.Fprintf(out, "  package %s %s installed\n", pkgName, ver)
	if !serviceEnabled(ctx) {
		fmt.Fprintln(out, "  the service is not enabled (Services › InfraFence): it runs the new agent when it starts")
		return nil
	}
	if err := restartAndWait(ctx, ver); err != nil {
		return rollbackPkg(ctx, cur, rb, out, err)
	}
	return nil
}

// stagePkg writes the verified package to pkgStageDir (0700, its earlier
// content removed) as infrafence-agent-<ver>.pkg: pkg add wants a name
// with an extension.
func stagePkg(data []byte, ver string) (string, error) {
	dir := pkgStageDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	p := filepath.Join(dir, pkgName+"-"+ver+".pkg")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

// checkPkgBinary unpacks the package into a staging directory and runs its
// agent with "check".
func checkPkgBinary(ctx context.Context, path, ver string) error {
	if err := os.MkdirAll(bundleStagingDir, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(bundleStagingDir, "pkgcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// bsdtar strips the leading "/" and refuses ".." names.
	if o, err := pkgExec(ctx, tarTool, "-x", "--no-same-owner", "-f", path, "-C", dir); err != nil {
		return fmt.Errorf("unpacking the package: %v %s", err, oneLine(o))
	}
	bin := filepath.Join(dir, strings.TrimPrefix(applianceBinary, "/"))
	if st, err := os.Lstat(bin); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("the package holds no %s", applianceBinary)
	}
	return runsAs(ctx, bin, ver)
}

// runsAs: bin's "check" passes and names version ver.
func runsAs(ctx context.Context, bin, ver string) error {
	o, err := pkgExec(ctx, bin, "check")
	if err != nil || !strings.Contains(string(o), "v"+ver+" OK") {
		return fmt.Errorf("%s check: %v %s (expected v%s OK)", bin, err, oneLine(o), ver)
	}
	return nil
}

// installedIs: pkg has version ver installed and its binary runs as it.
func installedIs(ctx context.Context, ver string) error {
	o, err := pkgExec(ctx, pkgTool, "query", "%v", pkgName)
	if err != nil || strings.TrimSpace(string(o)) != ver {
		return fmt.Errorf("pkg reports %s %q installed, expected %s (%v)", pkgName, oneLine(o), ver, err)
	}
	return runsAs(ctx, applianceBinary, ver)
}

// rollback is what saveRollback kept: the installed package re-created by
// pkg, and a copy of the binary.
type rollback struct{ pkg, bin string }

// saveRollback keeps the installed agent: "pkg create" of the installed
// package and a copy of its binary, in pkgRollbackDir (the previous ones
// are replaced).
func saveRollback(ctx context.Context, cur string, out io.Writer) rollback {
	var rb rollback
	dir := pkgRollbackDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(out, "  WARNING: %s: %v (no rollback copy)\n", dir, err)
		return rb
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	if o, err := pkgExec(ctx, pkgTool, "create", "-o", dir, pkgName); err != nil {
		fmt.Fprintf(out, "  WARNING: pkg create of the installed agent failed: %v %s (the binary is kept instead)\n", err, oneLine(o))
	} else if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), pkgName+"-"+cur+".") && e.Type().IsRegular() {
				rb.pkg = filepath.Join(dir, e.Name())
			}
		}
	}
	if data, err := os.ReadFile(applianceBinary); err == nil {
		p := filepath.Join(dir, "infrafence-agent.bak")
		if err := os.WriteFile(p, data, 0o700); err == nil {
			rb.bin = p
		}
	}
	return rb
}

// rollbackPkg puts the saved agent back after cause and restarts the
// service; returns cause, with what the rollback did.
func rollbackPkg(ctx context.Context, cur string, rb rollback, out io.Writer, cause error) error {
	fmt.Fprintf(out, "  rolling back to %s: %v\n", cur, cause)
	restored := false
	if rb.pkg != "" {
		if o, err := pkgExec(ctx, pkgTool, "add", "-I", "-f", rb.pkg); err != nil {
			fmt.Fprintf(out, "  pkg add of the saved package failed: %v %s\n", err, oneLine(o))
		} else {
			restored = runsAs(ctx, applianceBinary, cur) == nil
		}
	}
	if !restored && rb.bin != "" {
		if err := restoreBinary(rb.bin); err != nil {
			fmt.Fprintf(out, "  restoring the saved binary failed: %v\n", err)
		} else {
			restored = runsAs(ctx, applianceBinary, cur) == nil
		}
	}
	if serviceEnabled(ctx) {
		if o, err := pkgExec(ctx, serviceTool, pkgService, "restart"); err != nil {
			fmt.Fprintf(out, "  service %s restart: %v %s\n", pkgService, err, oneLine(o))
		}
	}
	if !restored {
		return fmt.Errorf("%v; the rollback failed too: reinstall the agent (pkg add -f %s)", cause, firstNonEmpty(rb.pkg, "<infrafence-agent package>"))
	}
	fmt.Fprintf(out, "  agent %s restored\n", cur)
	return fmt.Errorf("%v (agent %s restored)", cause, cur)
}

// restoreBinary copies the saved binary back over the installed one
// (temporary file in the same directory, then rename).
func restoreBinary(saved string) error {
	data, err := os.ReadFile(saved)
	if err != nil {
		return err
	}
	tmp := applianceBinary + ".rollback"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmp, applianceBinary); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func serviceEnabled(ctx context.Context) bool {
	_, err := pkgExec(ctx, serviceTool, pkgService, "enabled")
	return err == nil
}

// restartAndWait restarts the service and waits until the agent writes its
// status as version ver.
func restartAndWait(ctx context.Context, ver string) error {
	start := pkgNow()
	if o, err := pkgExec(ctx, serviceTool, pkgService, "restart"); err != nil {
		return fmt.Errorf("service %s restart: %v %s", pkgService, err, oneLine(o))
	}
	for pkgNow().Sub(start) < pkgStartWait {
		if agentRunsVersion(ver, start) {
			return nil
		}
		pkgSleep(pkgStartPoll)
	}
	return fmt.Errorf("agent %s did not start within %s", ver, pkgStartWait)
}

// agentRunsVersion: the status file was written after since by a live
// agent of version ver.
func agentRunsVersion(ver string, since time.Time) bool {
	data, err := os.ReadFile(statusFilePath())
	if err != nil {
		return false
	}
	var st localStatus
	if json.Unmarshal(data, &st) != nil {
		return false
	}
	return st.Version == ver && !st.UpdatedAt.Before(since.Truncate(time.Second)) && statusProcessRunning(st.PID)
}

// restartApplianceService restarts the appliance agent through its rc.d
// script (the bundle import's restartAgent on FreeBSD).
func restartApplianceService() error {
	o, err := pkgExec(context.Background(), serviceTool, pkgService, "restart")
	if err != nil {
		return fmt.Errorf("service %s restart: %v %s", pkgService, err, oneLine(o))
	}
	return nil
}

func oneLine(b []byte) string { return statusText(strings.TrimSpace(string(b)), 300) }

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
