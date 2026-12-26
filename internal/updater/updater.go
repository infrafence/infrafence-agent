package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

var updateMu sync.Mutex

const targetPath = "/usr/local/bin/infrafence-agent"
const backupPath = "/usr/local/bin/infrafence-agent.bak"

// State that decides about rollbacks lives in a root-only directory: in /tmp
// any local user could write a crash count and force a rollback.
const stateDir = "/var/lib/infrafence"
const crashMarkerPath = stateDir + "/agent-crash-count"
const updateAttemptMarker = "/etc/infrafence/.last-update-attempt"
const maxCrashesBeforeRollback = 3

// EventReporter is a callback to send events to the server without
// coupling the updater to the full API client.
type EventReporter func(eventType, severity string, details map[string]string)

// BeforeRestart, if set, runs before the service is restarted (the agent
// sends the events it still holds). Set once at startup.
var BeforeRestart func()

// CheckStartupHealth should be called once at agent startup. It detects
// repeated crash loops after an update and automatically rolls back to the
// previous binary. The crash marker is a small file in stateDir (root only)
// that holds a count — it gets cleared after 2 minutes of stable running.
func CheckStartupHealth(currentVersion string, reportEvent EventReporter) {
	// Read crash counter
	data, err := os.ReadFile(crashMarkerPath)
	crashes := 0
	if err == nil {
		fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &crashes)
	}

	// If backup exists and we've crashed too many times, rollback
	if crashes >= maxCrashesBeforeRollback {
		if _, err := os.Stat(backupPath); err == nil {
			log.Printf("[updater] detected %d consecutive crashes — rolling back to backup", crashes)
			stagingPath := targetPath + ".new"
			if err := copyFile(backupPath, stagingPath); err == nil {
				if err := os.Rename(stagingPath, targetPath); err == nil {
					os.Remove(crashMarkerPath)
					log.Printf("[updater] rollback successful, restarting with previous version")
					if reportEvent != nil {
						logs := recentLogs(30)
						details := map[string]string{
							"version_before_rollback": currentVersion,
							"crashes":                 fmt.Sprintf("%d", crashes),
							"reason":                  "repeated_crash_after_update",
							"arch":                    runtime.GOARCH,
						}
						if logs != "" {
							details["recent_logs"] = logs
						}
						reportEvent("update_rollback", "critical", details)
					}
					restartService()
					return
				}
				os.Remove(stagingPath)
			}
			log.Printf("[updater] rollback failed — manual intervention needed")
			if reportEvent != nil {
				reportEvent("update_rollback_failed", "critical", map[string]string{
					"version": currentVersion,
					"crashes": fmt.Sprintf("%d", crashes),
					"reason":  "rollback_copy_or_rename_failed",
				})
			}
		}
		return
	}

	// Increment crash counter (assume we might crash)
	if err := ensureStateDir(); err != nil {
		log.Printf("[updater] crash counter unavailable: %v", err)
	} else {
		os.WriteFile(crashMarkerPath, []byte(fmt.Sprintf("%d", crashes+1)), 0600)
	}

	// After 2 minutes of stable running, clear the counter
	go func() {
		time.Sleep(2 * time.Minute)
		os.Remove(crashMarkerPath)
		if crashes > 0 {
			log.Printf("[updater] agent stable for 2min — cleared crash counter (was %d)", crashes)
			if reportEvent != nil {
				reportEvent("update_stable", "info", map[string]string{
					"version":          currentVersion,
					"previous_crashes": fmt.Sprintf("%d", crashes),
				})
			}
		}
	}()
}

// CheckAndUpdate compares the current version with the latest version.
// If a newer version is available, it downloads, verifies, runs a preflight
// check, and only then replaces the binary with automatic rollback on failure.
// The reportEvent callback is used to notify the server about update outcomes.
//
// The download always comes from the official GitHub release of that version
// (downloadBaseURL, sent by the dashboard, is only compared and logged), and
// the binary must carry a valid InfraFence release signature.
func CheckAndUpdate(currentVersion, latestVersion, downloadBaseURL string, reportEvent EventReporter) {
	if latestVersion == "" {
		return
	}
	official, err := officialBase(latestVersion)
	if err != nil {
		log.Printf("[updater] ignoring update: %v", err)
		return
	}
	if downloadBaseURL != "" && strings.TrimRight(downloadBaseURL, "/") != official {
		log.Printf("[updater] dashboard sent download address %q: using the official release %s instead", downloadBaseURL, official)
	}
	downloadBaseURL = official

	if !isNewer(currentVersion, latestVersion) {
		return
	}

	// In Kubernetes, use rolling update instead of binary replacement.
	// The binary can't be persisted inside a container, so we patch the
	// DaemonSet annotation to trigger a pod restart with the latest image.
	if IsKubernetes() {
		K8sRollingUpdate(currentVersion, latestVersion, reportEvent)
		return
	}

	// Clear the update marker if the previous update succeeded (current == marker).
	// If marker matches target but we're still on old version, the previous attempt
	// failed — clear the marker and retry (the download source may have been fixed).
	if data, err := os.ReadFile(updateAttemptMarker); err == nil {
		markerVersion := strings.TrimSpace(string(data))
		if markerVersion == currentVersion {
			os.Remove(updateAttemptMarker)
			log.Printf("[updater] cleared update marker (successfully running %s)", currentVersion)
		} else if markerVersion == latestVersion {
			// Previous attempt to this version failed. Clear and retry.
			os.Remove(updateAttemptMarker)
			log.Printf("[updater] previous attempt to %s failed (still on %s) — retrying", latestVersion, currentVersion)
		}
	}

	if !updateMu.TryLock() {
		return // another update already in progress
	}
	defer updateMu.Unlock()

	log.Printf("[updater] new version available: %s -> %s", currentVersion, latestVersion)

	arch := runtime.GOARCH // amd64 or arm64
	binaryName := fmt.Sprintf("infrafence-agent-linux-%s", arch)
	checksumName := fmt.Sprintf("%s.sha256", binaryName)

	binaryURL := fmt.Sprintf("%s/%s", strings.TrimRight(downloadBaseURL, "/"), binaryName)
	checksumURL := fmt.Sprintf("%s/%s", strings.TrimRight(downloadBaseURL, "/"), checksumName)

	versionDetails := map[string]string{
		"current_version": currentVersion,
		"target_version":  latestVersion,
		"arch":            arch,
		"download_url":    binaryURL,
	}

	// Report update_started so we know an attempt was made even if process dies mid-update
	reportEvent("update_started", "info", versionDetails)

	// 1. Download checksum, binary and signature from the official release.
	// The binary is kept in memory: the bytes checked below are the bytes
	// written, tested and installed (nothing can swap the file in between).
	checksumText, err := downloadText(checksumURL)
	var expectedHash string
	if err == nil {
		if f := strings.Fields(checksumText); len(f) > 0 {
			expectedHash = f[0]
		} else {
			err = fmt.Errorf("empty checksum file")
		}
	}
	var binary []byte
	if err == nil {
		binary, err = downloadBytes(binaryURL, maxBinarySize)
	}
	var sig string
	if err == nil {
		sig, err = downloadText(binaryURL + ".sig")
	}
	if err != nil {
		log.Printf("[updater] download failed: %v", err)
		reportFailure(reportEvent, "high", mergeDetails(versionDetails, map[string]string{
			"reason": "download_failed", "error": err.Error(),
		}))
		return
	}

	// 2. Verify checksum
	sum := sha256.Sum256(binary)
	actualHash := hex.EncodeToString(sum[:])
	if len(expectedHash) != len(actualHash) || actualHash != expectedHash {
		log.Printf("[updater] checksum mismatch: expected %q, got %s", expectedHash, actualHash)
		reportFailure(reportEvent, "high", mergeDetails(versionDetails, map[string]string{
			"reason": "checksum_mismatch",
			"error":  fmt.Sprintf("expected %.16s, got %.16s", expectedHash, actualHash),
		}))
		return
	}
	log.Printf("[updater] checksum verified")

	// 3. Verify the release signature: only a binary signed by InfraFence is installed.
	if err := verifyRelease(binary, sig); err != nil {
		log.Printf("[updater] signature check FAILED: %v — not installing", err)
		reportFailure(reportEvent, "critical", mergeDetails(versionDetails, map[string]string{
			"reason": "signature_invalid", "error": err.Error(),
		}))
		return
	}
	log.Printf("[updater] release signature verified")

	installVerified(binary, latestVersion, "", versionDetails, reportEvent)
}

// ErrNotNewer: the binary offered is not newer than the one running.
var ErrNotNewer = errors.New("not newer than the installed version")

// InstallBundleBinary installs an agent binary from a signed offline bundle
// (internal/airgap, already verified against its manifest): the same
// checks and install path as a download — a plain x.y.z version newer than
// the running one, the InfraFence release signature (sig, the release's
// .sig file), the pre-flight "check" (which must report that version), the
// backup, the atomic replace, the restart and the crash-loop rollback.
// Not on Kubernetes (the image is updated instead) nor outside Linux (the
// OPNsense package is updated by pkg).
func InstallBundleBinary(currentVersion, version string, binary []byte, sig string, reportEvent EventReporter) error {
	if !versionPattern.MatchString(version) {
		return fmt.Errorf("not a release version: %q", version)
	}
	if !isNewer(currentVersion, version) {
		return ErrNotNewer
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("on %s the agent is updated by its package, not from a bundle", runtime.GOOS)
	}
	if IsKubernetes() {
		return errors.New("on Kubernetes the agent is updated through its image, not from a bundle")
	}
	if len(binary) > maxBinarySize {
		return fmt.Errorf("binary larger than %d bytes", maxBinarySize)
	}
	if reportEvent == nil {
		reportEvent = func(string, string, map[string]string) {}
	}
	details := map[string]string{"current_version": currentVersion, "target_version": version, "arch": runtime.GOARCH, "source": "offline_bundle"}
	if err := verifyRelease(binary, sig); err != nil {
		reportFailure(reportEvent, "critical", mergeDetails(details, map[string]string{"reason": "signature_invalid", "error": err.Error()}))
		return fmt.Errorf("release signature: %w", err)
	}
	if !updateMu.TryLock() {
		return errors.New("another update is in progress")
	}
	defer updateMu.Unlock()
	reportEvent("update_started", "info", details)
	return installVerified(binary, version, version, details, reportEvent)
}

// RestartAgent restarts the agent's service (systemd, upstart or sysvinit).
func RestartAgent() error { return restartService() }

// installVerified installs a binary whose checksum and release signature
// were checked: staged next to the installed one, run with "check" (whose
// output must also name wantVersion when it is set), the installed binary
// backed up, the new one renamed over it, and the service restarted;
// CheckStartupHealth rolls back after repeated crashes. Outcomes are
// reported as for a download; the error says why nothing was installed.
func installVerified(binary []byte, latestVersion, wantVersion string, versionDetails map[string]string, reportEvent EventReporter) error {
	// 4. Write the verified bytes next to the installed binary (root-owned
	// directory, same filesystem for the atomic rename below).
	stagingPath := targetPath + ".new"
	if err := writeExecutable(stagingPath, binary); err != nil {
		log.Printf("[updater] failed to stage new binary: %v — aborting (old binary still in place)", err)
		os.Remove(stagingPath)
		reportFailure(reportEvent, "critical", mergeDetails(versionDetails, map[string]string{
			"reason": "replace_failed", "error": fmt.Sprintf("staging write: %v", err),
		}))
		return fmt.Errorf("staging write: %w", err)
	}

	// 5. PRE-FLIGHT CHECK: run the new binary with "check" to verify it works
	// Use a 30s timeout — on resource-constrained servers (VPN, low RAM),
	// Go binary startup can take 10-15s due to heavy imports (YARA, malware, etc.)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, stagingPath, "check").CombinedOutput()
	if err == nil && wantVersion != "" && !strings.Contains(string(out), "v"+wantVersion+" ") {
		err = fmt.Errorf("the binary is not version %s", wantVersion)
	}
	if err != nil || !strings.Contains(string(out), "OK") {
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		log.Printf("[updater] pre-flight check FAILED (err=%v, output=%q) — aborting update", err, string(out))
		os.Remove(stagingPath)
		reportFailure(reportEvent, "critical", mergeDetails(versionDetails, map[string]string{
			"reason": "preflight_failed",
			"error":  errMsg,
			"output": strings.TrimSpace(string(out)),
		}))
		return fmt.Errorf("pre-flight check failed: %v %s", err, strings.TrimSpace(string(out)))
	}
	log.Printf("[updater] pre-flight check passed: %s", strings.TrimSpace(string(out)))

	// 6. BACKUP current binary before replacing
	if err := copyFile(targetPath, backupPath); err != nil {
		log.Printf("[updater] failed to backup current binary: %v", err)
		os.Remove(stagingPath)
		return fmt.Errorf("backup of the installed binary: %w", err)
	}
	log.Printf("[updater] backed up current binary to %s", backupPath)

	// 7. Replace binary with an atomic rename of the staged file.
	// On Linux, rename(2) atomically replaces the target even if it's a running
	// executable (unlike open(O_WRONLY) which gives ETXTBSY). We NEVER remove
	// the old binary first, so there's no window where the binary is missing.
	if err := os.Rename(stagingPath, targetPath); err != nil {
		log.Printf("[updater] CRITICAL: failed to rename staging binary: %v — aborting (old binary still in place)", err)
		os.Remove(stagingPath)
		reportFailure(reportEvent, "critical", mergeDetails(versionDetails, map[string]string{
			"reason": "replace_failed", "error": fmt.Sprintf("staging rename: %v", err),
		}))
		return fmt.Errorf("staging rename: %w", err)
	}

	// 8. Verify the target binary exists
	if _, err := os.Stat(targetPath); err != nil {
		log.Printf("[updater] CRITICAL: binary not found at %s after replace — rolling back", targetPath)
		rollback()
		reportFailure(reportEvent, "critical", mergeDetails(versionDetails, map[string]string{
			"reason": "binary_missing_after_replace", "error": err.Error(),
		}))
		return fmt.Errorf("binary missing after the replace: %w", err)
	}

	log.Printf("[updater] updated to v%s, restarting service...", latestVersion)

	// Remember this attempt so we don't loop if the filesystem is non-persistent.
	// Written to /etc/infrafence/ which survives service restarts.
	os.WriteFile(updateAttemptMarker, []byte(latestVersion), 0644)

	// 9. Report success BEFORE restart (restart kills the current process)
	// Enrich with checksum for audit trail
	sum := sha256.Sum256(binary)
	versionDetails["checksum_sha256"] = hex.EncodeToString(sum[:])
	reportEvent("update_completed", "info", versionDetails)

	// 10. Restart the service.
	// IMPORTANT: systemctl restart sends SIGTERM to the current process (we ARE
	// the service). The exec.Command will return an error ("signal: terminated")
	// because our own process is dying. This is EXPECTED — do NOT rollback here.
	// The binary is verified and in place. If the new binary fails to start,
	// CheckStartupHealth() handles rollback via crash-loop detection.
	restartService()
	return nil
}

// reportFailure is a convenience wrapper that attaches recent service logs
// and system resource info to the event details before reporting an update failure.
func reportFailure(reportEvent EventReporter, severity string, details map[string]string) {
	if logs := recentLogs(50); logs != "" {
		details["recent_logs"] = logs
	}
	if res := systemResources(); res != "" {
		details["system_resources"] = res
	}
	reportEvent("update_failed", severity, details)
}

// mergeDetails merges two maps, with b overriding a.
func mergeDetails(a, b map[string]string) map[string]string {
	m := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		m[k] = v
	}
	for k, v := range b {
		m[k] = v
	}
	return m
}

// rollback restores the backup binary to the target path using atomic rename.
func rollback() {
	if _, err := os.Stat(backupPath); err != nil {
		log.Printf("[updater] no backup found at %s — cannot rollback", backupPath)
		return
	}
	stagingPath := targetPath + ".rollback"
	if err := copyFile(backupPath, stagingPath); err != nil {
		log.Printf("[updater] CRITICAL: rollback staging failed: %v", err)
		return
	}
	if err := os.Rename(stagingPath, targetPath); err != nil {
		log.Printf("[updater] CRITICAL: rollback rename failed: %v", err)
		os.Remove(stagingPath)
		return
	}
	log.Printf("[updater] rolled back to previous version from %s", backupPath)
}

// restartService tries systemd, then upstart, then sysvinit.
// Returns an error if all methods fail.
func restartService() error {
	if BeforeRestart != nil {
		BeforeRestart()
	}
	// systemd
	if _, err := exec.LookPath("systemctl"); err == nil {
		if err := exec.Command("systemctl", "restart", "infrafence-agent").Run(); err == nil {
			return nil
		} else {
			log.Printf("[updater] systemctl restart failed: %v", err)
		}
	}

	// upstart
	if _, err := exec.LookPath("initctl"); err == nil {
		if err := exec.Command("initctl", "restart", "infrafence-agent").Run(); err == nil {
			return nil
		} else {
			log.Printf("[updater] initctl restart failed: %v", err)
		}
	}

	// sysvinit
	initScript := "/etc/init.d/infrafence-agent"
	if _, err := os.Stat(initScript); err == nil {
		if err := exec.Command(initScript, "restart").Run(); err == nil {
			return nil
		} else {
			log.Printf("[updater] sysvinit restart failed: %v", err)
		}
	}

	return fmt.Errorf("no init system could restart the service")
}

// IsNewer reports whether latest is a newer version than current.
func IsNewer(current, latest string) bool { return isNewer(current, latest) }

// isNewer returns true if latest > current using simple semver comparison.
func isNewer(current, latest string) bool {
	current = strings.TrimPrefix(current, "v")
	latest = strings.TrimPrefix(latest, "v")
	return compareSemver(latest, current) > 0
}

func compareSemver(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")

	for i := 0; i < 3; i++ {
		av, bv := 0, 0
		if i < len(aParts) {
			fmt.Sscanf(aParts[i], "%d", &av)
		}
		if i < len(bParts) {
			fmt.Sscanf(bParts[i], "%d", &bv)
		}
		if av > bv {
			return 1
		}
		if av < bv {
			return -1
		}
	}
	return 0
}

// Size limits for downloads: a checksum or signature is a few hundred bytes,
// the agent binary a few tens of MB.
const (
	maxTextSize   = 64 << 10
	maxBinarySize = 300 << 20
)

func downloadText(url string) (string, error) {
	data, err := downloadBytes(url, maxTextSize)
	return string(data), err
}

// downloadBytes fetches url into memory, refusing bodies over limit bytes.
func downloadBytes(url string, limit int64) ([]byte, error) {
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, limit)
	}
	return data, nil
}

// writeExecutable writes data to path (replacing any leftover) as 0755 and
// syncs it, so exec right after doesn't hit "text file busy".
func writeExecutable(path string, data []byte) error {
	os.Remove(path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// recentLogs captures the last N lines from the agent's systemd journal.
// Returns empty string if journalctl is not available.
func recentLogs(lines int) string {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return ""
	}
	out, err := exec.Command("journalctl", "-u", "infrafence-agent", "--no-pager",
		"-n", fmt.Sprintf("%d", lines), "--output", "short-iso").CombinedOutput()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// Create with execute permission from the start, so even if the process
	// is killed mid-copy, the file is already executable.
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}

	// Sync to disk before we rename — ensures the full binary is persisted
	// even if the system crashes or the process is killed shortly after.
	return out.Sync()
}

// systemResources collects a snapshot of the machine's RAM, disk, load average,
// and recent OOM kills. Included in update_failed events to help diagnose
// failures caused by resource constraints (e.g. OOM killing the preflight binary).
func systemResources() string {
	var parts []string

	// Memory from /proc/meminfo
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB, freeKB, buffersKB, cachedKB uint64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			var val uint64
			fmt.Sscanf(fields[1], "%d", &val)
			switch fields[0] {
			case "MemTotal:":
				totalKB = val
			case "MemAvailable:":
				availKB = val
			case "MemFree:":
				freeKB = val
			case "Buffers:":
				buffersKB = val
			case "Cached:":
				cachedKB = val
			}
		}
		if totalKB > 0 {
			if availKB == 0 {
				availKB = freeKB + buffersKB + cachedKB
			}
			usedPct := 100 - (availKB * 100 / totalKB)
			parts = append(parts, fmt.Sprintf("RAM: %dMB total, %dMB available (%d%% used)",
				totalKB/1024, availKB/1024, usedPct))
		}
	}

	// Disk usage for / and /etc/infrafence
	for _, path := range []string{"/", "/etc/infrafence"} {
		out, err := exec.Command("df", "-h", path).CombinedOutput()
		if err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) >= 2 {
				fields := strings.Fields(lines[len(lines)-1])
				if len(fields) >= 5 {
					parts = append(parts, fmt.Sprintf("Disk %s: %s total, %s used (%s), %s free",
						path, fields[1], fields[2], fields[4], fields[3]))
				}
			}
		}
	}

	// Load average
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			parts = append(parts, fmt.Sprintf("Load: %s %s %s", fields[0], fields[1], fields[2]))
		}
	}

	// Recent OOM kills from dmesg (last 5)
	if out, err := exec.Command("dmesg", "--time-format", "iso", "-l", "err,crit").CombinedOutput(); err == nil {
		var oomLines []string
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "Out of memory") || strings.Contains(line, "oom-kill") || strings.Contains(line, "Killed process") {
				oomLines = append(oomLines, strings.TrimSpace(line))
			}
		}
		if len(oomLines) > 5 {
			oomLines = oomLines[len(oomLines)-5:]
		}
		if len(oomLines) > 0 {
			parts = append(parts, "OOM kills: "+strings.Join(oomLines, " | "))
		} else {
			parts = append(parts, "OOM kills: none found")
		}
	}

	return strings.Join(parts, "\n")
}

// ensureStateDir creates stateDir as a root-only directory (0700), tightening
// it if it already exists, and refuses anything that isn't a real directory.
func ensureStateDir() error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(stateDir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", stateDir)
	}
	return os.Chmod(stateDir, 0o700)
}
