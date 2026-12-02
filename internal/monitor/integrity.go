package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/infrafence/infrafence-agent/internal/api"
)

const (
	integrityCooldown = 6 * time.Hour
	maxFileSize       = 10 * 1024 * 1024 // 10MB
)

type fileBaseline struct {
	hash string
	size int64
}

type IntegrityDetector struct {
	baselines map[string]fileBaseline
	reported  map[string]time.Time
	firstRun  bool
}

var monitoredFiles = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/group",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
	"/etc/crontab",
	"/etc/hosts",
	"/etc/resolv.conf",
	"/root/.ssh/authorized_keys",
	"/etc/ld.so.preload", // classic userspace rootkit hijack point
}

var monitoredGlobs = []string{
	"/home/*/.ssh/authorized_keys",
	"/etc/sudoers.d/*",
	"/etc/cron.d/*",
	"/var/spool/cron/crontabs/*",    // per-user crontabs (Debian/Ubuntu)
	"/var/spool/cron/*",             // per-user crontabs (RHEL/CentOS)
	"/etc/systemd/system/*.service", // persistence via systemd unit
	"/etc/systemd/system/*.timer",   // persistence via systemd timer (cron replacement)
}

func NewIntegrityDetector() *IntegrityDetector {
	return &IntegrityDetector{
		baselines: make(map[string]fileBaseline),
		reported:  make(map[string]time.Time),
		firstRun:  true,
	}
}

func (d *IntegrityDetector) Scan() ScanResult {
	now := time.Now()

	// Prune expired cooldowns
	for k, t := range d.reported {
		if now.Sub(t) > integrityCooldown {
			delete(d.reported, k)
		}
	}

	// Gather all files to check
	files := make([]string, 0, len(monitoredFiles)+20)
	files = append(files, monitoredFiles...)
	for _, pattern := range monitoredGlobs {
		matches, _ := filepath.Glob(pattern)
		files = append(files, matches...)
	}

	var events []api.EventRequest
	filesChecked := 0
	filesChanged := 0

	for _, path := range files {
		hash, size, err := hashMonitored(path)
		if err != nil {
			// Gone: forgotten. Unreadable for now, or past the size limit:
			// its baseline is kept.
			if errors.Is(err, fs.ErrNotExist) {
				delete(d.baselines, path)
			}
			continue
		}
		filesChecked++

		current := fileBaseline{hash: hash, size: size}
		prev, exists := d.baselines[path]

		if !exists {
			d.baselines[path] = current
			continue
		}

		if prev.hash == current.hash {
			continue
		}

		// Hash changed
		filesChanged++
		d.baselines[path] = current

		if d.firstRun {
			continue
		}

		if _, cooled := d.reported[path]; cooled {
			continue
		}

		severity := fileSeverity(path)

		events = append(events, api.EventRequest{
			Type:     "integrity_change",
			Severity: severity,
			Details: map[string]string{
				"file":     path,
				"old_hash": prev.hash,
				"new_hash": current.hash,
				"old_size": fmt.Sprintf("%d", prev.size),
				"new_size": fmt.Sprintf("%d", current.size),
			},
			OccurredAt: now.UTC().Format(time.RFC3339),
		})
		d.reported[path] = now
	}

	d.firstRun = false
	return ScanResult{
		Events: events,
		Summary: map[string]string{
			"files_monitored": fmt.Sprintf("%d", len(files)),
			"files_checked":   fmt.Sprintf("%d", filesChecked),
			"files_changed":   fmt.Sprintf("%d", filesChanged),
			"baselines":       fmt.Sprintf("%d", len(d.baselines)),
		},
	}
}

// errNotMonitored: the path is not a regular file of at most maxFileSize
// bytes reached the way hashMonitored allows.
var errNotMonitored = errors.New("not a regular file within the size limit")

// userTrees are where a file's directory belongs to a user, who may put a
// FIFO, a device or a symbolic link in a monitored file's place.
var userTrees = []string{"/home/"}

// hashMonitored returns the SHA-256 and size of a monitored file. It reads
// only a regular file of at most maxFileSize bytes, never waits on it (a
// FIFO is opened without blocking, then refused) and never reads more than
// that size (/dev/zero or a growing file can't keep it busy). In a user's
// tree (~/.ssh/authorized_keys) neither the file nor its directory may be
// a symbolic link: a user could point them at root's files.
func hashMonitored(path string) (string, int64, error) {
	f, err := openMonitored(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxFileSize {
		return "", 0, errNotMonitored
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxFileSize {
		return "", 0, errNotMonitored
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func openMonitored(path string) (*os.File, error) {
	const flags = unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC
	inUserTree := false
	for _, t := range userTrees {
		if strings.HasPrefix(path, t) {
			inUserTree = true
		}
	}
	if !inUserTree {
		return os.OpenFile(path, flags, 0)
	}
	// The directory, then the file in it, neither through a symlink.
	dfd, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, filepath.Base(path), flags|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func fileSeverity(path string) string {
	base := filepath.Base(path)

	// Critical: sudoers, authorized_keys, LD_PRELOAD hijack
	if base == "sudoers" || base == "authorized_keys" || base == "ld.so.preload" ||
		strings.Contains(path, "sudoers.d/") {
		return "critical"
	}

	// Warning: shadow, sshd_config, crontab (system + per-user), systemd persistence units
	if base == "shadow" || base == "sshd_config" || base == "crontab" ||
		strings.Contains(path, "cron.d/") || strings.Contains(path, "/cron/") ||
		strings.HasSuffix(base, ".service") || strings.HasSuffix(base, ".timer") {
		return "warning"
	}

	// Info: passwd, group, hosts, resolv.conf
	return "info"
}
