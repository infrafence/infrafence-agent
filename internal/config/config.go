package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// defaultPath is where the config lives without INFRAFENCE_CONFIG
// (path_freebsd.go: /usr/local/etc on FreeBSD).
var defaultPath = "/etc/infrafence/config.json"

type Config struct {
	ServerURL    string `json:"server_url"`
	AgentToken   string `json:"agent_token"`
	AgentID      int64  `json:"agent_id"`
	ReverbURL    string `json:"reverb_url"`
	ReverbAppKey string `json:"reverb_app_key"`
	AuthEndpoint string `json:"auth_endpoint"`
	// Panel turns on the hosting panel socket and commands on a host
	// without cPanel/WHM or Plesk (where they are on by themselves).
	Panel bool `json:"panel,omitempty"`
	// Kind is what registered: "" or "server" for the server agent,
	// "opnsense" for the firewall appliance (FreeBSD build only).
	Kind string `json:"kind,omitempty"`
	// OfflineAlertCommand is an executable run (directly, no shell) when
	// the dashboard has been unreachable for OfflineAlertAfterMinutes, at
	// each reminder and on recovery. Empty: none. See OfflineAlert.
	OfflineAlertCommand string `json:"offline_alert_command,omitempty"`
	// OfflineAlertAfterMinutes is how long the dashboard must be
	// unreachable before the local warning; 0: DefaultOfflineAlertAfter.
	OfflineAlertAfterMinutes int `json:"offline_alert_after_minutes,omitempty"`
	// Mesh shares bans with other agents directly (mesh.go); nil or not
	// enabled: off.
	Mesh *MeshConfig `json:"mesh,omitempty"`
}

// DefaultOfflineAlertAfter is how long the dashboard may be unreachable
// before the agent warns locally, unless the config says otherwise.
const DefaultOfflineAlertAfter = 15 * time.Minute

// Bounds of offline_alert_after_minutes.
const (
	minOfflineAlertAfter = time.Minute
	maxOfflineAlertAfter = 7 * 24 * time.Hour
)

// OfflineAlert returns the delay before the local offline warning and the
// alert command to run, validated. The command must be an absolute path to
// a regular, executable file owned by root (or by the agent's own user) and
// writable by no one else, in directories that only root (or the agent's
// user) can change: the agent runs it as root. Symlinks are resolved and
// the resolved path is what is checked (ResolveAlertCommand); the agent
// checks again right before each run. A problem returns the default delay
// or the delay alone, and an error saying what was refused; the agent logs
// it and goes on without the command.
func (c *Config) OfflineAlert() (after time.Duration, command string, err error) {
	after = DefaultOfflineAlertAfter
	var errs []error
	if c.OfflineAlertAfterMinutes != 0 {
		d := time.Duration(c.OfflineAlertAfterMinutes) * time.Minute
		if d < minOfflineAlertAfter || d > maxOfflineAlertAfter {
			errs = append(errs, fmt.Errorf("offline_alert_after_minutes=%d out of range (1-%d): using %d", c.OfflineAlertAfterMinutes, int(maxOfflineAlertAfter/time.Minute), int(DefaultOfflineAlertAfter/time.Minute)))
		} else {
			after = d
		}
	}
	if c.OfflineAlertCommand != "" {
		if _, cerr := ResolveAlertCommand(c.OfflineAlertCommand); cerr != nil {
			errs = append(errs, fmt.Errorf("offline_alert_command not used: %w", cerr))
		} else {
			command = c.OfflineAlertCommand
		}
	}
	return after, command, errors.Join(errs...)
}

// ResolveAlertCommand checks offline_alert_command and returns the path to
// execute: p with every symlink resolved. p must be an absolute, clean path
// without arguments or shell syntax; the resolved file must be a regular
// executable, not writable by group or others, owned by root or by this
// process's user; and every directory above it, up to /, must be owned by
// root or by this process's user and not writable by group or others. A
// group/other-writable directory with the sticky bit (like /tmp) is
// accepted only when the entry under it is owned by root or by this
// process's user, so no one else can rename or replace it. Run it again
// right before executing, and execute the path it returns.
func ResolveAlertCommand(p string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", fmt.Errorf("%q must be an absolute, clean path", p)
	}
	if strings.ContainsAny(p, " \t\n;|&$`<>") {
		return "", fmt.Errorf("%q: a path to one executable, no arguments or shell syntax", p)
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(resolved) {
		return "", fmt.Errorf("%s resolves to a relative path", p)
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", resolved)
	}
	if st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s is not executable", resolved)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("%s is writable by group or others", resolved)
	}
	if !trustedOwner(st) {
		uid, _ := fileOwner(st)
		return "", fmt.Errorf("%s is owned by uid %d (root or the agent's user expected)", resolved, uid)
	}
	// Walk the directories above it: each one's mode decides whether the
	// entry below it (child) can be replaced by someone else.
	child, childSt := resolved, st
	for {
		dir := filepath.Dir(child)
		dst, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !dst.IsDir() {
			return "", fmt.Errorf("%s is not a directory", dir)
		}
		if !trustedOwner(dst) {
			uid, _ := fileOwner(dst)
			return "", fmt.Errorf("directory %s is owned by uid %d (root or the agent's user expected)", dir, uid)
		}
		if dst.Mode().Perm()&0o022 != 0 {
			if dst.Mode()&os.ModeSticky == 0 {
				return "", fmt.Errorf("directory %s is writable by group or others", dir)
			}
			if !trustedOwner(childSt) {
				return "", fmt.Errorf("%s is in the shared directory %s and not owned by root or the agent's user", child, dir)
			}
		}
		if dir == child || dir == "/" {
			break
		}
		child, childSt = dir, dst
	}
	return resolved, nil
}

// trustedOwner: owned by root or by this process's user (true where the
// platform has no owner).
func trustedOwner(st os.FileInfo) bool {
	uid, ok := fileOwner(st)
	return !ok || uid == 0 || uid == os.Geteuid()
}

func path() string {
	if p := os.Getenv("INFRAFENCE_CONFIG"); p != "" {
		return p
	}
	return defaultPath
}

func Load() (*Config, error) {
	data, err := os.ReadFile(path())
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	if cfg.ServerURL == "" || cfg.AgentToken == "" {
		return nil, errors.New("config is incomplete: server_url and agent_token are required")
	}

	return &cfg, nil
}

func Save(cfg *Config) error {
	p := path()

	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(p, data, 0o600)
}

// Path is the config file in use (INFRAFENCE_CONFIG or the default).
func Path() string { return path() }

// fileOwner is the owner uid of a stat result, where the platform has one.
func fileOwner(st os.FileInfo) (int, bool) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(sys.Uid), true
	}
	return 0, false
}
