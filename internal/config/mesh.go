package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	pathpkg "path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MeshConfig is the "mesh" section of the config: bans shared directly with
// other agents on the same network, without the dashboard (docs/mesh.md).
// Off unless Enabled; nothing listens then.
type MeshConfig struct {
	Enabled bool `json:"enabled"`
	// Listen is the TCP address peers connect to; "": DefaultMeshListen.
	Listen string `json:"listen,omitempty"`
	// Peers are the other agents, host:port each. No discovery: only these
	// are sent bans and only their addresses may connect.
	Peers []string `json:"peers,omitempty"`
	// KeyFile holds the mesh's shared secret ("infrafence-agent mesh
	// keygen"): owned by root (or the agent's user), mode 0600.
	KeyFile string `json:"key_file,omitempty"`
	// Accept lists the ban reasons taken from peers, as shell patterns
	// ("ssh_*", "wp_bruteforce"); empty: all. Country blocks (geoblock_*)
	// are never shared.
	Accept []string `json:"accept,omitempty"`
	// MaxBansPerMinute bounds the bans taken from each peer; 0:
	// DefaultMeshMaxBansPerMinute.
	MaxBansPerMinute int `json:"max_bans_per_minute,omitempty"`
	// MaxBans bounds the bans from peers in force at once; 0:
	// DefaultMeshMaxBans.
	MaxBans int `json:"max_bans,omitempty"`
	// MaxTTLMinutes bounds how long a ban from a peer lasts here; 0:
	// MaxMeshTTL (24 hours, also the upper limit).
	MaxTTLMinutes int `json:"max_ttl_minutes,omitempty"`
}

// Mesh defaults and limits.
const (
	DefaultMeshPort             = 27946
	DefaultMeshMaxBansPerMinute = 60
	DefaultMeshMaxBans          = 2000
	MaxMeshTTL                  = 24 * time.Hour
	maxMeshPeers                = 64
	maxMeshBans                 = 50000
	maxMeshBansPerMinute        = 6000
)

// DefaultMeshListen is every address, port DefaultMeshPort.
var DefaultMeshListen = ":" + strconv.Itoa(DefaultMeshPort)

// MeshSettings is the mesh section validated, with the key file's content.
type MeshSettings struct {
	Listen           string
	Peers            []string
	Key              []byte
	Accept           []string
	MaxBansPerMinute int
	MaxBans          int
	MaxTTL           time.Duration
}

// MeshSettings returns the validated mesh settings, nil when the mesh is
// off. Any problem is an error and the mesh is not started (the agent
// itself runs as usual).
func (c *Config) MeshSettings() (*MeshSettings, error) {
	m := c.Mesh
	if m == nil || !m.Enabled {
		return nil, nil
	}
	s := &MeshSettings{
		Listen:           m.Listen,
		MaxBansPerMinute: m.MaxBansPerMinute,
		MaxBans:          m.MaxBans,
		MaxTTL:           MaxMeshTTL,
	}
	if s.Listen == "" {
		s.Listen = DefaultMeshListen
	}
	if _, err := splitHostPort(s.Listen, true); err != nil {
		return nil, fmt.Errorf("mesh.listen: %w", err)
	}
	if len(m.Peers) == 0 {
		return nil, errors.New("mesh.peers is empty")
	}
	if len(m.Peers) > maxMeshPeers {
		return nil, fmt.Errorf("mesh.peers: %d peers, at most %d", len(m.Peers), maxMeshPeers)
	}
	seen := map[string]bool{}
	for _, p := range m.Peers {
		p = strings.TrimSpace(p)
		host, err := splitHostPort(p, false)
		if err != nil {
			return nil, fmt.Errorf("mesh.peers: %q: %w", p, err)
		}
		if host == "" {
			return nil, fmt.Errorf("mesh.peers: %q: a host is needed", p)
		}
		if seen[p] {
			return nil, fmt.Errorf("mesh.peers: %q is listed twice", p)
		}
		seen[p] = true
		s.Peers = append(s.Peers, p)
	}
	for _, a := range m.Accept {
		if _, err := pathpkg.Match(a, ""); err != nil || a == "" {
			return nil, fmt.Errorf("mesh.accept: %q is not a valid pattern", a)
		}
		s.Accept = append(s.Accept, a)
	}
	switch {
	case s.MaxBansPerMinute == 0:
		s.MaxBansPerMinute = DefaultMeshMaxBansPerMinute
	case s.MaxBansPerMinute < 1 || s.MaxBansPerMinute > maxMeshBansPerMinute:
		return nil, fmt.Errorf("mesh.max_bans_per_minute=%d out of range (1-%d)", s.MaxBansPerMinute, maxMeshBansPerMinute)
	}
	switch {
	case s.MaxBans == 0:
		s.MaxBans = DefaultMeshMaxBans
	case s.MaxBans < 1 || s.MaxBans > maxMeshBans:
		return nil, fmt.Errorf("mesh.max_bans=%d out of range (1-%d)", s.MaxBans, maxMeshBans)
	}
	if m.MaxTTLMinutes != 0 {
		d := time.Duration(m.MaxTTLMinutes) * time.Minute
		if d < time.Minute || d > MaxMeshTTL {
			return nil, fmt.Errorf("mesh.max_ttl_minutes=%d out of range (1-%d)", m.MaxTTLMinutes, int(MaxMeshTTL/time.Minute))
		}
		s.MaxTTL = d
	}
	if m.KeyFile == "" {
		return nil, errors.New("mesh.key_file is not set (create one with: infrafence-agent mesh keygen --out /etc/infrafence/mesh.key)")
	}
	key, err := ReadSecretFile(m.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("mesh.key_file: %w", err)
	}
	s.Key = key
	return s, nil
}

// splitHostPort checks host:port with a port 1-65535; the host may be
// empty only when emptyHost (a listen address).
func splitHostPort(hp string, emptyHost bool) (string, error) {
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return "", err
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("port %q out of range", port)
	}
	if host == "" && !emptyHost {
		return "", errors.New("a host is needed")
	}
	if strings.ContainsAny(host, " \t\n/") {
		return "", fmt.Errorf("host %q is not valid", host)
	}
	return host, nil
}

// maxSecretFile bounds a secret file read.
const maxSecretFile = 4096

// ReadSecretFile reads a file holding a secret (the mesh key). p must be an
// absolute, clean path; with symlinks resolved, the file must be a regular
// file owned by root (or by the agent's own user), readable and writable by
// its owner only (no group or other bits), in directories owned by root (or
// the agent's user) and not writable by group or others (a sticky
// directory only for an entry owned by root or the agent's user), like
// offline_alert_command. Anything else is refused with the reason.
func ReadSecretFile(p string) ([]byte, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return nil, fmt.Errorf("%q must be an absolute, clean path", p)
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", resolved)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s has mode %04o: it must be readable by its owner only (chmod 600)", resolved, st.Mode().Perm())
	}
	if !trustedOwner(st) {
		uid, _ := fileOwner(st)
		return nil, fmt.Errorf("%s is owned by uid %d (root expected: chown root:root)", resolved, uid)
	}
	if st.Size() > maxSecretFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", resolved, maxSecretFile)
	}
	if err := checkDirsAbove(resolved, st); err != nil {
		return nil, err
	}
	return os.ReadFile(resolved)
}

// checkDirsAbove walks the directories above resolved up to /: none may let
// anyone but root (or the agent's user) replace the entry below it.
func checkDirsAbove(resolved string, st os.FileInfo) error {
	child, childSt := resolved, st
	for {
		dir := filepath.Dir(child)
		dst, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if !dst.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
		if !trustedOwner(dst) {
			uid, _ := fileOwner(dst)
			return fmt.Errorf("directory %s is owned by uid %d (root or the agent's user expected)", dir, uid)
		}
		if dst.Mode().Perm()&0o022 != 0 {
			if dst.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("directory %s is writable by group or others", dir)
			}
			if !trustedOwner(childSt) {
				return fmt.Errorf("%s is in the shared directory %s and not owned by root or the agent's user", child, dir)
			}
		}
		if dir == child || dir == "/" {
			return nil
		}
		child, childSt = dir, dst
	}
}
