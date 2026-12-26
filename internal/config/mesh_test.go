package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeKey(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, "mesh.key")
	if err := os.WriteFile(p, []byte(strings.Repeat("ab", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMeshOffByDefault(t *testing.T) {
	for _, c := range []*Config{{}, {Mesh: &MeshConfig{}}, {Mesh: &MeshConfig{Peers: []string{"x:1"}}}} {
		if s, err := c.MeshSettings(); s != nil || err != nil {
			t.Errorf("%+v: %+v %v", c.Mesh, s, err)
		}
	}
	// An older config (no "mesh") and a config without it saved stay so.
	var c Config
	if err := json.Unmarshal([]byte(`{"server_url":"https://x","agent_token":"t"}`), &c); err != nil || c.Mesh != nil {
		t.Fatalf("%v %+v", err, c.Mesh)
	}
	b, _ := json.Marshal(&Config{ServerURL: "https://x"})
	if strings.Contains(string(b), "mesh") {
		t.Errorf("mesh saved when unset: %s", b)
	}
}

func TestMeshSettings(t *testing.T) {
	key := writeKey(t, t.TempDir(), 0o600)
	c := &Config{Mesh: &MeshConfig{Enabled: true, Peers: []string{"10.0.0.2:27946", " web2.lan:27946", "[fd00::3]:27946"}, KeyFile: key}}
	s, err := c.MeshSettings()
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != ":27946" || len(s.Peers) != 3 || s.Peers[1] != "web2.lan:27946" || s.MaxBansPerMinute != DefaultMeshMaxBansPerMinute ||
		s.MaxBans != DefaultMeshMaxBans || s.MaxTTL != 24*time.Hour || len(s.Key) != 65 {
		t.Fatalf("%+v", s)
	}
	c.Mesh.MaxTTLMinutes, c.Mesh.Accept, c.Mesh.Listen = 60, []string{"ssh_*"}, "10.0.0.1:7000"
	if s, err = c.MeshSettings(); err != nil || s.MaxTTL != time.Hour || s.Accept[0] != "ssh_*" || s.Listen != "10.0.0.1:7000" {
		t.Fatalf("%+v %v", s, err)
	}

	bad := map[string]func(m *MeshConfig){
		"no peers":       func(m *MeshConfig) { m.Peers = nil },
		"peer no port":   func(m *MeshConfig) { m.Peers = []string{"10.0.0.2"} },
		"peer port 0":    func(m *MeshConfig) { m.Peers = []string{"10.0.0.2:0"} },
		"peer no host":   func(m *MeshConfig) { m.Peers = []string{":27946"} },
		"peer twice":     func(m *MeshConfig) { m.Peers = []string{"a:1", "a:1"} },
		"listen":         func(m *MeshConfig) { m.Listen = "27946" },
		"accept":         func(m *MeshConfig) { m.Accept = []string{"[ssh"} },
		"rate":           func(m *MeshConfig) { m.MaxBansPerMinute = -1 },
		"cap":            func(m *MeshConfig) { m.MaxBans = 1 << 30 },
		"ttl":            func(m *MeshConfig) { m.MaxTTLMinutes = 2000 },
		"no key file":    func(m *MeshConfig) { m.KeyFile = "" },
		"relative key":   func(m *MeshConfig) { m.KeyFile = "mesh.key" },
		"missing key":    func(m *MeshConfig) { m.KeyFile = key + ".missing" },
		"key directory":  func(m *MeshConfig) { m.KeyFile = filepath.Dir(key) },
		"too many peers": func(m *MeshConfig) { m.Peers = make([]string, 65) },
	}
	for name, mod := range bad {
		m := MeshConfig{Enabled: true, Peers: []string{"10.0.0.2:27946"}, KeyFile: key}
		mod(&m)
		if s, err := (&Config{Mesh: &m}).MeshSettings(); err == nil || s != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	good := writeKey(t, dir, 0o600)
	if _, err := ReadSecretFile(good); err != nil {
		t.Fatalf("0600 key refused: %v", err)
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		d := t.TempDir()
		p := writeKey(t, d, mode)
		if _, err := ReadSecretFile(p); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	// A symlink is resolved and its target checked.
	link := filepath.Join(t.TempDir(), "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(link); err != nil {
		t.Errorf("symlink to a good key: %v", err)
	}
	// In a directory others can write to: refused.
	open := t.TempDir()
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	p := writeKey(t, open, 0o600)
	if _, err := ReadSecretFile(p); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("world-writable directory: %v", err)
	}
	// Too large.
	big := filepath.Join(t.TempDir(), "big.key")
	if err := os.WriteFile(big, make([]byte, maxSecretFile+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(big); err == nil {
		t.Error("oversized key accepted")
	}
}
