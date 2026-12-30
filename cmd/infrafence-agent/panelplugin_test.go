package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/infrafence/infrafence-agent/internal/api"
	"github.com/infrafence/infrafence-agent/internal/panel"
)

// withPluginFiles points the WHM plugin's VERSION file into a temporary
// directory and fakes the package database.
func withPluginFiles(t *testing.T, pkgVersion string) (versionFile string, queries *int) {
	t.Helper()
	saved, savedQuery := panelPluginByPanel["cpanel"], panelPluginQuery
	p := saved
	p.versionFile = filepath.Join(t.TempDir(), "VERSION")
	panelPluginByPanel["cpanel"] = p
	n := 0
	panelPluginQuery = func(pkg string) string {
		n++
		if pkg != "infrafence-whm" {
			t.Errorf("package %q", pkg)
		}
		return pkgVersion
	}
	resetPanelPluginCache()
	t.Cleanup(func() {
		panelPluginByPanel["cpanel"], panelPluginQuery = saved, savedQuery
		resetPanelPluginCache()
	})
	return p.versionFile, &n
}

func TestDetectPanelPlugin(t *testing.T) {
	file, queries := withPluginFiles(t, "")
	if p := detectPanelPlugin("cpanel"); p != nil {
		t.Errorf("nothing installed: %+v", p)
	}
	os.WriteFile(file, []byte("1.0.2\n"), 0o644)
	if p := detectPanelPlugin("cpanel"); p == nil || *p != (api.PanelPlugin{Panel: "whm", Version: "1.0.2"}) {
		t.Errorf("VERSION file: %+v", p)
	}
	if *queries != 1 {
		t.Errorf("package database asked %d times, want only without the file", *queries)
	}
	for _, bad := range []string{"", "unknown\n", "1.0.2<script>\n", "\n1.0.2\n"} {
		os.WriteFile(file, []byte(bad), 0o644)
		if p := detectPanelPlugin("cpanel"); p != nil {
			t.Errorf("%q: %+v", bad, p)
		}
	}
	// A link is not followed.
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, []byte("9.9.9\n"), 0o644)
	os.Remove(file)
	os.Symlink(target, file)
	if p := detectPanelPlugin("cpanel"); p != nil {
		t.Errorf("symlink followed: %+v", p)
	}
	// Other panels have no plugin version yet.
	for _, id := range []string{"cloudpanel", ""} {
		if p := detectPanelPlugin(id); p != nil {
			t.Errorf("%s: %+v", id, p)
		}
	}
}

// The DirectAdmin plugin has only its VERSION file: the package database
// is never asked (not even with an empty package name).
func TestDetectPanelPluginDirectAdmin(t *testing.T) {
	saved, savedQuery := panelPluginByPanel["directadmin"], panelPluginQuery
	p := saved
	if p.name != "directadmin" || p.versionFile != "/usr/local/directadmin/plugins/infrafence/VERSION" || p.pkg != "" {
		t.Fatalf("directadmin plugin: %+v", p)
	}
	p.versionFile = filepath.Join(t.TempDir(), "VERSION")
	panelPluginByPanel["directadmin"] = p
	panelPluginQuery = func(pkg string) string {
		t.Errorf("package database asked for %q", pkg)
		return "9.9.9"
	}
	t.Cleanup(func() { panelPluginByPanel["directadmin"], panelPluginQuery = saved, savedQuery })

	if v := detectPanelPlugin("directadmin"); v != nil {
		t.Errorf("not installed: %+v", v)
	}
	os.WriteFile(p.versionFile, []byte("1.0.0\n"), 0o644)
	if v := detectPanelPlugin("directadmin"); v == nil || *v != (api.PanelPlugin{Panel: "directadmin", Version: "1.0.0"}) {
		t.Errorf("VERSION file: %+v", v)
	}
	for _, bad := range []string{"", "1.0.0 beta\n", "$(id)\n", "1.0.0-" + string(make([]byte, 100))} {
		os.WriteFile(p.versionFile, []byte(bad), 0o644)
		if v := detectPanelPlugin("directadmin"); v != nil {
			t.Errorf("%q: %+v", bad, v)
		}
	}
	// Too big: only the first 64 bytes are read.
	os.WriteFile(p.versionFile, append([]byte("1.0.0"), make([]byte, 1<<20)...), 0o644)
	if v := detectPanelPlugin("directadmin"); v != nil {
		t.Errorf("big file: %+v", v)
	}
	// A link is not followed.
	target := filepath.Join(t.TempDir(), "elsewhere")
	os.WriteFile(target, []byte("1.0.0\n"), 0o644)
	os.Remove(p.versionFile)
	os.Symlink(target, p.versionFile)
	if v := detectPanelPlugin("directadmin"); v != nil {
		t.Errorf("symlink followed: %+v", v)
	}
}

// The Plesk extension's VERSION file is where Plesk puts the extension's
// plib directory.
func TestDetectPanelPluginPlesk(t *testing.T) {
	saved := panelPluginByPanel["plesk"]
	p := saved
	if p.name != "plesk" || p.versionFile != "/usr/local/psa/admin/plib/modules/infrafence/VERSION" || p.pkg != "" {
		t.Fatalf("plesk extension: %+v", p)
	}
	p.versionFile = filepath.Join(t.TempDir(), "VERSION")
	panelPluginByPanel["plesk"] = p
	t.Cleanup(func() { panelPluginByPanel["plesk"] = saved })
	if v := detectPanelPlugin("plesk"); v != nil {
		t.Errorf("not installed: %+v", v)
	}
	os.WriteFile(p.versionFile, []byte("1.0.0\n"), 0o644)
	if v := detectPanelPlugin("plesk"); v == nil || *v != (api.PanelPlugin{Panel: "plesk", Version: "1.0.0"}) {
		t.Errorf("VERSION file: %+v", v)
	}
}

func TestDetectPanelPluginFromPackage(t *testing.T) {
	withPluginFiles(t, "1.0.3")
	if p := detectPanelPlugin("cpanel"); p == nil || p.Version != "1.0.3" {
		t.Errorf("package: %+v", p)
	}
}

// Detected once, then at most hourly; the heartbeat uses the cache.
func TestPanelPluginCachedHourly(t *testing.T) {
	saved := panelPluginDetect
	t.Cleanup(func() { panelPluginDetect = saved; resetPanelPluginCache() })
	resetPanelPluginCache()
	n, ver := 0, "1.0.2"
	panelPluginDetect = func(string) *api.PanelPlugin { n++; return &api.PanelPlugin{Panel: "whm", Version: ver} }
	for range 5 {
		if p := panelPlugin("cpanel"); p == nil || p.Version != "1.0.2" {
			t.Fatalf("got %+v", p)
		}
	}
	if n != 1 {
		t.Fatalf("detected %d times, want 1", n)
	}
	ver = "1.0.3"
	panelPluginCache.Lock()
	panelPluginCache.at = time.Now().Add(-panelPluginEvery)
	panelPluginCache.Unlock()
	if p := panelPlugin("cpanel"); p == nil || p.Version != "1.0.3" || n != 2 {
		t.Fatalf("after an hour: %+v (%d)", p, n)
	}
	// Not a panel with a plugin: nothing is read.
	if p := panelPlugin("cloudpanel"); p != nil || n != 2 {
		t.Fatalf("cloudpanel: %+v (%d)", p, n)
	}
	// The caller's copy can't change the cache.
	panelPlugin("cpanel").Version = "x"
	if p := panelPlugin("cpanel"); p.Version != "1.0.3" {
		t.Fatalf("cache changed: %+v", p)
	}
}

// An update of the plugin is seen at the next call, not an hour later.
func TestPanelPluginVersionFileChange(t *testing.T) {
	savedDetect, savedStamp := panelPluginDetect, panelPluginStamp
	t.Cleanup(func() { panelPluginDetect, panelPluginStamp = savedDetect, savedStamp; resetPanelPluginCache() })
	resetPanelPluginCache()
	n, ver, stamp := 0, "1.0.2", "a"
	panelPluginDetect = func(string) *api.PanelPlugin { n++; return &api.PanelPlugin{Panel: "whm", Version: ver} }
	panelPluginStamp = func(string) string { return stamp }
	for range 3 {
		panelPlugin("cpanel")
	}
	if n != 1 {
		t.Fatalf("detected %d times, want 1", n)
	}
	ver, stamp = "1.1.0", "b"
	if p := panelPlugin("cpanel"); p == nil || p.Version != "1.1.0" || n != 2 {
		t.Fatalf("after the update: %+v (%d)", p, n)
	}
	// Removed: detected again (no plugin), then cached.
	stamp = ""
	panelPluginDetect = func(string) *api.PanelPlugin { n++; return nil }
	if p := panelPlugin("cpanel"); p != nil || n != 3 {
		t.Fatalf("after removal: %+v (%d)", p, n)
	}
	panelPlugin("cpanel")
	if n != 3 {
		t.Fatalf("detected %d times, want 3", n)
	}
}

func TestVersionFileStamp(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "VERSION")
	if versionFileStamp(f) != "" {
		t.Fatal("missing file has a stamp")
	}
	if err := os.WriteFile(f, []byte("1.0.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := versionFileStamp(f)
	if err := os.WriteFile(f, []byte("1.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(f, time.Now().Add(time.Minute), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if b := versionFileStamp(f); a == "" || b == "" || a == b {
		t.Fatalf("stamps %q %q", a, b)
	}
	if err := os.Symlink(f, filepath.Join(dir, "link")); err == nil && versionFileStamp(filepath.Join(dir, "link")) != "" {
		t.Fatal("a link has a stamp")
	}
}

func TestPanelStatusPluginVersions(t *testing.T) {
	withFakePanel(t)
	r := handlePanel(panel.Request{Command: "status"})
	if r["plugin_installed"] != "1.0.2" || r["plugin_latest"] != nil {
		t.Errorf("before a sync with it: %v %v", r["plugin_installed"], r["plugin_latest"])
	}
	panelNoteSync(&api.SyncResponse{PanelPluginLatest: []byte(`{"whm":"1.0.3"}`)})
	if r := handlePanel(panel.Request{Command: "status"}); r["plugin_installed"] != "1.0.2" || r["plugin_latest"] != "1.0.3" {
		t.Errorf("after: %v %v", r["plugin_installed"], r["plugin_latest"])
	}
	// A dashboard that stops sending it, or sends garbage.
	panelNoteSync(&api.SyncResponse{PanelPluginLatest: []byte(`{"whm":"<b>"}`)})
	if r := handlePanel(panel.Request{Command: "status"}); r["plugin_latest"] != nil {
		t.Errorf("garbage: %v", r["plugin_latest"])
	}
	// DirectAdmin: its own plugin and latest release.
	panelInfo.panelID = "directadmin"
	panelPluginDetect = func(id string) *api.PanelPlugin {
		if id != "directadmin" {
			return nil
		}
		return &api.PanelPlugin{Panel: "directadmin", Version: "1.0.0"}
	}
	resetPanelPluginCache()
	panelNoteSync(&api.SyncResponse{PanelPluginLatest: []byte(`{"whm":"1.0.3","directadmin":"1.0.1"}`)})
	if r := handlePanel(panel.Request{Command: "status"}); r["plugin_installed"] != "1.0.0" || r["plugin_latest"] != "1.0.1" {
		t.Errorf("directadmin: %v %v", r["plugin_installed"], r["plugin_latest"])
	}
	// Plesk: its own extension.
	panelInfo.panelID = "plesk"
	panelPluginDetect = func(id string) *api.PanelPlugin {
		if id != "plesk" {
			return nil
		}
		return &api.PanelPlugin{Panel: "plesk", Version: "1.0.0"}
	}
	resetPanelPluginCache()
	panelNoteSync(&api.SyncResponse{PanelPluginLatest: []byte(`{"plesk":"1.0.1"}`)})
	if r := handlePanel(panel.Request{Command: "status"}); r["plugin_installed"] != "1.0.0" || r["plugin_latest"] != "1.0.1" {
		t.Errorf("plesk: %v %v", r["plugin_installed"], r["plugin_latest"])
	}
	// Without the extension, and only WHM's release known: both null but present.
	panelPluginDetect = func(string) *api.PanelPlugin { return nil }
	resetPanelPluginCache()
	panelNoteSync(&api.SyncResponse{PanelPluginLatest: []byte(`{"whm":"1.0.3"}`)})
	r = handlePanel(panel.Request{Command: "status"})
	if v, ok := r["plugin_installed"]; !ok || v != nil {
		t.Errorf("plesk installed: %v", v)
	}
	if v, ok := r["plugin_latest"]; !ok || v != nil {
		t.Errorf("plesk latest: %v", v)
	}
}
