package phpconf

import (
	"os"
	"path/filepath"
	"testing"
)

// A cPanel account's .user.ini is read, but not through a symlink: one
// pointing at a file only root can read would put its values in a finding.
func TestSiteOverridesSkipSymlinkedUserIni(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"usr/local/cpanel", "home/a/public_html", "home/b/public_html", "secret"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "home/a/public_html/.user.ini"), []byte("display_errors = On\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret/php.ini"), []byte("allow_url_include = On\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "secret/php.ini"), filepath.Join(root, "home/b/public_html/.user.ini")); err != nil {
		t.Fatal(err)
	}
	got := siteOverrides(RootedEnv(root))
	if len(got) != 1 || got[0].Site != "a" {
		t.Fatalf("overrides: %+v", got)
	}
}
