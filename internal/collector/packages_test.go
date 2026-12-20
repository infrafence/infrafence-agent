package collector

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/infrafence/infrafence-agent/internal/malware"
)

func TestParseDpkgKeepsInstalledWithSource(t *testing.T) {
	out := "ii \topenssh-server\t1:9.2p1-2+deb12u3\topenssh\t1:9.2p1-2+deb12u3\n" +
		"rc \told-thing\t1.0\told-thing\t1.0\n" +
		"ii \tlibssl3\t3.0.15-1~deb12u1\topenssl\t3.0.15-1~deb12u1\n" +
		"ii \tbash\t5.2.15-2+b7\t\t\n"
	got := parseDpkg(out)
	if len(got) != 3 {
		t.Fatalf("got %d packages: %+v", len(got), got)
	}
	if got[0].Source != "openssh" || got[1].Source != "openssl" {
		t.Fatalf("sources: %+v", got)
	}
	if got[2].Source != "bash" || got[2].SourceVersion != "5.2.15-2+b7" {
		t.Fatalf("missing source falls back to the binary: %+v", got[2])
	}
}

func TestParseRPM(t *testing.T) {
	out := "openssl-libs\t1:3.0.7-27.el9\topenssl-3.0.7-27.el9.src.rpm\n" +
		"gpg-pubkey\t3228467c-613798eb\t(none)\n" +
		"bash\t5.1.8-9.el9\tbash-5.1.8-9.el9.src.rpm\n"
	got := parseRPM(out)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Name != "openssl-libs" || got[0].Version != "1:3.0.7-27.el9" || got[0].Source != "openssl" {
		t.Fatalf("got %+v", got[0])
	}
}

func TestMagentoPackages(t *testing.T) {
	got := magentoPackages([]malware.MagentoInstall{
		{Root: "/var/www/shop", Edition: "community", Version: "2.4.7-p3"},
		{Root: "/home/acme/commerce", Edition: "enterprise", Version: "2.4.6-p5"},
	})
	want := []Package{
		{Name: "magento/community-edition", Version: "2.4.7-p3", Ecosystem: "Packagist", Path: "/var/www/shop"},
		{Name: "magento/community-edition", Version: "2.4.6-p5", Ecosystem: "Packagist", Path: "/home/acme/commerce"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
	// An OS package carries no ecosystem: the JSON stays as before.
	b, _ := json.Marshal(Package{Name: "bash", Version: "5.2"})
	if string(b) != `{"name":"bash","version":"5.2"}` {
		t.Errorf("OS package JSON changed: %s", b)
	}
}
