package airgap

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleLicence(now time.Time) Licence {
	return Licence{Org: "Example Defence", LicenceID: "L-1", Servers: 10, Features: []string{"airgap"},
		IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(30*24*time.Hour + time.Hour)}
}

func TestLicenceIssueAndCheck(t *testing.T) {
	k, priv := testKey(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	data, err := IssueLicence(priv, sampleLicence(now))
	if err != nil {
		t.Fatal(err)
	}
	st := CheckLicenceData(data, []Key{k}, now)
	if !st.Valid || st.Licence.Org != "Example Defence" || st.DaysLeft != 31 || st.Problem != "" {
		t.Fatalf("valid licence: %+v", st)
	}
	// Expired, issued in the future, other key.
	if st := CheckLicenceData(data, []Key{k}, now.Add(40*24*time.Hour)); st.Valid || !strings.Contains(st.Problem, "expired") || st.DaysLeft >= 0 {
		t.Fatalf("expired: %+v", st)
	}
	if st := CheckLicenceData(data, []Key{k}, now.Add(-3*24*time.Hour)); st.Valid || !strings.Contains(st.Problem, "future") {
		t.Fatalf("not yet issued: %+v", st)
	}
	other, _ := testKey(t)
	if st := CheckLicenceData(data, []Key{other}, now); st.Valid || st.Licence != nil {
		t.Fatalf("other key: %+v", st)
	}
}

func TestLicenceTampering(t *testing.T) {
	k, priv := testKey(t)
	now := time.Now()
	data, err := IssueLicence(priv, sampleLicence(now))
	if err != nil {
		t.Fatal(err)
	}
	// More servers, a later expiry: the signature no longer matches.
	for _, edit := range [][2]string{{`"servers": 10`, `"servers": 1000`}, {`"org": "Example Defence"`, `"org": "Someone Else"`}} {
		changed := bytes.Replace(data, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(changed, data) {
			t.Fatalf("edit %q not applied to %s", edit[0], data)
		}
		if st := CheckLicenceData(changed, []Key{k}, now); st.Valid {
			t.Errorf("edited licence (%s) accepted", edit[1])
		}
	}
	// A bundle-context signature is not a licence signature.
	var f licenceFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, f.Licence); err != nil {
		t.Fatal(err)
	}
	if _, err := verify([]Key{k}, licenceContext, compact.Bytes(), mustB64(t, f.Signature)); err != nil {
		t.Fatalf("licence signature: %v", err)
	}
	if _, err := verify([]Key{k}, bundleContext, compact.Bytes(), mustB64(t, f.Signature)); err == nil {
		t.Fatal("licence signature verified as a bundle manifest signature")
	}
	for name, d := range map[string]string{"empty": ``, "not json": `x`, "no signature": `{"licence":{}}`, "huge": strings.Repeat(" ", maxLicenceFile+1)} {
		if st := CheckLicenceData([]byte(d), []Key{k}, now); st.Valid {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestLicenceIssueChecks(t *testing.T) {
	_, priv := testKey(t)
	now := time.Now()
	for name, edit := range map[string]func(*Licence){
		"no org":           func(l *Licence) { l.Org = " " },
		"no id":            func(l *Licence) { l.LicenceID = "" },
		"negative servers": func(l *Licence) { l.Servers = -1 },
		"no expiry":        func(l *Licence) { l.ExpiresAt = time.Time{} },
		"backwards":        func(l *Licence) { l.ExpiresAt = l.IssuedAt.Add(-time.Hour) },
	} {
		l := sampleLicence(now)
		edit(&l)
		if _, err := IssueLicence(priv, l); err == nil {
			t.Errorf("%s: issued", name)
		}
	}
}

func TestCheckLicenceFile(t *testing.T) {
	k, priv := testKey(t)
	p := filepath.Join(t.TempDir(), "license.json")
	if st := CheckLicence(p, []Key{k}, time.Now()); st.Present || st.Valid || st.Problem == "" {
		t.Fatalf("missing: %+v", st)
	}
	data, _ := IssueLicence(priv, sampleLicence(time.Now()))
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := CheckLicence(p, []Key{k}, time.Now()); !st.Valid {
		t.Fatalf("installed: %+v", st)
	}
}

func TestDaysUntil(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		d    time.Duration
		want int
	}{{0, 0}, {23 * time.Hour, 1}, {25 * time.Hour, 2}, {-time.Hour, -1}, {-24 * time.Hour, -1}, {-25 * time.Hour, -2}} {
		if got := daysUntil(now, now.Add(c.d)); got != c.want {
			t.Errorf("%s: %d, want %d", c.d, got, c.want)
		}
	}
}

func TestBuiltinKeysParse(t *testing.T) {
	for _, k := range append(parseBuiltin(builtinBundleKeys), parseBuiltin(builtinLicenceKeys)...) {
		if len(k.Pub) != 32 || k.ID() == "" {
			t.Fatalf("key %+v", k)
		}
	}
	b, l := parseBuiltin(builtinBundleKeys), parseBuiltin(builtinLicenceKeys)
	for _, x := range b {
		for _, y := range l {
			if bytes.Equal(x.Pub, y.Pub) {
				t.Fatal("the same key signs bundles and licences")
			}
		}
	}
}

// TestBuiltinKeysReal: a release trusts only the real InfraFence keys,
// never a test key (the release workflow checks keys.go as well).
func TestBuiltinKeysReal(t *testing.T) {
	want := map[string]string{
		"InfraFence bundle key 2026":         "DAk5xRYf/Iq6g/YpiLxAlTlcsmtl8eqdRrmrduRADoc=",
		"InfraFence licence key 2026":        "7bQQwPsTBAsLn2icpiMJYsmMcvgF7X9WrvlSPuZFzdQ=",
		"InfraFence online licence key 2026": "Q3HgWNcLAuubxy2loT5gRFLI+i+PyHe7DIWM2PWhEFc=",
	}
	all := append(append([]builtinKey{}, builtinBundleKeys...), builtinLicenceKeys...)
	if len(all) != len(want) {
		t.Fatalf("%d built-in keys, want %d", len(all), len(want))
	}
	for _, k := range all {
		if strings.Contains(strings.ToUpper(k.Name), "TEST") || want[k.Name] != k.PublicKey {
			t.Errorf("unexpected built-in key %q %s", k.Name, k.PublicKey)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub")
	p, err := WriteKeyPair(priv, pub)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(priv); fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v", fi.Mode())
	}
	if _, err := WriteKeyPair(priv, pub); err == nil {
		t.Fatal("existing key overwritten")
	}
	k, err := ReadPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Public().(ed25519.PublicKey), p) {
		t.Fatal("private key does not match the public key")
	}
	data, _ := os.ReadFile(pub)
	got, err := ParsePublicKey(data)
	if err != nil || !bytes.Equal(got, p) {
		t.Fatalf("public key %v %v", got, err)
	}
	if err := os.Chmod(priv, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateKey(priv); err == nil {
		t.Fatal("world-readable private key used")
	}
	for name, d := range map[string]string{"garbage": "x", "short": "AAAA", "pem private": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"} {
		if _, err := ParsePublicKey([]byte(d)); err == nil {
			t.Errorf("%s parsed", name)
		}
	}
}

func TestBundleKeysExtraFile(t *testing.T) {
	defer func(p string) { ExtraBundleKeyPath = p }(ExtraBundleKeyPath)
	dir := t.TempDir()
	ExtraBundleKeyPath = filepath.Join(dir, "bundle-signing.pub")
	keys, err := BundleKeys()
	if err != nil || len(keys) != len(builtinBundleKeys) {
		t.Fatalf("no extra key: %d %v", len(keys), err)
	}
	pub, _, _ := GenerateKey()
	if err := os.WriteFile(ExtraBundleKeyPath, []byte(b64(pub)), 0o644); err != nil {
		t.Fatal(err)
	}
	keys, err = BundleKeys()
	if err != nil || len(keys) != len(builtinBundleKeys)+1 || !bytes.Equal(keys[len(keys)-1].Pub, pub) {
		t.Fatalf("extra key: %d %v", len(keys), err)
	}
	if err := os.Chmod(ExtraBundleKeyPath, 0o666); err != nil {
		t.Fatal(err)
	}
	keys, err = BundleKeys()
	if err == nil || len(keys) != len(builtinBundleKeys) {
		t.Fatalf("writable extra key used: %d %v", len(keys), err)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLicenceHas(t *testing.T) {
	var none *Licence
	if none.Has(FeatureMesh) {
		t.Error("nil licence grants mesh")
	}
	for _, c := range []struct {
		features []string
		want     bool
	}{
		{nil, false},
		{[]string{"airgapped"}, false},
		{[]string{"airgap", "meshy"}, false},
		{[]string{"mesh"}, true},
		{[]string{" Mesh "}, true},
		{[]string{"airgapped", "enterprise"}, true},
		{[]string{"ENTERPRISE"}, true},
	} {
		l := &Licence{Features: c.features}
		if got := l.Has(FeatureMesh); got != c.want {
			t.Errorf("%q: Has(mesh) = %v", c.features, got)
		}
	}
	// Features survive the signature: a licence read back still has them,
	// and a feature added to a signed licence breaks the signature.
	k, priv := testKey(t)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := sampleLicence(now)
	l.Features = []string{"airgapped"}
	data, err := IssueLicence(priv, l)
	if err != nil {
		t.Fatal(err)
	}
	if st := CheckLicenceData(data, []Key{k}, now); !st.Valid || st.Licence.Has(FeatureMesh) {
		t.Fatalf("%+v", st)
	}
	forged := bytes.Replace(data, []byte(`"airgapped"`), []byte(`"airgapped", "mesh"`), 1)
	if bytes.Equal(forged, data) {
		t.Fatal("edit not applied")
	}
	if st := CheckLicenceData(forged, []Key{k}, now); st.Licence != nil {
		t.Fatalf("feature added to a signed licence accepted: %+v", st)
	}
}
