package airgap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return Key{Name: "test", Pub: pub}, priv
}

func sampleSources() []Source {
	return []Source{
		{File: File{Path: "lists/sync.json", Kind: KindSyncLists}, Data: []byte(`{"threat_feed":[]}`)},
		{File: File{Path: "agent/infrafence-agent-linux-amd64", Kind: KindAgentBinary, OS: "linux", Arch: "amd64", Version: "1.0.99"}, Data: []byte("ELF binary")},
		{File: File{Path: "agent/infrafence-agent-linux-amd64.sig", Kind: KindAgentSignature}, Data: []byte("c2ln\n")},
	}
}

func buildBundle(t *testing.T, priv ed25519.PrivateKey, sources []Source) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := Build(&buf, priv, BuildOptions{Version: 7, CreatedAt: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)}, sources); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBuildOpenRoundTrip(t *testing.T) {
	k, priv := testKey(t)
	data := buildBundle(t, priv, sampleSources())
	b, err := Open(bytes.NewReader(data), []Key{k}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.Manifest.Version != 7 || b.Manifest.KeyID != k.ID() || len(b.Manifest.Files) != 3 || b.Key.Name != "test" {
		t.Fatalf("manifest %+v key %+v", b.Manifest, b.Key)
	}
	bins := b.Files(KindAgentBinary)
	if len(bins) != 1 || bins[0].Version != "1.0.99" {
		t.Fatalf("binaries %+v", bins)
	}
	got, err := b.ReadFile(bins[0])
	if err != nil || string(got) != "ELF binary" {
		t.Fatalf("binary content %q %v", got, err)
	}
	if _, ok := b.Lookup("agent/infrafence-agent-linux-amd64.sig"); !ok {
		t.Fatal("signature not found")
	}
	dir := b.dir
	b.Close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("staging directory left: %v", err)
	}
}

func TestOpenRefusesOtherKey(t *testing.T) {
	_, priv := testKey(t)
	other, _ := testKey(t)
	parent := t.TempDir()
	if _, err := Open(bytes.NewReader(buildBundle(t, priv, sampleSources())), []Key{other}, parent); err == nil || !strings.Contains(err.Error(), "trusted") {
		t.Fatalf("bundle of another key: %v", err)
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Fatalf("staging left after a refusal: %v", left)
	}
}

// entry is one raw archive entry for the hand-made archives below.
type entry struct {
	name     string
	typ      byte
	data     []byte
	linkname string
}

func rawArchive(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o600, Size: int64(len(e.data)), Linkname: e.linkname}
		if typ != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// signedEntries returns manifest and signature entries for files (signed
// with priv) followed by the payload entries.
func signedEntries(t *testing.T, priv ed25519.PrivateKey, m Manifest, payload []entry) []entry {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(sign(priv, bundleContext, data))
	return append([]entry{{name: ManifestName, data: data}, {name: SignatureName, data: []byte(sig)}}, payload...)
}

func fileOf(path, kind string, data []byte) File {
	sum := sha256.Sum256(data)
	return File{Path: path, Kind: kind, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

func TestOpenRefusesBadArchives(t *testing.T) {
	k, priv := testKey(t)
	good := []byte(`{"threat_feed":[]}`)
	created := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	m := Manifest{Format: Format, Version: 3, CreatedAt: created, KeyID: k.ID(), Files: []File{fileOf("lists/sync.json", KindSyncLists, good)}}
	signed := signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}})
	cases := map[string][]entry{
		"payload first":        {signed[2], signed[0], signed[1]},
		"signature first":      {signed[1], signed[0], signed[2]},
		"payload between":      {signed[0], signed[2], signed[1]},
		"wrong size":           signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: append([]byte(" "), good...)}}),
		"payload changed":      signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: []byte(`{"threat_feed":[1]}`)}}),
		"payload missing":      signedEntries(t, priv, m, nil),
		"extra file":           signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}, {name: "lists/x.json", data: good}}),
		"duplicate":            signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}, {name: "lists/sync.json", data: good}}),
		"symlink":              signedEntries(t, priv, m, []entry{{name: "lists/sync.json", typ: tar.TypeSymlink, linkname: "/etc/shadow"}}),
		"hard link":            signedEntries(t, priv, m, []entry{{name: "lists/sync.json", typ: tar.TypeLink, linkname: "manifest.json"}}),
		"directory":            signedEntries(t, priv, m, []entry{{name: "lists", typ: tar.TypeDir}, {name: "lists/sync.json", data: good}}),
		"traversal":            signedEntries(t, priv, m, []entry{{name: "../../etc/cron.d/x", data: good}}),
		"absolute":             signedEntries(t, priv, m, []entry{{name: "/etc/cron.d/x", data: good}}),
		"dot element":          signedEntries(t, priv, m, []entry{{name: "lists/./sync.json", data: good}}),
		"backslash":            signedEntries(t, priv, m, []entry{{name: `lists\sync.json`, data: good}}),
		"no signature":         {{name: ManifestName, data: []byte(`{}`)}, {name: "lists/sync.json", data: good}},
		"unsigned manifest":    {{name: ManifestName, data: []byte(`{"format":1}`)}, {name: SignatureName, data: []byte(base64.StdEncoding.EncodeToString(make([]byte, 64)))}},
		"manifest twice":       append(signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}}), entry{name: ManifestName, data: []byte(`{}`)}),
		"signature not base64": {{name: ManifestName, data: []byte(`{}`)}, {name: SignatureName, data: []byte("%%%")}},
	}
	// A manifest signed with the licence context is not a bundle manifest.
	md, _ := json.Marshal(m)
	cases["licence context"] = []entry{{name: ManifestName, data: md}, {name: SignatureName, data: []byte(base64.StdEncoding.EncodeToString(sign(priv, licenceContext, md)))}, {name: "lists/sync.json", data: good}}
	// Unknown manifest fields, unknown kinds, a binary without signature.
	cases["unknown field"] = signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}})
	cases["unknown field"][0].data = bytes.Replace(cases["unknown field"][0].data, []byte(`"format"`), []byte(`"surprise":1,"format"`), 1)
	cases["unknown field"][1].data = []byte(base64.StdEncoding.EncodeToString(sign(priv, bundleContext, cases["unknown field"][0].data)))
	bad := m
	bad.Files = []File{fileOf("x/run.sh", "script", good)}
	cases["unknown kind"] = signedEntries(t, priv, bad, []entry{{name: "x/run.sh", data: good}})
	bin := fileOf("agent/a", KindAgentBinary, good)
	bin.OS, bin.Arch, bin.Version = "linux", "amd64", "9.9.9"
	bad.Files = []File{bin}
	cases["binary without signature"] = signedEntries(t, priv, bad, []entry{{name: "agent/a", data: good}})
	bad.Files = []File{fileOf("lists/sync.json", KindSyncLists, good)}
	bad.Format = 2
	cases["future format"] = signedEntries(t, priv, bad, []entry{{name: "lists/sync.json", data: good}})
	bad.Format, bad.Version = Format, 0
	cases["no version"] = signedEntries(t, priv, bad, []entry{{name: "lists/sync.json", data: good}})
	bad.Version, bad.CreatedAt = 3, time.Time{}
	cases["no created_at"] = signedEntries(t, priv, bad, []entry{{name: "lists/sync.json", data: good}})
	bad.Version, bad.CreatedAt = 1<<63, created
	cases["version beyond its time"] = signedEntries(t, priv, bad, []entry{{name: "lists/sync.json", data: good}})

	for name, entries := range cases {
		parent := t.TempDir()
		b, err := Open(bytes.NewReader(rawArchive(t, entries)), []Key{k}, parent)
		if err == nil {
			b.Close()
			t.Errorf("%s: accepted", name)
			continue
		}
		if left, _ := os.ReadDir(parent); len(left) != 0 {
			t.Errorf("%s: staging left: %v", name, left)
		}
	}
	// The good archive itself opens.
	b, err := Open(bytes.NewReader(rawArchive(t, signedEntries(t, priv, m, []entry{{name: "lists/sync.json", data: good}}))), []Key{k}, t.TempDir())
	if err != nil {
		t.Fatalf("good hand-made archive: %v", err)
	}
	b.Close()
}

func TestOpenLimits(t *testing.T) {
	k, priv := testKey(t)
	defer func(a, u, f int64, n int) { maxArchive, maxUnpacked, maxFile, maxFiles = a, u, f, n }(maxArchive, maxUnpacked, maxFile, maxFiles)
	created := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	manifest := func(files ...File) Manifest {
		return Manifest{Format: Format, Version: 3, CreatedAt: created, KeyID: k.ID(), Files: files}
	}

	// A decompression bomb: a few KB that unpack to far more than the
	// signed size stop at the signed size.
	zeros := make([]byte, 4<<20)
	small := fileOf("lists/sync.json", KindSyncLists, []byte(`{}`))
	bomb := rawArchive(t, signedEntries(t, priv, manifest(small), []entry{{name: "lists/sync.json", data: zeros}}))
	if len(bomb) > 64<<10 {
		t.Fatalf("bomb of %d bytes", len(bomb))
	}
	if _, err := Open(bytes.NewReader(bomb), []Key{k}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "does not match the manifest") {
		t.Fatalf("bomb: %v", err)
	}
	// A signed size above the limit for one file.
	maxFile = 1 << 20
	big := fileOf("lists/sync.json", KindSyncLists, zeros)
	if _, err := Open(bytes.NewReader(rawArchive(t, signedEntries(t, priv, manifest(big), nil))), []Key{k}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("file size: %v", err)
	}

	// The whole unpacked size.
	maxUnpacked = 1 << 20
	x, y := fileOf("a/x", KindGeoIP, make([]byte, 700<<10)), fileOf("a/y", KindGeoIP, make([]byte, 700<<10))
	if _, err := Open(bytes.NewReader(rawArchive(t, signedEntries(t, priv, manifest(x, y), nil))), []Key{k}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "in all") {
		t.Fatalf("unpacked total: %v", err)
	}

	// The archive as read.
	maxUnpacked, maxArchive = 1<<30, 2<<10
	bundle := buildBundle(t, priv, []Source{{File: File{Path: "geo/c.mmdb", Kind: KindGeoIP}, Data: randomBytes(t, 8<<10)}})
	if _, err := Open(bytes.NewReader(bundle), []Key{k}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "archive larger") {
		t.Fatalf("archive size: %v", err)
	}

	// The number of files.
	maxArchive, maxFiles = 1<<30, 2
	var many []File
	for _, n := range []string{"a/1", "a/2", "a/3"} {
		many = append(many, fileOf(n, KindGeoIP, []byte("x")))
	}
	if _, err := Open(bytes.NewReader(rawArchive(t, signedEntries(t, priv, manifest(many...), nil))), []Key{k}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "at most 2") {
		t.Fatalf("file count: %v", err)
	}
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// A bundle with a bad signature is refused before its payload is read:
// nothing of it reaches the disk.
func TestOpenChecksSignatureFirst(t *testing.T) {
	k, _ := testKey(t)
	_, other := testKey(t)
	payload := randomBytes(t, 1<<20)
	f := fileOf("geo/c.mmdb", KindGeoIP, payload)
	m := Manifest{Format: Format, Version: 3, CreatedAt: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC), KeyID: k.ID(), Files: []File{f}}
	archive := rawArchive(t, signedEntries(t, other, m, []entry{{name: f.Path, data: payload}}))
	r := &countingReader{r: bytes.NewReader(archive)}
	parent := t.TempDir()
	if _, err := Open(r, []Key{k}, parent); err == nil || !strings.Contains(err.Error(), "bundle refused") {
		t.Fatalf("foreign key: %v", err)
	}
	if r.n > int64(len(archive))/2 {
		t.Fatalf("%d of %d bytes read before the signature was refused", r.n, len(archive))
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
}

func TestCheckFreeSpace(t *testing.T) {
	dir := t.TempDir()
	if err := checkFreeSpace(dir, 1); err != nil {
		t.Fatal(err)
	}
	if err := checkFreeSpace(dir, 1<<62); err == nil || !strings.Contains(err.Error(), "free space") {
		t.Fatalf("huge bundle: %v", err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	// Not crypto: a non-compressible filler.
	x := uint32(2463534242)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

func TestOpenPlainTar(t *testing.T) {
	k, priv := testKey(t)
	gz := buildBundle(t, priv, sampleSources())
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(bytes.NewReader(plain), []Key{k}, t.TempDir())
	if err != nil {
		t.Fatalf("uncompressed bundle: %v", err)
	}
	b.Close()
}

func TestBuildFromPathAndChecks(t *testing.T) {
	_, priv := testKey(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "feeds.json")
	if err := os.WriteFile(p, []byte(`{"fetched_at":"2026-12-25T00:00:00Z","items":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	m, err := Build(&buf, priv, BuildOptions{Version: 1, CreatedAt: time.Now()}, []Source{{File: File{Path: "intel/threat_feeds.json", Kind: KindThreatFeeds}, FromPath: p}})
	if err != nil || len(m.Files) != 1 || m.Files[0].Size == 0 {
		t.Fatalf("build: %+v %v", m, err)
	}
	for name, src := range map[string]Source{
		"bad name":       {File: File{Path: "../x", Kind: KindGeoIP}, Data: []byte("x")},
		"unknown kind":   {File: File{Path: "a/x", Kind: "shell"}, Data: []byte("x")},
		"missing file":   {File: File{Path: "a/x", Kind: KindGeoIP}, FromPath: filepath.Join(dir, "nope")},
		"pkg for linux":  {File: File{Path: "agent/x.pkg", Kind: KindAgentPkg, OS: "linux", Arch: "amd64", Version: "1.0.55"}, Data: []byte("x")},
		"pkg no arch":    {File: File{Path: "agent/x.pkg", Kind: KindAgentPkg, OS: "freebsd", Version: "1.0.55"}, Data: []byte("x")},
		"pkg no version": {File: File{Path: "agent/x.pkg", Kind: KindAgentPkg, OS: "freebsd", Arch: "amd64"}, Data: []byte("x")},
	} {
		if _, err := Build(io.Discard, priv, BuildOptions{Version: 1}, []Source{src}); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	if _, err := Build(io.Discard, priv, BuildOptions{Version: 0}, []Source{{File: File{Path: "a/x", Kind: KindGeoIP}, Data: []byte("x")}}); err == nil {
		t.Error("bundle without version built")
	}
	// An agent package travels with its release signature, as a binary does.
	pkg := Source{File: File{Path: "agent/infrafence-agent-freebsd-amd64-1.0.55.pkg", Kind: KindAgentPkg, OS: "freebsd", Arch: "amd64", Version: "1.0.55"}, Data: []byte("pkg")}
	if _, err := Build(io.Discard, priv, BuildOptions{Version: 1, CreatedAt: time.Now()}, []Source{pkg}); err == nil {
		t.Error("agent package without its release signature built")
	}
	sig := Source{File: File{Path: pkg.File.Path + ".sig", Kind: KindAgentSignature}, Data: []byte("c2ln\n")}
	if _, err := Build(io.Discard, priv, BuildOptions{Version: 1, CreatedAt: time.Now()}, []Source{pkg, sig}); err != nil {
		t.Errorf("agent package: %v", err)
	}
}

func TestCheckDowngrade(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	m := func(v uint64) Manifest { return Manifest{Version: v, CreatedAt: now} }
	if err := CheckDowngrade(nil, m(1), "x", "k1", now); err != nil {
		t.Fatal(err)
	}
	var none *State
	last := none.Started(m(10), "aa", "k1", now)
	if last.Version != 10 || !last.Incomplete || last.Floors["k1"].Version != 10 {
		t.Fatalf("started %+v", last)
	}
	if err := CheckDowngrade(&last, m(9), "bb", "k1", now); err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("older: %v", err)
	}
	if err := CheckDowngrade(&last, m(10), "bb", "k1", now); err == nil {
		t.Fatal("other bundle with the same version accepted")
	}
	if err := CheckDowngrade(&last, m(10), "aa", "k1", now); err != nil {
		t.Fatalf("same bundle again: %v", err)
	}
	if err := CheckDowngrade(&last, m(11), "cc", "k1", now); err != nil {
		t.Fatalf("newer: %v", err)
	}
	// Another key has its own sequence, and its import keeps the first
	// key's floor.
	if err := CheckDowngrade(&last, m(2), "dd", "k2", now); err != nil {
		t.Fatalf("other key: %v", err)
	}
	both := last.Started(m(2), "dd", "k2", now)
	if both.Floors["k1"].Version != 10 || both.Floors["k2"].Version != 2 || both.Version != 2 {
		t.Fatalf("floors %+v", both)
	}
	if err := CheckDowngrade(&both, m(9), "ee", "k1", now); err == nil {
		t.Fatal("k1 downgrade accepted after a k2 import")
	}
	// Made in the future.
	future := Manifest{Version: 12, CreatedAt: now.Add(40 * 24 * time.Hour)}
	if err := CheckDowngrade(nil, future, "ff", "k1", now); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("future: %v", err)
	}
}

func TestVersionBound(t *testing.T) {
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if b := VersionBound(at); b != 20261227120000 {
		t.Fatalf("bound %d", b)
	}
	_, priv := testKey(t)
	src := []Source{{File: File{Path: "a/x", Kind: KindGeoIP}, Data: []byte("x")}}
	if _, err := Build(io.Discard, priv, BuildOptions{Version: 20261226120000, CreatedAt: at}, src); err != nil {
		t.Fatalf("timestamp version: %v", err)
	}
	if _, err := Build(io.Discard, priv, BuildOptions{Version: 20261228000000, CreatedAt: at}, src); err == nil {
		t.Fatal("version beyond its creation time built")
	}
}

func TestStateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "bundle-state.json")
	if st, err := LoadState(p); st != nil || err != nil {
		t.Fatalf("no state: %v %v", st, err)
	}
	in := State{Version: 5, ManifestSHA256: "ab", Applied: []string{"geoip"}}
	if err := SaveState(p, in); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(p)
	if err != nil || st.Version != 5 || st.Applied[0] != "geoip" {
		t.Fatalf("state %+v %v", st, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
