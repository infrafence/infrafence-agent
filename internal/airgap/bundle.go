package airgap

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// An offline update bundle (.ifbundle) is a gzip-compressed tar archive:
//
//	manifest.json   what the bundle holds: format, version, created_at,
//	                min_agent_version, key_id and every payload file with
//	                its kind, size and SHA-256
//	manifest.sig    base64 Ed25519 signature of the manifest's exact bytes
//	                (after the bundle context line, see sign.go)
//	<payload files> agent binaries with their release signatures, lists,
//	                YARA rules, the country database (see the Kind* names)
//
// Open checks it whole before anything outside its own staging directory
// is touched. The manifest and its signature must be the archive's first
// two entries: the signature is checked against the trusted keys and the
// manifest's own limits (number of files, sizes, names) before any payload
// is read. Then only the files the signed manifest lists are staged, each
// with exactly its signed size (a decompression bomb stops there) and
// checked against its SHA-256 as it is written; any other entry, a
// symlink, hard link, device or directory, an absolute or ".." name,
// refuses the bundle. Payload files are unpacked under names of Open's own
// choosing, never under the names in the archive.

// Payload kinds.
const (
	// KindAgentBinary is an agent executable for OS/Arch, version Version;
	// it travels with its InfraFence release signature (KindAgentSignature,
	// same path plus ".sig"), checked by the updater as for a download.
	KindAgentBinary    = "agent_binary"
	KindAgentSignature = "agent_signature"
	// KindSyncLists is SyncLists in JSON: what the dashboard's sync
	// delivers (threat feed, bot fingerprints, WAF rules, malware
	// signatures).
	KindSyncLists = "sync_lists"
	// KindThreatFeeds and KindBotList are the lists the agent downloads
	// itself (Spamhaus, Emerging Threats; the bot lists), in the agent's
	// cache format ({"fetched_at", "items"}).
	KindThreatFeeds = "threat_feeds"
	KindBotList     = "bot_list"
	// KindYaraRules is the filtered YARA Forge rule set (yara-forge-web.yar),
	// Version its release.
	KindYaraRules = "yara_rules"
	// KindGeoIP is the country database (MaxMind DB format).
	KindGeoIP = "geoip"
	// KindAgentPkg is the agent's FreeBSD package (infrafence-agent-<Version>.pkg,
	// as the release builds it for the OPNsense repository) for OS "freebsd"
	// and Arch: firewall appliances are updated through pkg(8), never by
	// replacing the binary. pkg does not sign single package files: it
	// travels with its InfraFence release signature (KindAgentSignature,
	// same path plus ".sig", cosign sign-blob as on the release), checked
	// by the importer before anything reads the package.
	KindAgentPkg = "agent_pkg"
)

var knownKinds = map[string]bool{
	KindAgentBinary: true, KindAgentSignature: true, KindSyncLists: true, KindThreatFeeds: true,
	KindBotList: true, KindYaraRules: true, KindGeoIP: true, KindAgentPkg: true,
}

// VersionBound is the highest version a bundle made at t may carry: the
// day after t as YYYYMMDDHHMMSS (the default version is t in that form; a
// plain counter stays far below). A bundle cannot set the floor of the
// bundles to come out of their reach.
func VersionBound(t time.Time) uint64 {
	v, _ := strconv.ParseUint(t.UTC().Add(24*time.Hour).Format("20060102150405"), 10, 64)
	return v
}

// Format is the bundle format this agent reads and writes.
const Format = 1

// Archive names of the manifest and its signature.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
)

// Hard limits of a bundle.
const (
	// MaxArchiveBytes bounds the archive as read (compressed).
	MaxArchiveBytes = 1 << 30
	// MaxUnpackedBytes bounds the files once unpacked, all together.
	MaxUnpackedBytes = 2 << 30
	// MaxFileBytes bounds one payload file.
	MaxFileBytes = 400 << 20
	// MaxFiles bounds the payload files.
	MaxFiles = 64
	// maxManifestBytes and maxSignatureBytes bound the two control files.
	maxManifestBytes  = 1 << 20
	maxSignatureBytes = 1 << 10
	maxNameLen        = 200
	maxNameDepth      = 4
)

// The limits in force; lowered in tests.
var (
	maxArchive  int64 = MaxArchiveBytes
	maxUnpacked int64 = MaxUnpackedBytes
	maxFile     int64 = MaxFileBytes
	maxFiles          = MaxFiles
)

// Manifest describes a bundle.
type Manifest struct {
	Format int `json:"format"`
	// Version only grows: an agent refuses a bundle older than the last one
	// it imported.
	Version         uint64    `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	MinAgentVersion string    `json:"min_agent_version,omitempty"`
	// KeyID names the key that signed it (Key.ID), for the messages.
	KeyID string `json:"key_id"`
	Files []File `json:"files"`
}

// File is one payload file.
type File struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// For agent binaries: the platform and version; for YARA rules the
	// version.
	OS      string `json:"os,omitempty"`
	Arch    string `json:"arch,omitempty"`
	Version string `json:"version,omitempty"`
}

// SyncLists is the KindSyncLists payload: lists as the dashboard's sync
// sends them (internal/api types, kept as raw JSON here and decoded by the
// agent).
type SyncLists struct {
	ThreatFeed        json.RawMessage `json:"threat_feed,omitempty"`
	BotFingerprints   json.RawMessage `json:"bot_fingerprints,omitempty"`
	WafRules          json.RawMessage `json:"waf_rules,omitempty"`
	MalwareSignatures json.RawMessage `json:"malware_signatures,omitempty"`
}

var nameChars = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// checkName: a plain relative archive name, "a/b.c", no "." or ".."
// element, no absolute path or backslash, limited length and depth.
func checkName(name string) error {
	if name == "" || len(name) > maxNameLen {
		return fmt.Errorf("archive name of %d bytes", len(name))
	}
	if strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || path.Clean(name) != name {
		return fmt.Errorf("archive name %q is not a plain relative path", name)
	}
	parts := strings.Split(name, "/")
	if len(parts) > maxNameDepth {
		return fmt.Errorf("archive name %q is too deep", name)
	}
	for _, p := range parts {
		if p == "." || p == ".." || !nameChars.MatchString(p) {
			return fmt.Errorf("archive name %q has a forbidden element %q", name, p)
		}
	}
	return nil
}

// check validates a manifest's own content (the files themselves are
// checked against it by Open).
func (m *Manifest) check() error {
	if m.Format != Format {
		return fmt.Errorf("bundle format %d, this agent reads format %d", m.Format, Format)
	}
	if m.Version == 0 {
		return errors.New("bundle version missing")
	}
	if m.CreatedAt.IsZero() {
		return errors.New("bundle created_at missing")
	}
	if b := VersionBound(m.CreatedAt); m.Version > b {
		return fmt.Errorf("bundle version %d is beyond its creation time (at most %d, the day after it in YYYYMMDDHHMMSS)", m.Version, b)
	}
	if len(m.Files) == 0 {
		return errors.New("the bundle holds no file")
	}
	if len(m.Files) > maxFiles {
		return fmt.Errorf("%d files, at most %d", len(m.Files), maxFiles)
	}
	seen := map[string]bool{}
	byPath := map[string]File{}
	var total int64
	for _, f := range m.Files {
		if err := checkName(f.Path); err != nil {
			return err
		}
		if f.Path == ManifestName || f.Path == SignatureName {
			return fmt.Errorf("payload named %s", f.Path)
		}
		if seen[f.Path] {
			return fmt.Errorf("%s listed twice", f.Path)
		}
		seen[f.Path] = true
		byPath[f.Path] = f
		if !knownKinds[f.Kind] {
			return fmt.Errorf("%s: unknown kind %q", f.Path, f.Kind)
		}
		if f.Size < 0 || f.Size > maxFile {
			return fmt.Errorf("%s: size %d out of range", f.Path, f.Size)
		}
		total += f.Size
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size || strings.ToLower(f.SHA256) != f.SHA256 {
			return fmt.Errorf("%s: SHA-256 %q is not 64 lower-case hex digits", f.Path, f.SHA256)
		}
		if f.Kind == KindAgentBinary && (f.OS == "" || f.Arch == "" || f.Version == "") {
			return fmt.Errorf("%s: an agent binary needs os, arch and version", f.Path)
		}
		if f.Kind == KindAgentPkg && (f.OS != "freebsd" || f.Arch == "" || f.Version == "") {
			return fmt.Errorf("%s: an agent package needs os freebsd, arch and version", f.Path)
		}
	}
	if total > maxUnpacked {
		return fmt.Errorf("files of %d bytes in all, at most %d", total, maxUnpacked)
	}
	for _, f := range m.Files {
		if f.Kind == KindAgentBinary || f.Kind == KindAgentPkg {
			if s, ok := byPath[f.Path+".sig"]; !ok || s.Kind != KindAgentSignature {
				return fmt.Errorf("%s: its release signature %s.sig is missing", f.Path, f.Path)
			}
		}
	}
	return nil
}

// ── Reading ───────────────────────────────────────────────────────────

// Bundle is a bundle opened and verified by Open; its payload files are in
// a staging directory until Close.
type Bundle struct {
	Manifest Manifest
	// ManifestSHA256 identifies this exact bundle (hex).
	ManifestSHA256 string
	// Key signed it.
	Key    Key
	dir    string
	staged map[string]string // archive name → staged file
}

// Open reads the bundle from r into a new directory under stagingParent,
// and verifies it (see the top of this file). Close removes the directory;
// on error nothing is left.
func Open(r io.Reader, keys []Key, stagingParent string) (b *Bundle, err error) {
	dir, err := os.MkdirTemp(stagingParent, "bundle-")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	staging := &Bundle{dir: dir, staged: map[string]string{}}
	b = staging
	defer func() {
		if err != nil {
			staging.Close()
		}
	}()

	limited := &limitReader{r: r, left: maxArchive}
	br := bufio.NewReader(limited)
	var tr *tar.Reader
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("not a bundle: %w", err)
		}
		zr.Multistream(false)
		tr = tar.NewReader(zr)
	} else {
		tr = tar.NewReader(br)
	}

	// manifest.json and manifest.sig come first (Build writes them so):
	// the signature is checked, and the manifest believed, before a single
	// payload byte is written to disk. Payloads are then staged only under
	// the names and sizes the signed manifest lists.
	next := func(want string, max int64) ([]byte, error) {
		hdr, err := tr.Next()
		if err != nil {
			if limited.hit {
				return nil, fmt.Errorf("archive larger than %d bytes", maxArchive)
			}
			return nil, fmt.Errorf("not a bundle: %s missing (%v)", want, err)
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Name != want {
			return nil, fmt.Errorf("not a bundle: the archive must start with %s and %s (found %q first)", ManifestName, SignatureName, hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, max+1))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", want, err)
		}
		if int64(len(data)) > max {
			return nil, fmt.Errorf("%s larger than %d bytes", want, max)
		}
		return data, nil
	}
	manifest, err := next(ManifestName, maxManifestBytes)
	if err != nil {
		return nil, err
	}
	sigText, err := next(SignatureName, maxSignatureBytes)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", SignatureName, err)
	}
	// The signature before anything in the manifest is believed.
	if b.Key, err = verify(keys, bundleContext, manifest, sig); err != nil {
		return nil, fmt.Errorf("bundle refused: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(manifest)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b.Manifest); err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestName, err)
	}
	if err := b.Manifest.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestName, err)
	}
	listed := map[string]File{}
	var total int64
	for _, f := range b.Manifest.Files {
		listed[f.Path] = f
		total += f.Size
	}
	if err := checkFreeSpace(dir, total); err != nil {
		return nil, err
	}

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if limited.hit {
				return nil, fmt.Errorf("archive larger than %d bytes", maxArchive)
			}
			return nil, fmt.Errorf("not a valid bundle archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("archive entry %q is not a regular file (type %q): refused", hdr.Name, hdr.Typeflag)
		}
		if err := checkName(hdr.Name); err != nil {
			return nil, err
		}
		f, ok := listed[hdr.Name]
		if !ok {
			return nil, fmt.Errorf("%s is in the archive but not in the signed manifest", hdr.Name)
		}
		if _, dup := b.staged[hdr.Name]; dup {
			return nil, fmt.Errorf("%s appears twice in the archive", hdr.Name)
		}
		if hdr.Size != f.Size {
			return nil, fmt.Errorf("%s does not match the manifest (%d bytes; signed: %d bytes)", hdr.Name, hdr.Size, f.Size)
		}
		staged := filepath.Join(dir, fmt.Sprintf("f%03d", len(b.staged)))
		b.staged[hdr.Name] = staged
		got, _, err := stageFile(staged, tr, f.Size)
		if err != nil {
			if limited.hit {
				return nil, fmt.Errorf("archive larger than %d bytes", maxArchive)
			}
			return nil, fmt.Errorf("%s: %w", hdr.Name, err)
		}
		if got != f.SHA256 {
			return nil, fmt.Errorf("%s does not match the manifest (SHA-256 %s; signed: %s)", hdr.Name, got, f.SHA256)
		}
	}
	for _, f := range b.Manifest.Files {
		if _, ok := b.staged[f.Path]; !ok {
			return nil, fmt.Errorf("%s is listed in the manifest but not in the archive", f.Path)
		}
	}
	sum := sha256.Sum256(manifest)
	b.ManifestSHA256 = hex.EncodeToString(sum[:])
	return b, nil
}

// stageFile copies the next size bytes of r to path (0600, new) and returns
// their SHA-256.
func stageFile(path string, r io.Reader, size int64) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("%d bytes, the archive header says %d", n, size)
	}
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// limitReader fails once more than left bytes are read, and says so.
type limitReader struct {
	r    io.Reader
	left int64
	hit  bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		l.hit = true
		return 0, errors.New("size limit reached")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

// Path is where f's verified content is staged.
func (b *Bundle) Path(f File) string { return b.staged[f.Path] }

// ReadFile returns f's verified content (only for files that fit in
// memory: lists, rules, signatures).
func (b *Bundle) ReadFile(f File) ([]byte, error) {
	p, ok := b.staged[f.Path]
	if !ok {
		return nil, fmt.Errorf("%s not in the bundle", f.Path)
	}
	return os.ReadFile(p)
}

// Files returns the payload files of kind.
func (b *Bundle) Files(kind string) []File {
	var out []File
	for _, f := range b.Manifest.Files {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

// Lookup returns the payload file at an archive path.
func (b *Bundle) Lookup(p string) (File, bool) {
	for _, f := range b.Manifest.Files {
		if f.Path == p {
			return f, true
		}
	}
	return File{}, false
}

// Close removes the staging directory.
func (b *Bundle) Close() error {
	if b == nil || b.dir == "" {
		return nil
	}
	err := os.RemoveAll(b.dir)
	b.dir = ""
	return err
}

// ── Building ──────────────────────────────────────────────────────────

// Source is one payload file to put in a bundle: File without Size and
// SHA256 (Build fills them) and where the content comes from.
type Source struct {
	File
	// FromPath is the file to read; Data is used when it is empty.
	FromPath string
	Data     []byte
}

// BuildOptions are the manifest fields Build does not compute.
type BuildOptions struct {
	Version         uint64
	CreatedAt       time.Time
	MinAgentVersion string
}

// Build writes a signed bundle of sources to w and returns its manifest.
// Each file is read twice (hashed, then copied); a file that changes in
// between fails the build.
func Build(w io.Writer, priv ed25519.PrivateKey, opts BuildOptions, sources []Source) (*Manifest, error) {
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("not an Ed25519 key")
	}
	m := Manifest{Format: Format, Version: opts.Version, CreatedAt: opts.CreatedAt.UTC().Truncate(time.Second),
		MinAgentVersion: opts.MinAgentVersion, KeyID: KeyID(pub)}
	for _, s := range sources {
		f := s.File
		sum, size, err := hashSource(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
		f.SHA256, f.Size = sum, size
		m.Files = append(m.Files, f)
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	if err := m.check(); err != nil {
		return nil, err
	}
	manifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	manifest = append(manifest, '\n')
	sig := base64.StdEncoding.EncodeToString(sign(priv, bundleContext, manifest)) + "\n"

	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	mtime := m.CreatedAt
	put := func(name string, size int64, r io.Reader) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: mtime, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := io.Copy(tw, r)
		return err
	}
	if err := put(ManifestName, int64(len(manifest)), strings.NewReader(string(manifest))); err != nil {
		return nil, err
	}
	if err := put(SignatureName, int64(len(sig)), strings.NewReader(sig)); err != nil {
		return nil, err
	}
	bySrc := map[string]Source{}
	for _, s := range sources {
		bySrc[s.Path] = s
	}
	for _, f := range m.Files {
		if err := copySource(bySrc[f.Path], f, put); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return &m, nil
}

func openSource(s Source) (io.ReadCloser, error) {
	if s.FromPath == "" {
		return io.NopCloser(strings.NewReader(string(s.Data))), nil
	}
	return os.Open(s.FromPath)
}

func hashSource(s Source) (string, int64, error) {
	r, err := openSource(s)
	if err != nil {
		return "", 0, err
	}
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, maxFile+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxFile {
		return "", 0, fmt.Errorf("larger than %d bytes", maxFile)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copySource(s Source, f File, put func(string, int64, io.Reader) error) error {
	r, err := openSource(s)
	if err != nil {
		return err
	}
	defer r.Close()
	h := sha256.New()
	if err := put(f.Path, f.Size, io.TeeReader(io.LimitReader(r, f.Size), h)); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return errors.New("changed while the bundle was built")
	}
	return nil
}
