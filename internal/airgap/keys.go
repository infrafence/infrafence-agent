package airgap

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"os"

	"github.com/infrafence/infrafence-agent/internal/config"
)

// The public keys the agent trusts, built in. Two separate keys: one signs
// offline update bundles, the other offline licences; neither is accepted
// for the other's job.
// Tests sign with keys of their own, injected through the hooks below: no
// test key ever belongs here (the release workflow checks this file).
var (
	builtinBundleKeys = []builtinKey{
		{Name: "InfraFence bundle key 2026", PublicKey: "DAk5xRYf/Iq6g/YpiLxAlTlcsmtl8eqdRrmrduRADoc="},
	}
	builtinLicenceKeys = []builtinKey{
		{Name: "InfraFence licence key 2026", PublicKey: "7bQQwPsTBAsLn2icpiMJYsmMcvgF7X9WrvlSPuZFzdQ="},
		// Signs the licences issued from the InfraFence admin area (each
		// signature needs its own authenticator code); the key above stays offline.
		{Name: "InfraFence online licence key 2026", PublicKey: "Q3HgWNcLAuubxy2loT5gRFLI+i+PyHe7DIWM2PWhEFc="},
	}
)

type builtinKey struct {
	Name      string
	PublicKey string // base64 of the 32-byte Ed25519 public key
}

// ExtraBundleKeyPath is an extra bundle key the administrator may trust (a
// copy of the organization's own signing key's public half). It is read only
// when it is a regular file owned by root, writable by no one else, in
// directories only root can change (config.CheckTrustedFile). There is no
// such file for licence keys.
var ExtraBundleKeyPath = "/etc/infrafence/bundle-signing.pub"

func parseBuiltin(list []builtinKey) []Key {
	keys := make([]Key, 0, len(list))
	for _, b := range list {
		raw, err := base64.StdEncoding.DecodeString(b.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			panic(fmt.Sprintf("airgap: built-in key %q is not a base64 Ed25519 public key", b.Name))
		}
		keys = append(keys, Key{Name: b.Name, Pub: ed25519.PublicKey(raw)})
	}
	return keys
}

// Replaced in tests.
var (
	bundleKeys  = func() []Key { return parseBuiltin(builtinBundleKeys) }
	licenceKeys = func() []Key { return parseBuiltin(builtinLicenceKeys) }
)

// LicenceKeys are the keys a licence may be signed with.
func LicenceKeys() []Key { return licenceKeys() }

// BundleKeys are the keys a bundle may be signed with: the built-in ones
// and the extra key file when there is one. An extra key file that fails
// the checks is not used; the error says why (the caller warns and goes on
// with the built-in keys).
func BundleKeys() ([]Key, error) {
	keys := bundleKeys()
	extra, err := readExtraKey(ExtraBundleKeyPath)
	if err != nil {
		return keys, err
	}
	if extra != nil {
		keys = append(keys, Key{Name: "extra bundle key " + ExtraBundleKeyPath, Pub: extra})
	}
	return keys, nil
}

// readExtraKey reads the extra key file; nil, nil when there is none.
func readExtraKey(path string) (ed25519.PublicKey, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil, nil
	}
	resolved, err := config.CheckTrustedFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s not trusted: %w", path, err)
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return nil, err
	}
	pub, err := ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}
