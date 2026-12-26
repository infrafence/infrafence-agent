// Package airgap is what an agent without the network needs: signed offline
// update bundles (bundle.go), the signed offline licence of air-gapped
// Enterprise installs (licence.go) and the Ed25519 keys both are checked
// with (keys.go).
//
// Signatures are Ed25519 (FIPS 186-5, in the Go Cryptographic Module) over
// a fixed context line followed by the signed bytes, so a signature made
// for a bundle manifest can never pass as a licence's, or the other way
// round, even with the same key. Hashes are SHA-256. Both work with
// GODEBUG=fips140=on.
package airgap

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// Context lines of the two kinds of signature.
const (
	bundleContext  = "InfraFence offline bundle manifest v1\n"
	licenceContext = "InfraFence offline licence v1\n"
)

// maxKeyFile bounds a key file read.
const maxKeyFile = 16 << 10

// Key is a trusted Ed25519 public key.
type Key struct {
	Name string
	Pub  ed25519.PublicKey
}

// ID is the key's short id: the first 8 bytes of the SHA-256 of the public
// key, in hex.
func (k Key) ID() string { return KeyID(k.Pub) }

// KeyID is the short id of pub (see Key.ID).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func sign(priv ed25519.PrivateKey, context string, msg []byte) []byte {
	return ed25519.Sign(priv, append([]byte(context), msg...))
}

// verify checks sig over context+msg against keys and returns the key that
// made it.
func verify(keys []Key, context string, msg, sig []byte) (Key, error) {
	if len(sig) != ed25519.SignatureSize {
		return Key{}, fmt.Errorf("signature is %d bytes, not %d", len(sig), ed25519.SignatureSize)
	}
	signed := append([]byte(context), msg...)
	for _, k := range keys {
		if len(k.Pub) == ed25519.PublicKeySize && ed25519.Verify(k.Pub, signed, sig) {
			return k, nil
		}
	}
	return Key{}, errors.New("signature does not match any trusted InfraFence key")
}

// GenerateKey makes a new Ed25519 key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// WriteKeyPair writes a new key pair: the private key (PKCS #8 PEM) to
// privPath, mode 0600, and the public key (PKIX PEM) to pubPath, mode 0644.
// Neither file may exist already.
func WriteKeyPair(privPath, pubPath string) (ed25519.PublicKey, error) {
	pub, priv, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if err := writeNew(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	if err := writeNew(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		os.Remove(privPath)
		return nil, err
	}
	return pub, nil
}

// writeNew creates path with data; it fails if path exists.
func writeNew(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(perm) // whatever the umask
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// ReadPrivateKey reads an Ed25519 private key file (PKCS #8 PEM, as
// WriteKeyPair writes it). The file must not be readable by group or
// others.
func ReadPrivateKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable or writable by group or others (mode %04o): chmod 600 it", path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: no PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: %T, an Ed25519 key is needed", path, k)
	}
	return priv, nil
}

// ParsePublicKey reads an Ed25519 public key: PKIX PEM ("PUBLIC KEY") or
// the 32 raw bytes in base64.
func ParsePublicKey(data []byte) (ed25519.PublicKey, error) {
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("PEM block %q, not PUBLIC KEY", block.Type)
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%T, an Ed25519 key is needed", k)
		}
		return pub, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, errors.New("neither a PEM public key nor base64")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key is %d bytes, not %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}
