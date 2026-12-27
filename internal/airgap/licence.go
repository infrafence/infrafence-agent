package airgap

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// The offline licence of an air-gapped Enterprise install: a JSON file
//
//	{"licence": {"org": ..., "licence_id": ..., "servers": ..., "features": [...],
//	             "issued_at": ..., "expires_at": ...},
//	 "key_id": "...", "signature": "<base64 Ed25519>"}
//
// signed (licence context line, sign.go) over the "licence" object in
// compact JSON (json.Compact: the file may be indented), with a licence key
// (keys.go). It is checked on the server, with no network.
//
// A licence decides whether new lists and signatures may be imported from
// bundles on a standalone agent, and whether the peer mesh may start (any
// agent, standalone or connected: it needs the "mesh" feature). Protection
// never depends on it: with a licence missing, invalid or expired,
// detection, bans and the firewall go on as before, agent binary updates
// from bundles are still installed, and a mesh already running keeps
// sharing bans. Agents connected to the dashboard ignore licences for
// everything but the mesh.

// LicencePath is where "license install" puts the verified licence.
var LicencePath = "/etc/infrafence/license.json"

// maxLicenceFile bounds a licence file.
const maxLicenceFile = 64 << 10

// issuedSkew tolerates a server clock behind the issuer's.
const issuedSkew = 24 * time.Hour

// Licence features: the Enterprise capabilities a licence grants.
// FeatureEnterprise grants every feature, present and future.
const (
	FeatureMesh       = "mesh"
	FeatureAirgapped  = "airgapped"
	FeatureEnterprise = "enterprise"
)

// KnownFeatures are the features "license issue" accepts. An agent reading
// a licence ignores the features it does not know (a newer issuer's).
var KnownFeatures = []string{FeatureMesh, FeatureAirgapped, FeatureEnterprise}

// Has says whether the licence grants feature (FeatureEnterprise grants
// all). It says nothing about the dates: see CheckLicence.
func (l *Licence) Has(feature string) bool {
	if l == nil {
		return false
	}
	for _, f := range l.Features {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == feature || f == FeatureEnterprise {
			return true
		}
	}
	return false
}

// Licence is what a licence grants.
type Licence struct {
	Org       string    `json:"org"`
	LicenceID string    `json:"licence_id"`
	Servers   int       `json:"servers"`
	Features  []string  `json:"features,omitempty"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type licenceFile struct {
	Licence   json.RawMessage `json:"licence"`
	KeyID     string          `json:"key_id,omitempty"`
	Signature string          `json:"signature"`
}

// IssueLicence signs l and returns the licence file.
func IssueLicence(priv ed25519.PrivateKey, l Licence) ([]byte, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	l.IssuedAt, l.ExpiresAt = l.IssuedAt.UTC().Truncate(time.Second), l.ExpiresAt.UTC().Truncate(time.Second)
	payload, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	pub, _ := priv.Public().(ed25519.PublicKey)
	f := licenceFile{Licence: payload, KeyID: KeyID(pub), Signature: base64.StdEncoding.EncodeToString(sign(priv, licenceContext, payload))}
	out, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func (l *Licence) check() error {
	switch {
	case strings.TrimSpace(l.Org) == "":
		return errors.New("licence without org")
	case strings.TrimSpace(l.LicenceID) == "":
		return errors.New("licence without licence_id")
	case l.Servers < 0:
		return errors.New("licence with a negative number of servers")
	case l.IssuedAt.IsZero() || l.ExpiresAt.IsZero():
		return errors.New("licence without issued_at or expires_at")
	case !l.ExpiresAt.After(l.IssuedAt):
		return errors.New("licence expires before it is issued")
	}
	return nil
}

// ParseLicence checks a licence file's signature against keys and returns
// the licence (whatever its dates: see CheckLicence) and the key.
func ParseLicence(data []byte, keys []Key) (*Licence, Key, error) {
	if len(data) > maxLicenceFile {
		return nil, Key{}, fmt.Errorf("licence file larger than %d bytes", maxLicenceFile)
	}
	var f licenceFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, Key{}, fmt.Errorf("not a licence file: %w", err)
	}
	if len(f.Licence) == 0 || f.Signature == "" {
		return nil, Key{}, errors.New("not a licence file: licence and signature are required")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(f.Signature))
	if err != nil {
		return nil, Key{}, fmt.Errorf("licence signature: %w", err)
	}
	// Signed compact: the file may be indented or re-indented.
	var payload bytes.Buffer
	if err := json.Compact(&payload, f.Licence); err != nil {
		return nil, Key{}, fmt.Errorf("licence: %w", err)
	}
	k, err := verify(keys, licenceContext, payload.Bytes(), sig)
	if err != nil {
		return nil, Key{}, fmt.Errorf("licence refused: %w", err)
	}
	var l Licence
	dec := json.NewDecoder(bytes.NewReader(f.Licence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, Key{}, fmt.Errorf("licence: %w", err)
	}
	if err := l.check(); err != nil {
		return nil, Key{}, err
	}
	return &l, k, nil
}

// LicenceStatus is a licence as checked now.
type LicenceStatus struct {
	Present bool
	Valid   bool
	Licence *Licence
	// DaysLeft until it expires (negative: days since), when parsed.
	DaysLeft int
	// Problem says why it is not valid ("" when it is).
	Problem string
}

// CheckLicence reads the licence at path and checks it at now.
func CheckLicence(path string, keys []Key, now time.Time) LicenceStatus {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return LicenceStatus{Problem: "no licence installed"}
		}
		return LicenceStatus{Present: true, Problem: err.Error()}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLicenceFile+1))
	if err != nil {
		return LicenceStatus{Present: true, Problem: err.Error()}
	}
	return CheckLicenceData(data, keys, now)
}

// CheckLicenceData is CheckLicence for a licence in memory.
func CheckLicenceData(data []byte, keys []Key, now time.Time) LicenceStatus {
	st := LicenceStatus{Present: true}
	l, _, err := ParseLicence(data, keys)
	if err != nil {
		st.Problem = err.Error()
		return st
	}
	st.Licence = l
	st.DaysLeft = daysUntil(now, l.ExpiresAt)
	switch {
	case now.Add(issuedSkew).Before(l.IssuedAt):
		st.Problem = fmt.Sprintf("issued %s, in the future: check the server clock", l.IssuedAt.Format(time.RFC3339))
	case !now.Before(l.ExpiresAt):
		st.Problem = fmt.Sprintf("expired on %s", l.ExpiresAt.Format("2006-01-02"))
	default:
		st.Valid = true
	}
	return st
}

// daysUntil: days from now to t, rounded up while t is ahead (23 hours
// left is 1 day) and down once it is past (-1 an hour after).
func daysUntil(now, t time.Time) int {
	d := t.Sub(now)
	days := int(d / (24 * time.Hour))
	if d%(24*time.Hour) != 0 {
		if d > 0 {
			days++ // a part of a day still left counts as a day
		} else {
			days--
		}
	}
	return days
}
