// Package mesh shares bans directly between agents on the same network, with
// no dashboard: an address banned on one server is banned on its peers within
// seconds, also while the dashboard is unreachable or on an air-gapped site.
//
// Transport: plain TCP, one JSON object per line. Every message carries a
// random 128-bit id, the sender's clock and an HMAC-SHA256 over a canonical
// encoding of its fields with the mesh key (a secret file shared by the
// peers). A receiver takes a message only when the MAC is right, the clock is
// within ±MaxSkew of its own and the id was not seen in that window; the
// connection is accepted only from the configured peers' addresses. Each
// message is answered with an ack carrying the result, so a sender knows a
// ban arrived and keeps it for the next connection otherwise.
//
// What is sent: ban (address, reason, remaining ttl), unban (only lifts a ban
// the receiver took from the same origin) and hello (every 30 seconds, for
// peer health). Hop is always 1: a received ban is never forwarded again.
// HMAC-SHA256 and crypto/rand are FIPS 140-3 approved; nothing else is used.
package mesh

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Message types.
const (
	TypeHello = "hello"
	TypeBan   = "ban"
	TypeUnban = "unban"
	typeAck   = "ack"
	typeChal  = "challenge"
)

const (
	// protoVersion is the "v" of every message.
	protoVersion = 1
	// MaxSkew is how far a message's clock may be from the receiver's.
	MaxSkew = 120 * time.Second
	// maxFrame bounds one line on the wire.
	maxFrame = 2048
	// macLabel separates the MAC key from other uses of the mesh key.
	macLabel = "infrafence-mesh-v1 mac"
	idLabel  = "infrafence-mesh-v1 id"
	ackLabel = "infrafence-mesh-v1 ack"
)

// Message is one line on the wire.
type Message struct {
	V      int    `json:"v"`
	Type   string `json:"t"`
	From   string `json:"from"`
	ID     string `json:"id"`
	TS     int64  `json:"ts"`
	Hop    int    `json:"hop"`
	IP     string `json:"ip,omitempty"`
	Reason string `json:"reason,omitempty"`
	TTL    int64  `json:"ttl,omitempty"` // seconds
	// Nonce is the receiving connection's challenge: a message is good on
	// that connection only (no replay to another peer, connection or a
	// restarted node).
	Nonce string `json:"n"`
	MAC   string `json:"mac"`
}

// challenge is the first line a receiver sends on a new connection.
type challenge struct {
	Type  string `json:"t"`
	Nonce string `json:"n"`
}

// ack answers a message: Res is "ok" or why it was not taken.
type ack struct {
	Type string `json:"t"`
	ID   string `json:"id"`
	Res  string `json:"res"`
	MAC  string `json:"mac,omitempty"`
}

// ack answers are authenticated too: a forged "ok" would make a sender drop
// a ban. MAC over a label, the connection's nonce, the id and the result.
// Only answers to authenticated messages are signed.
func (k keys) ackMAC(a *ack, nonce string) string {
	h := hmac.New(sha256.New, k.mac)
	b := []byte(ackLabel)
	for _, f := range []string{nonce, a.ID, a.Res} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func (k keys) signAck(a *ack, nonce string) { a.MAC = k.ackMAC(a, nonce) }

func (k keys) verifyAck(a *ack, nonce string) bool {
	got, err := hex.DecodeString(a.MAC)
	want, _ := hex.DecodeString(k.ackMAC(a, nonce))
	return err == nil && hmac.Equal(got, want)
}

// keys are derived from the mesh key.
type keys struct {
	mac []byte
	id  string // public fingerprint: the same on every peer of a mesh
}

func deriveKeys(key []byte) keys {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(macLabel))
	mac := h.Sum(nil)
	h = hmac.New(sha256.New, key)
	h.Write([]byte(idLabel))
	return keys{mac: mac, id: hex.EncodeToString(h.Sum(nil))[:16]}
}

// MinKeyLen is the shortest mesh key accepted, in bytes.
const MinKeyLen = 32

// ParseKey reads a key file's content: hex, at least MinKeyLen bytes,
// surrounding whitespace ignored.
func ParseKey(data []byte) ([]byte, error) {
	s := strings.TrimSpace(string(data))
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("the mesh key must be hex (infrafence-agent mesh keygen)")
	}
	if len(key) < MinKeyLen {
		return nil, fmt.Errorf("the mesh key is %d bytes, at least %d needed", len(key), MinKeyLen)
	}
	return key, nil
}

// NewKey returns a key file's content: 32 random bytes, hex, newline.
func NewKey() ([]byte, error) {
	b := make([]byte, MinKeyLen)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return []byte(hex.EncodeToString(b) + "\n"), nil
}

// KeyID is the public fingerprint of a key: peers with the same key show
// the same id (it reveals nothing about the key).
func KeyID(key []byte) string { return deriveKeys(key).id }

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return hex.EncodeToString(b)
}

// canonical is the MAC input: a label, then every field but the MAC as a
// 4-byte length and its bytes, in a fixed order.
func canonical(m *Message) []byte {
	fields := []string{
		strconv.Itoa(m.V), m.Type, m.From, m.ID, strconv.FormatInt(m.TS, 10),
		strconv.Itoa(m.Hop), m.IP, m.Reason, strconv.FormatInt(m.TTL, 10), m.Nonce,
	}
	n := len(macLabel)
	for _, f := range fields {
		n += 4 + len(f)
	}
	b := make([]byte, 0, n)
	b = append(b, macLabel...)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func (k keys) sign(m *Message) {
	h := hmac.New(sha256.New, k.mac)
	h.Write(canonical(m))
	m.MAC = hex.EncodeToString(h.Sum(nil))
}

func (k keys) verify(m *Message) bool {
	got, err := hex.DecodeString(m.MAC)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	h := hmac.New(sha256.New, k.mac)
	h.Write(canonical(m))
	return hmac.Equal(got, h.Sum(nil))
}

// readLine reads one line of at most maxFrame bytes.
func readLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, errors.New("line too long")
	}
	if err != nil {
		return nil, err
	}
	return line, nil
}

func encodeLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(b) >= maxFrame {
		return nil, errors.New("message too long")
	}
	return append(b, '\n'), nil
}

// validName: node ids and reasons, short and plain (they end up in logs).
func validName(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '_' || c == '-' || c == '.' || c == ':':
		default:
			return false
		}
	}
	return true
}
