package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/oschwald/maxminddb-golang"
)

// A downloaded database is untrusted input: these checks bound the work and
// memory a crafted file can cost before and while the agent reads it.
// maxminddb-golang allocates a map or slice as large as a size field claims
// before reading its entries, and walks the search tree without noticing
// nodes shared between branches (2^32 paths from a few hundred bytes).

// maxMetadata bounds the metadata section (real ones are under 2 KB).
const maxMetadata = 64 << 10

var metadataMarker = []byte("\xAB\xCD\xEFMaxMind.com")

// checkMetadata refuses a metadata section that is too long, nested too
// deep, or whose maps, arrays and strings claim more entries or bytes than
// the section holds: maxminddb.FromBytes decodes it before anything else.
func checkMetadata(data []byte) error {
	i := bytes.LastIndex(data, metadataMarker)
	if i < 0 {
		return errors.New("no metadata")
	}
	meta := data[i+len(metadataMarker):]
	if len(meta) > maxMetadata {
		return errors.New("metadata section too large")
	}
	end, err := checkValue(meta, 0, 0)
	if err != nil {
		return err
	}
	if end > len(meta) {
		return errors.New("metadata truncated")
	}
	return nil
}

// maxMetadataValues bounds the values the metadata decodes into, pointers
// followed (real metadata has a few dozen).
const maxMetadataValues = 10000

// checkValue checks the value at off and returns the offset after it.
func checkValue(b []byte, off, depth int) (int, error) {
	budget := maxMetadataValues
	return checkValueBudget(b, off, depth, &budget)
}

func checkValueBudget(b []byte, off, depth int, budget *int) (int, error) {
	if depth > 32 {
		return 0, errors.New("metadata nested too deep")
	}
	if *budget--; *budget < 0 {
		return 0, errors.New("metadata decodes into too many values")
	}
	if off >= len(b) {
		return 0, errors.New("metadata truncated")
	}
	ctrl := b[off]
	off++
	typ := int(ctrl >> 5)
	if typ == 1 {
		// A pointer: the decoder reads the value it points to (anywhere in
		// the section), as often as it is pointed to. Its target is checked
		// the same way, and every value checked, followed or not, counts
		// against one budget for the whole section, so pointers can't make
		// a few bytes decode into a huge structure.
		ss := int((ctrl >> 3) & 3)
		if off+ss+1 > len(b) {
			return 0, errors.New("metadata truncated")
		}
		v := int(ctrl & 7)
		if ss == 3 {
			v = 0
		}
		for _, c := range b[off : off+ss+1] {
			v = v<<8 | int(c)
		}
		switch ss {
		case 1:
			v += 2048
		case 2:
			v += 526336
		}
		if _, err := checkValueBudget(b, v, depth+1, budget); err != nil {
			return 0, err
		}
		return off + ss + 1, nil
	}
	if typ == 0 { // extended type in the next byte
		if off >= len(b) {
			return 0, errors.New("metadata truncated")
		}
		typ = 7 + int(b[off])
		off++
	}
	size := int(ctrl & 0x1f)
	if size >= 29 {
		n := size - 28
		if off+n > len(b) {
			return 0, errors.New("metadata truncated")
		}
		v := 0
		for _, c := range b[off : off+n] {
			v = v<<8 | int(c)
		}
		switch size {
		case 29:
			size = 29 + v
		case 30:
			size = 285 + v
		default:
			size = 65821 + v
		}
		off += n
	}
	rest := len(b) - off
	switch typ {
	case 7: // map: at least two bytes (key and value) per entry
		if size > rest/2 {
			return 0, errors.New("metadata map larger than its section")
		}
		for range 2 * size {
			var err error
			if off, err = checkValueBudget(b, off, depth+1, budget); err != nil {
				return 0, err
			}
		}
		return off, nil
	case 11: // array: at least one byte per element
		if size > rest {
			return 0, errors.New("metadata array larger than its section")
		}
		for range size {
			var err error
			if off, err = checkValueBudget(b, off, depth+1, budget); err != nil {
				return 0, err
			}
		}
		return off, nil
	case 14: // boolean: the size is the value
		return off, nil
	default: // strings, bytes, numbers: size bytes of payload
		if size > rest {
			return 0, errors.New("metadata value larger than its section")
		}
		return off + size, nil
	}
}

// searchTree reads the records of a database's search tree.
type searchTree struct {
	nodeCount  uint64
	recordSize uint64
	data       []byte
}

func newSearchTree(r *maxminddb.Reader, data []byte) (*searchTree, error) {
	t := &searchTree{nodeCount: uint64(r.Metadata.NodeCount), recordSize: uint64(r.Metadata.RecordSize), data: data}
	if t.nodeCount*t.recordSize/4 > uint64(len(data)) {
		return nil, errors.New("search tree larger than the file")
	}
	return t, nil
}

// record returns the left or right record of node.
func (t *searchTree) record(node uint64, right bool) uint64 {
	data := t.data
	switch t.recordSize {
	case 24:
		b := data[node*6:]
		if right {
			b = b[3:]
		}
		return uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	case 28:
		b := data[node*7:]
		if right {
			return uint64(b[3]&0x0F)<<24 | uint64(b[4])<<16 | uint64(b[5])<<8 | uint64(b[6])
		}
		return uint64(b[3]&0xF0)<<20 | uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	default: // 32 (FromBytes refuses any other size)
		b := data[node*8:]
		if right {
			b = b[4:]
		}
		return uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	}
}

// ipv4Root returns the record of ::/96, the root of the IPv4 tree in an
// IPv6 database (a node, or a leaf when the whole range has one record).
func (t *searchTree) ipv4Root() uint64 {
	start := uint64(0)
	for i := 0; i < 96 && start < t.nodeCount; i++ {
		start = t.record(start, false)
	}
	return start
}

// walk visits the tree below start, a prefix of depth bits long, down to
// maxDepth bits. Each node may be visited once: a tree whose branches share
// nodes, or deeper than maxDepth, is refused, so a walk costs at most
// NodeCount steps. skip reports a branch not to enter (its record and
// prefix); fn gets each network that has data: its prefix, length and the
// offset of its data.
func (t *searchTree) walk(start uint64, prefix [16]byte, depth, maxDepth int,
	skip func(rec uint64, prefix [16]byte, depth int) bool,
	fn func(prefix [16]byte, depth int, offset uintptr) error) error {
	leaf := func(rec uint64, prefix [16]byte, depth int) error {
		if rec == t.nodeCount {
			return nil // no data
		}
		if rec < t.nodeCount+16 {
			return errors.New("corrupt search tree")
		}
		return fn(prefix, depth, uintptr(rec-t.nodeCount-16))
	}
	if start >= t.nodeCount {
		return leaf(start, prefix, depth)
	}
	type item struct {
		node   uint64
		prefix [16]byte
		depth  int
	}
	visited := make([]bool, t.nodeCount)
	stack := []item{{start, prefix, depth}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[it.node] {
			return errors.New("search tree branches share nodes")
		}
		visited[it.node] = true
		for side := 1; side >= 0; side-- { // left (0) first off the stack
			rec := t.record(it.node, side == 1)
			p := it.prefix
			if side == 1 {
				p[it.depth/8] |= 0x80 >> (it.depth % 8)
			}
			if skip != nil && skip(rec, p, it.depth+1) {
				continue
			}
			if rec < t.nodeCount {
				if it.depth+1 >= maxDepth {
					return fmt.Errorf("search tree deeper than %d bits", maxDepth)
				}
				stack = append(stack, item{rec, p, it.depth + 1})
				continue
			}
			if err := leaf(rec, p, it.depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// walkIPv4 calls fn for every IPv4 network of the database that has data,
// with its first and last address and the offset of its data. Each node of
// the IPv4 tree may be visited once: a tree whose branches share nodes, or
// deeper than 32 bits, is refused, so the walk costs at most NodeCount steps.
func walkIPv4(r *maxminddb.Reader, data []byte, fn func(first, last uint32, offset uintptr) error) error {
	t, err := newSearchTree(r, data)
	if err != nil {
		return err
	}
	// The IPv4 tree: the root of an IPv4 database, ::/96 in an IPv6 one.
	start := uint64(0)
	if r.Metadata.IPVersion == 6 {
		start = t.ipv4Root()
	}
	return t.walk(start, [16]byte{}, 0, 32, nil, func(p [16]byte, depth int, off uintptr) error {
		first := binary.BigEndian.Uint32(p[:4])
		return fn(first, first|uint32(uint64(1)<<(32-depth)-1), off)
	})
}

// mapped is ::ffff:0:0/96, IPv4-mapped addresses: never on the wire as IPv6.
var mapped = [16]byte{10: 0xff, 11: 0xff}

// walkIPv6 calls fn for every IPv6 network of the database that has data,
// with its prefix, length and the offset of its data; nothing for an IPv4
// database. The IPv4 tree (::/96) and the branches that only lead to it
// (MaxMind's writers alias ::ffff:0:0/96 and 2002::/16 to it) are left
// out, as is ::ffff:0:0/96.
func walkIPv6(r *maxminddb.Reader, data []byte, fn func(prefix [16]byte, depth int, offset uintptr) error) error {
	if r.Metadata.IPVersion != 6 {
		return nil
	}
	t, err := newSearchTree(r, data)
	if err != nil {
		return err
	}
	v4 := t.ipv4Root()
	skip := func(rec uint64, p [16]byte, depth int) bool {
		if depth == 96 && (p == [16]byte{} || p == mapped) {
			return true
		}
		return rec == v4 && v4 < t.nodeCount
	}
	return t.walk(0, [16]byte{}, 0, 128, skip, fn)
}

// countryAt decodes the country code of the data at offset, once per
// offset (a database holds one record per country).
type countryDecoder struct {
	r     *maxminddb.Reader
	cache map[uintptr]string
}

func (c *countryDecoder) at(offset uintptr) (string, error) {
	if cc, ok := c.cache[offset]; ok {
		return cc, nil
	}
	var rec countryRecord
	if err := c.r.Decode(offset, &rec); err != nil {
		return "", fmt.Errorf("corrupt data section: %w", err)
	}
	c.cache[offset] = rec.Country.ISOCode
	return rec.Country.ISOCode, nil
}
