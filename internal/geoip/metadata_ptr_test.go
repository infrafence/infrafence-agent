package geoip

import "testing"

// Pointers in the metadata are followed and checked, within one budget: a
// real-looking pointer passes, a loop or a fan-out that decodes into a huge
// structure does not.
func TestCheckMetadataPointers(t *testing.T) {
	// {"a": -> "bb"}
	ok := []byte{0x01, 0x00, 0x41, 'a', 0x20, 6, 0x42, 'b', 'b'}
	if _, err := checkValue(ok, 0, 0); err != nil {
		t.Fatalf("a pointer to a string: %v", err)
	}
	// An array of pointers to itself.
	loop := []byte{0x03, 0x04, 0x20, 0, 0x20, 0, 0x20, 0}
	if _, err := checkValue(loop, 0, 0); err == nil {
		t.Fatal("a pointer loop passed")
	}
	// Three levels of 100 pointers each to the next array: a million values
	// from a few hundred bytes.
	var b []byte
	// Build with 1-byte pointers (offsets < 2048): level sizes 3+2*100 bytes.
	mk := func(n, target int) []byte {
		out := []byte{0x1d, 0x04, byte(n - 29)}
		for i := 0; i < n; i++ {
			out = append(out, 0x20|byte(target>>8&7), byte(target))
		}
		return out
	}
	l1 := 0
	l2 := l1 + 3 + 2*100
	l3 := l2 + 3 + 2*100
	leaf := l3 + 3 + 2*100
	b = append(b, mk(100, l2)...)
	b = append(b, mk(100, l3)...)
	b = append(b, mk(100, leaf)...)
	b = append(b, 0x41, 'x')
	if _, err := checkValue(b, 0, 0); err == nil {
		t.Fatal("a pointer fan-out passed")
	}
}
