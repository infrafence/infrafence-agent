//go:build !unix

package airgap

func checkFreeSpace(string, int64) error { return nil }
