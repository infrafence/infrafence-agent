//go:build !unix

package api

import "errors"

func freeBytes(string) (int64, error) { return 0, errors.ErrUnsupported }
