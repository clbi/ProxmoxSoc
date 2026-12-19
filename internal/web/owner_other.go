//go:build !unix

package web

import "os"

func keepOwner(*os.File, string) error { return nil }
