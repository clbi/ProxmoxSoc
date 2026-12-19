//go:build unix

package web

import (
	"os"
	"syscall"
)

// keepOwner gives tmp the owner of the file it replaces, so that running
// "socd web-passkey remove" as root does not leave a file socd cannot read.
func keepOwner(tmp *os.File, file string) error {
	st, err := os.Stat(file)
	if err != nil {
		return nil // new file: owned by whoever creates it
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (int(sys.Uid) == os.Geteuid() && int(sys.Gid) == os.Getegid()) {
		return nil
	}
	return tmp.Chown(int(sys.Uid), int(sys.Gid))
}
