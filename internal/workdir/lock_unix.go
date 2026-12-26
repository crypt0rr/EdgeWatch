//go:build unix

package workdir

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	ownedByCurrentUser = ownedByEffectiveUser
	lockFile = flockFile
}

// ownedByEffectiveUser is ownedByCurrentUser.
func ownedByEffectiveUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}

// flockFile is lockFile, with flock.
func flockFile(dir *os.File) (bool, error) {
	err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}
