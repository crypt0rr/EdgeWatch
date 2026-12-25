// Package workdir creates the private directories that hold the temporary
// files of a running EdgeWatch process, and removes those of a process that
// was killed before it could do so itself.
//
// A process holds an exclusive lock on its directory while it runs, which
// the kernel releases when the process ends in any way. A directory that
// nobody holds is therefore abandoned, however old or new it is. The lock is
// advisory and works between the processes of one host; where the file system
// or the operating system has no such lock, no directory counts as abandoned.
package workdir

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// StaleAge keeps a process from removing the directory of a process that
// created it a moment ago and has not locked it yet.
const StaleAge = time.Minute

// maxSuffixDigits is the length of the longest random number that
// os.MkdirTemp ends a name with.
const maxSuffixDigits = 10

// The unix build replaces these defaults, which make no directory count as
// abandoned.
var (
	// ownedByCurrentUser is OwnedByCurrentUser.
	ownedByCurrentUser = func(os.FileInfo) bool { return true }
	// lockFile takes the exclusive lock on an open directory, and reports
	// whether it did; it does not wait for another holder.
	lockFile = func(*os.File) (bool, error) { return false, errors.ErrUnsupported }
)

// Dir is a directory that Create made.
type Dir struct {
	Path string
	// LockErr is why the directory could not be locked, or nil. No other
	// process can then lock it either, so it is not removed when this
	// process is killed.
	LockErr error
	lock    *os.File
}

// Create makes a directory with mode 0700 below parent, whose name is the
// prefix and a random number, and locks it.
func Create(parent, prefix string) (*Dir, error) {
	path, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return nil, err
	}
	dir := &Dir{Path: path}
	if err := os.Chmod(path, 0o700); err != nil {
		return nil, errors.Join(err, dir.Remove())
	}
	dir.lock, dir.LockErr = Lock(path)
	return dir, nil
}

// Remove removes the directory with its files, and then releases its lock.
func (d *Dir) Remove() error {
	err := os.RemoveAll(d.Path)
	return errors.Join(err, d.Release())
}

// Release releases the lock and leaves the directory.
func (d *Dir) Release() error {
	if d.lock == nil {
		return nil
	}
	lock := d.lock
	d.lock = nil
	return lock.Close()
}

// RemoveStale removes the directories directly below parent that Create made
// with the prefix in a process that no longer runs, and returns their paths.
// It leaves alone every directory that Create would not have made: another
// name, another mode than 0700, or another owner, and symbolic links. It also
// leaves one that a process holds, one that changed within StaleAge, and one
// that holds anything but regular files whose names file accepts. An error
// about one directory does not keep it from the others.
func RemoveStale(parent, prefix string, now time.Time, file func(name string) bool) ([]string, error) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	var removed []string
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || !createdName(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 || !ownedByCurrentUser(info) || now.Sub(info.ModTime()) < StaleAge {
			// A directory that is gone was removed by its own process.
			continue
		}
		path := filepath.Join(parent, entry.Name())
		done, err := removeAbandoned(path, info, file)
		if err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
		}
		if done {
			removed = append(removed, path)
		}
	}
	return removed, errors.Join(errs...)
}

// createdName reports whether name is the prefix and a random number.
func createdName(name, prefix string) bool {
	suffix, found := strings.CutPrefix(name, prefix)
	return found && prefix != "" && len(suffix) >= 1 && len(suffix) <= maxSuffixDigits && strings.Trim(suffix, "0123456789") == ""
}

// removeAbandoned removes the directory that info describes when nobody
// holds it and it holds only files that file accepts. It works on the opened
// directory, so it cannot follow a link that takes the path's place.
func removeAbandoned(path string, info os.FileInfo, file func(name string) bool) (bool, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return false, ignoreMissing(err)
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return false, ignoreMissing(err)
	}
	defer dir.Close()
	opened, err := dir.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return false, err
	}
	// The lock is held until the directory is gone, so two processes do not
	// remove it at the same time.
	if locked, err := lockFile(dir); err != nil || !locked {
		return false, nil
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !file(entry.Name()) {
			return false, nil
		}
	}
	for _, entry := range entries {
		if err := root.Remove(entry.Name()); ignoreMissing(err) != nil {
			return false, err
		}
	}
	// os.Remove removes an empty directory only.
	if err := os.Remove(path); err != nil {
		return false, ignoreMissing(err)
	}
	return true, nil
}

// OwnedByCurrentUser reports whether this process's effective user owns the
// file that info describes, where the operating system can tell.
func OwnedByCurrentUser(info os.FileInfo) bool { return ownedByCurrentUser(info) }

func ignoreMissing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Lock takes the exclusive lock on the directory at path, which it holds
// until the returned file is closed or the process ends. It fails at once
// when another process, or another Lock of this one, holds it.
func Lock(path string) (*os.File, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	locked, err := lockFile(dir)
	if err == nil && !locked {
		err = errors.New("another process holds the lock")
	}
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}

// Locked reports whether the lock on the directory at path is held.
func Locked(path string) (bool, error) {
	dir, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	locked, err := lockFile(dir)
	return !locked, err
}
