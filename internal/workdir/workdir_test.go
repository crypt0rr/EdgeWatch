//go:build unix

package workdir

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const testPrefix = ".edgewatch-test-"

func isPayload(name string) bool { return name == "payload" || name == "payload-wal" }

// RemoveStale removes the directories that Create made in a process that is
// gone, and nothing else.
func TestRemoveStaleRemovesOnlyAbandonedDirectories(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	now := time.Now()
	old := now.Add(-2 * StaleAge)
	mkdir := func(name string, mode os.FileMode, modified time.Time, files ...string) string {
		t.Helper()
		path := filepath.Join(parent, name)
		if err := os.Mkdir(path, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if err := os.WriteFile(filepath.Join(path, file), []byte("copy"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chtimes(path, modified, modified); err != nil {
			t.Fatal(err)
		}
		return path
	}
	abandoned := []string{
		mkdir(testPrefix+"1", 0o700, old, "payload"),
		mkdir(testPrefix+"1234567890", 0o700, old, "payload", "payload-wal"),
		mkdir(testPrefix+"2", 0o700, old),
	}
	held := mkdir(testPrefix+"3", 0o700, old, "payload")
	lock, err := Lock(held)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	kept := []string{
		held,
		mkdir(testPrefix+"4", 0o700, now, "payload"),
		mkdir(testPrefix+"5", 0o755, old, "payload"),
		mkdir(testPrefix+"6", 0o700, old, "payload", "notes.txt"),
		mkdir(testPrefix, 0o700, old, "payload"),
		mkdir(testPrefix+"12345678901", 0o700, old, "payload"),
		mkdir(testPrefix+"user-data", 0o700, old, "payload"),
		mkdir(".edgewatch-other-1", 0o700, old, "payload"),
	}
	nested := mkdir(testPrefix+"7", 0o700, old)
	if err := os.Mkdir(filepath.Join(nested, "payload"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(nested, old, old); err != nil {
		t.Fatal(err)
	}
	linked := mkdir("elsewhere", 0o700, old, "payload")
	link := filepath.Join(parent, testPrefix+"8")
	if err := os.Symlink(linked, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, testPrefix+"9")
	if err := os.WriteFile(file, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, filepath.Join(nested, "payload"), filepath.Join(linked, "payload"), link, file, filepath.Join(parent, testPrefix+"6", "payload"))

	removed, err := RemoveStale(parent, testPrefix, now, isPayload)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(removed)
	slices.Sort(abandoned)
	if !slices.Equal(removed, abandoned) {
		t.Errorf("removed %q, want %q", removed, abandoned)
	}
	for _, path := range abandoned {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", path, err)
		}
	}
	for _, path := range kept {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s was removed: %v", path, err)
		}
	}

	// Once its holder is gone, the held directory is abandoned too.
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveStale(parent, testPrefix, now, isPayload); err != nil || !slices.Equal(removed, []string{held}) {
		t.Fatalf("after the release: removed %q, %v; want %q", removed, err, held)
	}
	if _, err := RemoveStale(filepath.Join(parent, "missing"), testPrefix, now, isPayload); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing parent = %v", err)
	}
	if removed, err := RemoveStale(parent, "", now, isPayload); err != nil || len(removed) != 0 {
		t.Fatalf("empty prefix removed %q, %v", removed, err)
	}
}

// A directory whose files cannot be removed is reported, and does not keep
// the others.
func TestRemoveStaleReportsWhatItCannotRemove(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root may remove from a read-only directory")
	}
	parent := t.TempDir()
	path := filepath.Join(parent, testPrefix+"1")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(parent, 0o700) }()
	removed, err := RemoveStale(parent, testPrefix, time.Now().Add(time.Hour), isPayload)
	if !errors.Is(err, os.ErrPermission) || len(removed) != 0 {
		t.Fatalf("read-only parent = %q, %v; want a permission error", removed, err)
	}
}

func TestCreateHoldsItsDirectoryUntilItIsRemoved(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	dir, err := Create(parent, testPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if dir.LockErr != nil {
		t.Skipf("no directory lock here: %v", dir.LockErr)
	}
	info, err := os.Stat(dir.Path)
	if err != nil || info.Mode().Perm() != 0o700 || !createdName(filepath.Base(dir.Path), testPrefix) {
		t.Fatalf("created directory = %v, %v", info, err)
	}
	if locked, err := Locked(dir.Path); err != nil || !locked {
		t.Fatalf("locked = %v, %v", locked, err)
	}
	if lock, err := Lock(dir.Path); err == nil {
		_ = lock.Close()
		t.Fatal("the directory was locked twice")
	}
	if err := os.WriteFile(filepath.Join(dir.Path, "payload"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveStale(parent, testPrefix, time.Now().Add(time.Hour), isPayload); err != nil || len(removed) != 0 {
		t.Fatalf("a held directory: removed %q, %v", removed, err)
	}
	if err := dir.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("directory after Remove = %v", err)
	}
	if err := dir.Release(); err != nil {
		t.Fatalf("second release = %v", err)
	}
	if _, err := Create(filepath.Join(parent, "missing"), testPrefix); err == nil {
		t.Fatal("created a directory below a missing parent")
	}
	if _, err := Locked(dir.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock of a missing directory = %v", err)
	}
	if _, err := Lock(dir.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock of a missing directory = %v", err)
	}
}
