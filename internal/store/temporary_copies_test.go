//go:build unix

package store

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/workdir"
)

const (
	temporaryCopyChildEnv    = "EDGEWATCH_TEMPORARY_COPY_CHILD"
	temporaryCopyChildTarget = "EDGEWATCH_TEMPORARY_COPY_TARGET"
)

// TestTemporaryCopyChild is the process that
// TestKilledProcessesLeaveNoTemporaryCopy kills: it writes a temporary copy,
// says so, and waits.
func TestTemporaryCopyChild(t *testing.T) {
	kind := os.Getenv(temporaryCopyChildEnv)
	if kind == "" {
		t.Skip("runs only as a child process")
	}
	target := os.Getenv(temporaryCopyChildTarget)
	ready := func() {
		_, _ = os.Stdout.WriteString("ready\n")
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
	switch kind {
	case "verify":
		_, _ = VerifyBackupFile(context.Background(), target, BackupFileOptions{InspectStaged: func(context.Context, string) (RestoreKeyCheck, error) {
			ready()
			return RestoreKeyCheck{}, nil
		}})
	case "backup":
		_, _ = AtomicWriteFile(target, backupDirPrefix, func(path string) error {
			if err := os.WriteFile(path, []byte("copy"), 0o600); err != nil {
				return err
			}
			ready()
			return nil
		}, nil)
	}
}

// makeOld gives the directories below dir with the prefix a time at which a
// starting process no longer protects them.
func makeOld(t *testing.T, dir, prefix string) {
	t.Helper()
	old := time.Now().Add(-2 * workdir.StaleAge)
	names := entriesWithPrefix(t, dir, prefix)
	if len(names) != 1 {
		t.Fatalf("temporary directories in %s = %q, want one", dir, names)
	}
	if err := os.Chtimes(filepath.Join(dir, names[0]), old, old); err != nil {
		t.Fatal(err)
	}
}

// A backup or a verification that is killed leaves its temporary copy. The
// next backup, verification or cleanup removes it, but not the one of a
// process that still runs.
func TestKilledProcessesLeaveNoTemporaryCopy(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	source := writeBackupFile(t)
	backups := filepath.Dir(source)
	s, _ := openFreshFileStore(t)
	ctx := context.Background()
	backup := func(t *testing.T) {
		if _, err := s.Backup(ctx, filepath.Join(backups, "next.db")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(backups, "next.db")); err != nil {
			t.Fatal(err)
		}
	}
	verify := func(t *testing.T) {
		if report, err := VerifyBackupFile(ctx, source, BackupFileOptions{}); err != nil || !report.Valid {
			t.Fatalf("verification = %+v, %v", report, err)
		}
	}
	clean := func(*testing.T) { RemoveAbandonedCopies(slog.New(slog.DiscardHandler), "", temp, temp, backups) }
	for _, killed := range []struct{ kind, dir, prefix, target string }{
		{"backup", backups, backupDirPrefix, filepath.Join(backups, "killed.db")},
		{"verify", temp, verifyDirPrefix, source},
	} {
		for _, next := range []struct {
			name string
			run  func(*testing.T)
		}{{"backup", backup}, {"verify", verify}, {"cleanup", clean}} {
			t.Run("killed "+killed.kind+" then "+next.name, func(t *testing.T) {
				child := exec.Command(os.Args[0], "-test.run=^TestTemporaryCopyChild$")
				child.Env = append(os.Environ(), temporaryCopyChildEnv+"="+killed.kind, temporaryCopyChildTarget+"="+killed.target)
				stdin, err := child.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				defer stdin.Close()
				stdout, err := child.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := child.Start(); err != nil {
					t.Fatal(err)
				}
				waited := false
				defer func() {
					if !waited {
						_ = child.Process.Kill()
						_ = child.Wait()
					}
				}()
				output := bufio.NewScanner(stdout)
				running := false
				for !running && output.Scan() {
					running = strings.HasSuffix(output.Text(), "ready")
				}
				if !running {
					t.Fatalf("the child process wrote no copy: %v", output.Err())
				}
				makeOld(t, killed.dir, killed.prefix)
				next.run(t)
				if left := entriesWithPrefix(t, killed.dir, killed.prefix); len(left) != 1 {
					t.Fatalf("temporary directories while the process runs = %q, want its own", left)
				}
				if err := child.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				_ = child.Wait()
				waited = true
				makeOld(t, killed.dir, killed.prefix)
				next.run(t)
				for _, dir := range []string{temp, backups} {
					if left := entriesWithPrefix(t, dir, ".edgewatch-"); len(left) != 0 {
						t.Errorf("%s still holds %q", dir, left)
					}
				}
			})
		}
	}
}

// The cleanup leaves the directories of a restore, which that command
// handles itself, and any other file that is not a temporary copy, and logs
// what it could not remove.
func TestRemoveAbandonedCopiesLeavesOtherFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	old := time.Now().Add(-2 * workdir.StaleAge)
	for name, file := range map[string]string{
		restoreStagingDirPrefix + "1": "edgewatch.db",
		backupDirPrefix + "1":         "payload",
		backupDirPrefix + "2":         "payload-notes",
		ExportDirPrefix + "1":         "payload",
		outputDirPrefix + "1":         "payload",
		verifyDirPrefix + "1":         "payload-journal",
		verifyDirPrefix + "2":         "edgewatch.db",
	} {
		path := filepath.Join(dir, name)
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, file), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	RemoveAbandonedCopies(slog.New(slog.NewTextHandler(&logs, nil)), filepath.Join(dir, "missing"), file, dir)
	if left, want := entriesWithPrefix(t, dir, ".edgewatch-"), []string{backupDirPrefix + "2", restoreStagingDirPrefix + "1", verifyDirPrefix + "2"}; strings.Join(left, " ") != strings.Join(want, " ") {
		t.Fatalf("directories left = %q, want %q", left, want)
	}
	if removed := strings.Count(logs.String(), "removed the temporary directory"); removed != 4 {
		t.Errorf("%d removals are logged, want 4: %s", removed, logs.String())
	}
	if failures := strings.Count(logs.String(), "level=WARN"); failures != 1 {
		t.Errorf("%d failures are logged, want the one of the file: %s", failures, logs.String())
	}
}
