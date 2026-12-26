package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
)

// backupTestApp returns an app whose scheduled backups write to a new
// directory, keeping keep of them, with a clock the test moves.
func backupTestApp(t *testing.T, keep int, logs io.Writer) (*App, string, *time.Time) {
	t.Helper()
	a, _ := newLifecycleTestApp(t, schedulerFake{}, logs)
	dir := t.TempDir()
	a.Config.Backup = config.Backup{Directory: dir, Schedule: "0 3 * * *", Keep: keep}
	now := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	a.clock = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	return a, dir, &now
}

// waitForBackupWorker waits for the end of the worker. Its limit only bounds a
// failing test: a few backups take minutes on a loaded machine.
func waitForBackupWorker(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Minute):
		t.Fatal("the backup worker did not stop")
	}
}

func writeBackupTestFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("not ours"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func directoryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// The worker takes a backup at each scheduled time, keeps the newest of the
// backups that it wrote, and records the outcome where health and the
// console read it. It removes only regular, owner-only files with the exact
// name of a scheduled backup: the operator's own files stay, whatever they
// are called.
func TestScheduledBackupsRotateOnlyTheirOwnFiles(t *testing.T) {
	t.Parallel()
	a, dir, now := backupTestApp(t, 2, nil)
	target := filepath.Join(t.TempDir(), "target")
	writeBackupTestFile(t, target, 0o600)
	foreign := []string{
		"edgewatch-20200101T000000Z.db",
		"edgewatch-scheduled-20200101T000000Z.db.keep",
		"edgewatch-scheduled-20200101T000000Z.db-wal",
		"Edgewatch-scheduled-20200101T000000Z.db",
		"edgewatch-scheduled-2020010T000000Z.db",
		"edgewatch-scheduled-20200101T000002Z.db",
	}
	for _, name := range foreign[:5] {
		writeBackupTestFile(t, filepath.Join(dir, name), 0o600)
	}
	// A matching name with another mode, a link, or a directory is not one
	// of the backups either.
	writeBackupTestFile(t, filepath.Join(dir, foreign[5]), 0o644)
	if err := os.Symlink(target, filepath.Join(dir, "edgewatch-scheduled-20200101T000003Z.db")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "edgewatch-scheduled-20200101T000004Z.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	foreign = append(foreign, "edgewatch-scheduled-20200101T000003Z.db", "edgewatch-scheduled-20200101T000004Z.db")
	// An older scheduled backup is rotated out like the new ones.
	writeBackupTestFile(t, filepath.Join(dir, "edgewatch-scheduled-20200101T000005Z.db"), 0o600)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var waits []time.Time
	a.backupWait = func(_ context.Context, next time.Time) bool {
		waits = append(waits, next)
		if len(waits) > 3 {
			cancel()
			return false
		}
		*now = next
		return true
	}
	waitForBackupWorker(t, a.startBackupWorker(ctx))
	if len(waits) != 4 || !waits[0].Equal(time.Date(2026, 10, 2, 3, 0, 0, 0, time.UTC)) || !waits[2].Equal(time.Date(2026, 10, 4, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("scheduled times = %v", waits)
	}
	want := append(slices.Clone(foreign), "edgewatch-scheduled-20261003T030000Z.db", "edgewatch-scheduled-20261004T030000Z.db")
	slices.Sort(want)
	if got := directoryNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("backup directory = %v\nwant %v", got, want)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("link target = %v, %v", info, err)
	}
	reader, err := store.OpenReadOnlyExisting(filepath.Join(dir, "edgewatch-scheduled-20261004T030000Z.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reader.Verify(context.Background()); err != nil {
		t.Fatalf("the scheduled backup does not verify: %v", err)
	}
	_ = reader.Close()

	*now = time.Date(2026, 10, 4, 4, 0, 0, 0, time.UTC)
	status := a.BackupStatus()
	if status == nil || status.Directory != dir || status.Schedule != "0 3 * * *" || status.Keep != 2 || status.LastBackup != "edgewatch-scheduled-20261004T030000Z.db" || !status.LastSuccessAt.Equal(waits[2]) || status.LastBackupBytes <= 0 || status.LastBackupSchemaVersion < 1 || status.ConsecutiveFailures != 0 || !status.NextRunAt.Equal(waits[3]) {
		t.Fatalf("backup status = %+v", status)
	}
	if status.LastSuccessAgeSeconds == nil || *status.LastSuccessAgeSeconds != 3600 {
		t.Fatalf("age of the newest backup = %v", status.LastSuccessAgeSeconds)
	}
	if warnings := status.Warnings(); len(warnings) != 0 {
		t.Fatalf("warnings after successful backups = %v", warnings)
	}
	// The status file holds no computed age, and nothing in the deployment
	// besides the status and the backups was written.
	raw, err := os.ReadFile(BackupStatusPath(a.Store.Path))
	if err != nil || strings.Contains(string(raw), "age") {
		t.Fatalf("status file = %s, %v", raw, err)
	}
	if info, err := os.Stat(BackupStatusPath(a.Store.Path)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("status file = %v, %v; want mode 0600", info, err)
	}
}

func TestScheduledBackupRotationKeepsLatestWriteAfterClockRollback(t *testing.T) {
	t.Parallel()
	for _, keep := range []int{1, 2} {
		t.Run(fmt.Sprintf("keep_%d", keep), func(t *testing.T) {
			a, dir, now := backupTestApp(t, keep, nil)
			ctx := context.Background()
			*now = time.Date(2026, 10, 4, 3, 0, 0, 0, time.UTC)
			status := a.runScheduledBackup(ctx, a.Config.Backup, BackupStatus{})
			previous := status.LastBackup
			if previous == "" {
				t.Fatal("the first backup was not recorded")
			}
			if keep == 2 {
				for _, stamp := range []string{"20261005T030000Z", "20261006T030000Z"} {
					writeBackupTestFile(t, filepath.Join(dir, scheduledBackupPrefix+stamp+".db"), 0o600)
				}
			}
			*now = time.Date(2026, 10, 3, 3, 0, 0, 0, time.UTC)
			status = a.runScheduledBackup(ctx, a.Config.Backup, status)
			if status.LastBackup != "edgewatch-scheduled-20261003T030000Z.db" {
				t.Fatalf("latest backup status = %q", status.LastBackup)
			}
			reader, err := store.OpenReadOnlyExisting(filepath.Join(dir, status.LastBackup))
			if err != nil {
				t.Fatalf("status names a missing backup after rotation: %v", err)
			}
			if _, err := reader.Verify(ctx); err != nil {
				t.Fatalf("latest backup did not verify: %v", err)
			}
			_ = reader.Close()
			if _, err := os.Stat(filepath.Join(dir, previous)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("older backup remains after rotation: %v", err)
			}
			var owned []string
			for _, name := range directoryNames(t, dir) {
				if scheduledBackupName.MatchString(name) {
					owned = append(owned, name)
				}
			}
			if len(owned) != keep {
				t.Fatalf("scheduled backups = %v, want exactly %d", owned, keep)
			}
			if keep == 2 && !slices.Contains(owned, "edgewatch-scheduled-20261006T030000Z.db") {
				t.Fatalf("newest older backup was not retained: %v", owned)
			}
		})
	}
}

// Copies from a time when the clock was ahead do not take the places of the
// copies that follow the correction of the clock. After a clock that was some
// days ahead, copies with the times of the new ones can exist too.
func TestScheduledBackupRotationDropsLaterCopiesFirst(t *testing.T) {
	t.Parallel()
	first := time.Date(2026, 10, 1, 3, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name string
		// ahead is the date of the first of seven daily copies that exist.
		ahead   time.Time
		backups int
		// later is what the first backup reports, and reports is the number of
		// backups that report later copies.
		later   string
		reports int
		want    []string
	}{
		{
			name: "a year", ahead: first.AddDate(1, 0, 0), backups: 6,
			later: "later_backups=7 latest=edgewatch-scheduled-20271007T030000Z.db", reports: 4,
			want: []string{
				"edgewatch-scheduled-20261003T030000Z.db", "edgewatch-scheduled-20261004T030000Z.db",
				"edgewatch-scheduled-20261005T030000Z.db", "edgewatch-scheduled-20261006T030000Z.db",
			},
		},
		{
			name: "some days", ahead: first, backups: 4,
			later: "later_backups=6 latest=edgewatch-scheduled-20261007T030000Z.db", reports: 3,
			want: []string{
				"edgewatch-scheduled-20261001T030001Z.db", "edgewatch-scheduled-20261002T030000Z.db",
				"edgewatch-scheduled-20261003T030000Z.db", "edgewatch-scheduled-20261004T030000Z.db",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			a, dir, now := backupTestApp(t, 4, &logs)
			for day := range 7 {
				name := scheduledBackupPrefix + test.ahead.AddDate(0, 0, day).Format(scheduledBackupTimeLayout) + ".db"
				writeBackupTestFile(t, filepath.Join(dir, name), 0o600)
			}
			status := BackupStatus{}
			for backup := range test.backups {
				*now = first.AddDate(0, 0, backup)
				status = a.runScheduledBackup(context.Background(), a.Config.Backup, status)
				if status.ConsecutiveFailures != 0 || !status.LastSuccessAt.Equal(*now) {
					t.Fatalf("status after the backup of %s = %+v", now, status)
				}
				if names := directoryNames(t, dir); len(names) != 4 || !slices.Contains(names, status.LastBackup) {
					t.Fatalf("copies after the backup of %s = %v, want four with %q", now, names, status.LastBackup)
				}
				if backup == 0 && !strings.Contains(logs.String(), test.later) {
					t.Fatalf("the later copies were not reported: %s", logs.String())
				}
			}
			if names := directoryNames(t, dir); !slices.Equal(names, test.want) {
				t.Fatalf("copies = %v, want %v", names, test.want)
			}
			if reports := strings.Count(logs.String(), "have a later date than the new one"); reports != test.reports {
				t.Fatalf("the later copies were reported %d times, want once for each backup next to them (%d): %s", reports, test.reports, logs.String())
			}
		})
	}
}

func TestScheduledBackupRetentionSkipsRemovalWithoutProtectedFile(t *testing.T) {
	const old, protected = "edgewatch-scheduled-20260101T000000Z.db", "edgewatch-scheduled-20260102T000000Z.db"
	for _, test := range []struct {
		name    string
		prepare func(t *testing.T, path string)
		// failed is set when the new backup counts as failed.
		failed bool
		want   string
	}{
		{name: "missing", prepare: func(*testing.T, string) {}, failed: true, want: protected},
		{name: "directory", prepare: func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, failed: true, want: protected},
		{name: "ineligible mode 0644", prepare: func(t *testing.T, path string) { writeBackupTestFile(t, path, 0o644) }, want: "file mode 0644"},
		{name: "ineligible mode 0755", prepare: func(t *testing.T, path string) { writeBackupTestFile(t, path, 0o755) }, want: "file mode 0755"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeBackupTestFile(t, filepath.Join(dir, old), 0o600)
			test.prepare(t, filepath.Join(dir, protected))
			_, err := pruneScheduledBackups(dir, 1, protected)
			if err == nil || !strings.Contains(err.Error(), test.want) || errors.Is(err, errScheduledBackupNotEligible) != test.failed {
				t.Fatalf("retention error = %v; want %q, a failed backup = %t", err, test.want, test.failed)
			}
			if _, err := os.Stat(filepath.Join(dir, old)); err != nil {
				t.Fatalf("retention removed an existing backup without a protected replacement: %v", err)
			}
		})
	}
}

// Some network shares give every file the same mode. A verified backup there
// is a good one. No old copy is removed, and the log says why.
func TestScheduledBackupSucceedsOnAFixedModeFileSystem(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0o644, 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			a, dir, now := backupTestApp(t, 1, &logs)
			a.scheduledBackupPruner = func(dir string, keep int, protected string) ([]string, error) {
				if err := os.Chmod(filepath.Join(dir, protected), mode); err != nil {
					t.Error(err)
				}
				return pruneScheduledBackups(dir, keep, protected)
			}
			status := BackupStatus{ConsecutiveFailures: 1, LastError: "disk full"}
			for backup := 1; backup <= 2; backup++ {
				*now = now.Add(24 * time.Hour)
				status = a.runScheduledBackup(context.Background(), a.Config.Backup, status)
				if !status.LastSuccessAt.Equal(*now) || status.LastBackup == "" || status.LastBackupBytes <= 0 || status.ConsecutiveFailures != 0 || status.Warnings() != nil {
					t.Fatalf("status after backup %d = %+v", backup, status)
				}
			}
			if names := directoryNames(t, dir); len(names) != 2 {
				t.Fatalf("copies = %v, want both", names)
			}
			if want := fmt.Sprintf("has file mode %04o instead of 0600", mode); strings.Count(logs.String(), want) != 2 || !strings.Contains(logs.String(), "the copies pile up") || strings.Contains(logs.String(), "level=ERROR") {
				t.Fatalf("want a warning with %q for each backup and no error: %s", want, logs.String())
			}
		})
	}
}

func TestScheduledBackupReportsFailureWhenVerifiedCopyIsNotEligibleForRetention(t *testing.T) {
	t.Parallel()
	a, dir, now := backupTestApp(t, 1, nil)
	ctx := context.Background()
	previous := a.runScheduledBackup(ctx, a.Config.Backup, BackupStatus{})
	if previous.LastBackup == "" {
		t.Fatal("first scheduled backup was not recorded")
	}
	*now = now.Add(-time.Hour)
	a.scheduledBackupPruner = func(dir string, keep int, _ string) ([]string, error) {
		return pruneScheduledBackups(dir, keep, "edgewatch-scheduled-20990101T000000Z.db")
	}

	status := a.runScheduledBackup(ctx, a.Config.Backup, previous)
	if status.LastBackup != previous.LastBackup || !status.LastSuccessAt.Equal(previous.LastSuccessAt) || status.ConsecutiveFailures != 1 || status.LastFailureAt.IsZero() || !strings.Contains(status.LastError, "new scheduled backup is not an eligible regular backup") {
		t.Fatalf("status after missing protected backup = %+v; want prior success plus a failure", status)
	}
	if _, err := os.Stat(filepath.Join(dir, previous.LastBackup)); err != nil {
		t.Fatalf("prior verified backup was removed: %v", err)
	}
}

// A failed backup is recorded with its reason and counted, removes no older
// backup, and is reported as a warning until a backup succeeds again. A
// backup that the daemon's shutdown interrupts records nothing.
func TestScheduledBackupFailuresAreRecordedUntilABackupSucceeds(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	a, dir, now := backupTestApp(t, 1, &logs)
	settings := a.Config.Backup
	missing := settings
	missing.Directory = filepath.Join(dir, "missing")
	older := filepath.Join(dir, "edgewatch-scheduled-20200101T000000Z.db")
	newer := filepath.Join(dir, "edgewatch-scheduled-20200102T000000Z.db")
	writeBackupTestFile(t, older, 0o600)
	writeBackupTestFile(t, newer, 0o600)

	ctx := context.Background()
	status := a.runScheduledBackup(ctx, missing, BackupStatus{})
	for _, path := range []string{older, newer} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("failed backup removed an earlier copy %s: %v", path, err)
		}
	}
	*now = now.Add(time.Hour)
	status = a.runScheduledBackup(ctx, missing, status)
	if status.ConsecutiveFailures != 2 || !status.LastFailureAt.Equal(*now) || !strings.Contains(status.LastError, "output directory") || status.LastBackup != "" {
		t.Fatalf("status after two failures = %+v", status)
	}
	warnings := status.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "failed 2 time(s)") || !strings.Contains(warnings[0], "no scheduled backup has succeeded yet") {
		t.Fatalf("warnings = %v", warnings)
	}
	if !strings.Contains(logs.String(), "scheduled backup failed") {
		t.Fatalf("the failure was not logged: %s", logs.String())
	}

	status = a.runScheduledBackup(ctx, settings, status)
	if status.ConsecutiveFailures != 0 || status.LastBackup == "" || status.LastError == "" || status.Warnings() != nil {
		t.Fatalf("status after a success = %+v", status)
	}
	if _, err := os.Stat(older); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the older scheduled backup was kept beyond keep: %v", err)
	}
	*now = now.Add(time.Hour)
	failed := a.runScheduledBackup(ctx, missing, status)
	if warnings := failed.Warnings(); len(warnings) != 1 || !strings.Contains(warnings[0], "the newest good backup is "+status.LastBackup) {
		t.Fatalf("warnings after a later failure = %v", warnings)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got := a.runScheduledBackup(canceled, settings, status); got != status {
		t.Fatalf("an interrupted backup changed the status to %+v", got)
	}
}

// Health and the console read the status that the daemon recorded, with the
// configured settings. They report the configuration alone before the first
// backup and when the status cannot be read, and nothing when scheduled
// backups are off.
func TestReadBackupStatusReportsTheRecordedOutcome(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	settings := config.Backup{Directory: "/backups", Schedule: "0 3 * * *", Keep: 7}
	cfg := &config.Config{Database: database, Backup: settings}
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	path := BackupStatusPath(database)
	if path != filepath.Join(dir, "backup-status.json") || BackupStatusPath(":memory:") != "" {
		t.Fatalf("status paths = %q, %q", path, BackupStatusPath(":memory:"))
	}
	if status, err := ReadBackupStatus(&config.Config{Database: database}, now); status != nil || err != nil {
		t.Fatalf("status with backups off = %+v, %v", status, err)
	}
	if status, err := ReadBackupStatus(nil, now); status != nil || err != nil {
		t.Fatalf("status without a configuration = %+v, %v", status, err)
	}
	status, err := ReadBackupStatus(cfg, now)
	if err != nil || status == nil || status.Directory != "/backups" || status.Keep != 7 || !status.LastSuccessAt.IsZero() || status.LastSuccessAgeSeconds != nil {
		t.Fatalf("status before the first backup = %+v, %v", status, err)
	}

	recorded := BackupStatus{Directory: "/backups", Schedule: "old", Keep: 3, LastSuccessAt: now.Add(-2 * time.Hour), LastBackup: "edgewatch-scheduled-20261001T100000Z.db", ConsecutiveFailures: 1, LastFailureAt: now.Add(-time.Hour), LastError: "disk full"}
	if err := writeBackupStatusFile(path, recorded); err != nil {
		t.Fatal(err)
	}
	status, err = ReadBackupStatus(cfg, now)
	if err != nil || status.Schedule != "0 3 * * *" || status.Keep != 7 || status.LastBackup != recorded.LastBackup || status.LastSuccessAgeSeconds == nil || *status.LastSuccessAgeSeconds != 7200 || status.LastError != "disk full" {
		t.Fatalf("recorded status = %+v, %v", status, err)
	}
	if future := recorded.reported(now.Add(-3*time.Hour), time.UTC); *future.LastSuccessAgeSeconds != 0 {
		t.Fatalf("age of a backup from the future = %d", *future.LastSuccessAgeSeconds)
	}
	encoded, err := json.Marshal(status)
	if err != nil || !strings.Contains(string(encoded), `"last_success_age_seconds":7200`) || strings.Contains(string(encoded), "next_run_at") {
		t.Fatalf("encoded status = %s, %v", encoded, err)
	}

	// A status recorded for another directory describes backups that are
	// not in the configured one.
	moved := *cfg
	moved.Backup.Directory = "/elsewhere"
	if status, err := ReadBackupStatus(&moved, now); err != nil || status.Directory != "/elsewhere" || status.LastBackup != "" || status.ConsecutiveFailures != 0 {
		t.Fatalf("status of another directory = %+v, %v", status, err)
	}

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T)
		want    string
	}{
		{name: "malformed", prepare: func(t *testing.T) { writeBackupTestFile(t, path, 0o600) }, want: "read scheduled backup status"},
		{name: "too large", prepare: func(t *testing.T) {
			if err := os.WriteFile(path, bytes.Repeat([]byte(" "), backupStatusMaxBytes+1), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: "too large"},
		{name: "directory", prepare: func(t *testing.T) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, want: "not a regular file"},
	} {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		tc.prepare(t)
		status, err := ReadBackupStatus(cfg, now)
		if err == nil || !strings.Contains(err.Error(), tc.want) || status == nil || status.Directory != "/backups" || status.LastBackup != "" {
			t.Fatalf("%s status = %+v, %v; want the configuration and %q", tc.name, status, err, tc.want)
		}
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, 0o700); err != nil {
			t.Error(err)
		}
	})
	if os.Geteuid() != 0 {
		if _, err := readBackupStatusFile(filepath.Join(path, "status.json")); err == nil {
			t.Fatal("an unreadable status file was read")
		}
	}
}

// The status file is replaced with a private file. A symbolic link at its
// name is replaced, never followed, and a status file that cannot be written
// is logged.
func TestBackupStatusFileIsReplacedAtomically(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, backupStatusFile)
	target := filepath.Join(t.TempDir(), "target")
	writeBackupTestFile(t, target, 0o644)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := writeBackupStatusFile(path, BackupStatus{Directory: "/backups", LastSuccessAgeSeconds: new(int64)}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("status file = %v, %v", info, err)
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != "not ours" {
		t.Fatalf("the link target changed: %q, %v", raw, err)
	}
	if names := directoryNames(t, dir); !slices.Equal(names, []string{backupStatusFile}) {
		t.Fatalf("status directory = %v", names)
	}
	if err := writeBackupStatusFile("", BackupStatus{}); err != nil {
		t.Fatalf("status of an in-memory database: %v", err)
	}
	if err := writeBackupStatusFile(filepath.Join(dir, "missing", backupStatusFile), BackupStatus{}); err == nil {
		t.Fatal("a status file in a missing directory was written")
	}

	var logs bytes.Buffer
	a, _, _ := backupTestApp(t, 1, &logs)
	if err := os.Mkdir(BackupStatusPath(a.Store.Path), 0o700); err != nil {
		t.Fatal(err)
	}
	a.recordBackupStatus(BackupStatus{})
	if !strings.Contains(logs.String(), "could not be recorded") {
		t.Fatalf("the failed status write was not logged: %s", logs.String())
	}
	if status := a.BackupStatus(); status == nil || !strings.Contains(logs.String(), "could not be read") {
		t.Fatalf("status = %+v; the failed status read was not logged: %s", status, logs.String())
	}
	if (*App)(nil).BackupStatus() != nil {
		t.Fatal("a nil app reported a backup status")
	}
}

// The worker does not start when scheduled backups are off or their
// schedule is invalid, and warns at start about a missing directory.
func TestBackupWorkerStartsOnlyWithAValidSchedule(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	a, dir, _ := backupTestApp(t, 1, &logs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, settings := range []config.Backup{{}, {Directory: dir, Schedule: "not a schedule", Keep: 1}} {
		a.Config.Backup = settings
		select {
		case <-a.startBackupWorker(ctx):
		default:
			t.Fatalf("the backup worker started with %+v", settings)
		}
	}
	if !strings.Contains(logs.String(), "invalid backup.schedule") {
		t.Fatalf("the invalid schedule was not logged: %s", logs.String())
	}
	if _, err := os.Stat(BackupStatusPath(a.Store.Path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a worker that did not start recorded a status: %v", err)
	}

	a.Config.Backup = config.Backup{Directory: filepath.Join(dir, "missing"), Schedule: "0 3 * * *", Keep: 1}
	a.Config.Timezone = "Europe/Amsterdam"
	writeBackupTestFile(t, BackupStatusPath(a.Store.Path), 0o600)
	var next time.Time
	a.backupWait = func(_ context.Context, at time.Time) bool { next = at; return false }
	<-a.startBackupWorker(ctx)
	if !strings.Contains(logs.String(), "the backup directory is not an existing directory") || !strings.Contains(logs.String(), "the recorded scheduled backup status is ignored") {
		t.Fatalf("the start warnings were not logged: %s", logs.String())
	}
	// 03:00 in Amsterdam is 01:00 UTC in October.
	if !next.Equal(time.Date(2026, 10, 2, 1, 0, 0, 0, time.UTC)) {
		t.Fatalf("next backup = %v", next)
	}
}

// A schedule that never fires, such as February 30, has no next time. The
// worker stops with an error instead of taking backups back to back.
func TestBackupWorkerStopsWhenTheScheduleNeverFires(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	a, dir, _ := backupTestApp(t, 1, &logs)
	waits := 0
	a.backupWait = func(context.Context, time.Time) bool { waits++; return waits < 3 }
	for _, schedule := range []string{"0 3 30 2 *", "0 3 31 4 *"} {
		a.Config.Backup.Schedule = schedule
		select {
		case <-a.startBackupWorker(context.Background()):
		case <-time.After(time.Minute):
			t.Fatalf("the backup worker with %q did not stop", schedule)
		}
	}
	if waits != 0 {
		t.Fatalf("the worker waited %d times for a schedule that never fires", waits)
	}
	if names := directoryNames(t, dir); len(names) != 0 {
		t.Fatalf("the worker wrote %v for a schedule that never fires", names)
	}
	if strings.Count(logs.String(), "scheduled backups stopped: backup.schedule never fires") != 2 {
		t.Fatalf("the stop was not logged: %s", logs.String())
	}
}

// A panic ends only the backup in which it happens. That one counts as failed,
// and the worker takes the next one.
func TestScheduledBackupWorkerContinuesAfterAPanic(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	a, dir, now := backupTestApp(t, 3, &logs)
	a.scheduledBackupPruner = func(dir string, keep int, protected string) ([]string, error) {
		if strings.Contains(protected, "20261002") {
			panic("synthetic backup defect")
		}
		return pruneScheduledBackups(dir, keep, protected)
	}
	waits := 0
	a.backupWait = func(_ context.Context, next time.Time) bool {
		waits++
		status := a.BackupStatus()
		switch waits {
		case 2:
			if status.ConsecutiveFailures != 1 || status.LastFailureAt.IsZero() || status.LastError != errScheduledBackupPanicked.Error() || !status.LastSuccessAt.IsZero() || len(status.Warnings()) != 1 {
				t.Errorf("status after the panic = %+v", status)
			}
		case 3:
			if status.ConsecutiveFailures != 0 || status.LastBackup != "edgewatch-scheduled-20261003T030000Z.db" || status.Warnings() != nil {
				t.Errorf("status after the next backup = %+v", status)
			}
			return false
		}
		*now = next
		return true
	}
	waitForBackupWorker(t, a.startBackupWorker(context.Background()))
	if waits != 3 {
		t.Fatalf("the worker waited %d times, want 3", waits)
	}
	if names := directoryNames(t, dir); !slices.Contains(names, "edgewatch-scheduled-20261003T030000Z.db") {
		t.Fatalf("copies = %v, want the one after the panic", names)
	}
	if got := logs.String(); !strings.Contains(got, "synthetic backup defect") || !strings.Contains(got, "goroutine=scheduled-backup ") || strings.Count(got, "scheduled backup failed") != 1 {
		t.Fatalf("the panic was not logged as a failed backup: %s", got)
	}
}

// Health and the console report backups that stopped: when the newest good one
// is older than two intervals of the schedule. The next good one ends that.
func TestScheduledBackupsAreOverdueAfterTwoIntervals(t *testing.T) {
	t.Parallel()
	a, _, now := backupTestApp(t, 2, nil)
	taken := *now
	status := a.runScheduledBackup(context.Background(), a.Config.Backup, BackupStatus{})
	a.recordBackupStatus(status)
	for _, test := range []struct {
		name, schedule, timezone string
		after                    time.Duration
		overdue                  bool
	}{
		{"one interval", "0 3 * * *", "", 25 * time.Hour, false},
		{"two intervals", "0 3 * * *", "", 48 * time.Hour, false},
		{"more than two intervals", "0 3 * * *", "", 48*time.Hour + time.Second, true},
		{"three weeks", "0 3 * * *", "", 21 * 24 * time.Hour, true},
		// The backup of Thursday, October 1. The next ones are due on Friday
		// and on Monday.
		{"weekend of a weekday schedule", "0 3 * * 1-5", "", 95 * time.Hour, false},
		{"after the weekend", "0 3 * * 1-5", "", 97 * time.Hour, true},
		// The backup was at 05:00 in Amsterdam, so the next ones are due at
		// 04:00 there, 23 and 47 hours later.
		{"deployment timezone", "0 4 * * *", "Europe/Amsterdam", 46 * time.Hour, false},
		{"deployment timezone, overdue", "0 4 * * *", "Europe/Amsterdam", 47*time.Hour + time.Second, true},
		{"unusable schedule", "never", "", 21 * 24 * time.Hour, false},
	} {
		a.Config.Backup.Schedule, a.Config.Timezone = test.schedule, test.timezone
		*now = taken.Add(test.after)
		got := a.BackupStatus()
		if got.Overdue != test.overdue || (len(got.Warnings()) == 1) != test.overdue {
			t.Errorf("%s: overdue = %t, warnings = %v; want %t", test.name, got.Overdue, got.Warnings(), test.overdue)
		}
	}
	a.Config.Backup.Schedule, a.Config.Timezone = "0 3 * * *", ""
	*now = taken.Add(72 * time.Hour)
	want := "scheduled backups are overdue: the newest good backup is edgewatch-scheduled-20261001T030000Z.db from 2026-10-01T03:00:00Z, older than two backup intervals; check that the daemon runs at the times in backup.schedule (0 3 * * *)"
	if warnings := a.BackupStatus().Warnings(); len(warnings) != 1 || warnings[0] != want {
		t.Fatalf("warnings = %v, want %q", warnings, want)
	}
	if raw, err := os.ReadFile(BackupStatusPath(a.Store.Path)); err != nil || strings.Contains(string(raw), "overdue") {
		t.Fatalf("status file = %s, %v; want no state that depends on the time", raw, err)
	}

	a.recordBackupStatus(a.runScheduledBackup(context.Background(), a.Config.Backup, status))
	if got := a.BackupStatus(); got.Overdue || got.Warnings() != nil {
		t.Fatalf("status after a new backup = %+v, warnings %v", got, got.Warnings())
	}
}

// The first planned time is stored, because each start plans the next backup
// again. Once it has passed, health reports that no backup succeeded.
func TestScheduledBackupsAreOverdueWithoutAFirstSuccess(t *testing.T) {
	t.Parallel()
	first := time.Date(2026, 10, 2, 3, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		recorded BackupStatus
	}{
		{name: "new directory"},
		// An earlier release recorded only the next planned time.
		{name: "upgrade", recorded: BackupStatus{NextRunAt: first}},
		// The clock was ahead when the first backup was planned.
		{name: "clock was ahead", recorded: BackupStatus{NextRunAt: first.AddDate(1, 0, 0), FirstRunAt: first.AddDate(1, 0, 0)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			a, dir, now := backupTestApp(t, 1, nil)
			test.recorded.Directory = dir
			a.recordBackupStatus(test.recorded)
			run := false
			a.backupWait = func(_ context.Context, next time.Time) bool {
				if !run {
					return false
				}
				run, *now = false, next
				return true
			}
			// start is a start of the daemon that ends before the next backup.
			start := func() *BackupStatus {
				<-a.startBackupWorker(context.Background())
				return a.BackupStatus()
			}
			if status := start(); !status.FirstRunAt.Equal(first) || !status.NextRunAt.Equal(first) || status.Overdue || status.Warnings() != nil {
				t.Fatalf("status after the first start = %+v", status)
			}
			*now = first.Add(5 * time.Hour)
			status := start()
			if !status.FirstRunAt.Equal(first) || !status.NextRunAt.Equal(first.Add(24*time.Hour)) || !status.Overdue {
				t.Fatalf("status after a missed first backup = %+v", status)
			}
			want := "scheduled backups are overdue: no scheduled backup has succeeded yet, the first one was planned for 2026-10-02T03:00:00Z; check that the daemon runs at the times in backup.schedule (0 3 * * *)"
			if warnings := status.Warnings(); len(warnings) != 1 || warnings[0] != want {
				t.Fatalf("warnings = %v, want %q", warnings, want)
			}
			run = true
			if status := start(); status.LastSuccessAt.IsZero() || status.Overdue || status.Warnings() != nil || !status.FirstRunAt.IsZero() {
				t.Fatalf("status after the first good backup = %+v", status)
			}
			if raw, err := os.ReadFile(BackupStatusPath(a.Store.Path)); err != nil || strings.Contains(string(raw), "first_run_at") {
				t.Fatalf("status file = %s, %v; want no first planned time after a good backup", raw, err)
			}
		})
	}
}

// The worker counts running time while it waits, but it reads the clock at
// least once a minute. So a backup that became due with a jump of the clock
// starts soon after it, and a jump back by some hours does not repeat a daily
// backup. This test runs in simulated time.
func TestScheduledBackupFollowsAClockJump(t *testing.T) {
	t.Parallel()
	a, dir, _ := backupTestApp(t, 10, nil)
	synctest.Test(t, func(t *testing.T) {
		var offset atomic.Int64
		a.clock = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
		// step moves the clock without any running time.
		step := func(by time.Duration) { offset.Add(int64(by)) }
		backups := func() int { return len(directoryNames(t, dir)) }
		// The simulated time starts at midnight. The first backup is due at
		// 03:00.
		step(time.Until(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := a.startBackupWorker(ctx)
		time.Sleep(time.Hour + 30*time.Second)
		if backups() != 0 {
			t.Fatal("a backup ran before its time")
		}

		step(8 * time.Hour)
		jumped := time.Now()
		for backups() == 0 && time.Since(jumped) < time.Hour {
			time.Sleep(time.Second)
		}
		if waited := time.Since(jumped); backups() != 1 || waited > backupWaitPart+time.Second {
			t.Fatalf("%d backups %s after the jump, want one within %s", backups(), waited, backupWaitPart)
		}
		time.Sleep(2 * time.Hour)
		next := time.Date(2026, 10, 2, 3, 0, 0, 0, time.UTC)
		if status := a.BackupStatus(); backups() != 1 || !status.NextRunAt.Equal(next) {
			t.Fatalf("%d backups two hours after the jump, next at %s; want one, next at %s", backups(), status.NextRunAt, next)
		}

		// It is past 11:00. After ten hours back, the clock shows 03:00 again.
		step(-10 * time.Hour)
		time.Sleep(12 * time.Hour)
		if status := a.BackupStatus(); backups() != 1 || !status.NextRunAt.Equal(next) {
			t.Fatalf("%d backups after a jump back, next at %s; want one, next at %s", backups(), status.NextRunAt, next)
		}

		// The planned time is now months away, so the worker plans again.
		step(-100 * 24 * time.Hour)
		time.Sleep(24 * time.Hour)
		if status := a.BackupStatus(); backups() != 2 || !status.LastSuccessAt.Equal(time.Date(2026, 6, 24, 3, 0, 0, 0, time.UTC)) {
			t.Fatalf("%d backups a day after a long jump back, the last at %s", backups(), status.LastSuccessAt)
		}
		cancel()
		<-done
	})
}

// After the clock moved back by some days, a copy with the time of the next
// backup exists already. The new backup gets a free name instead of failing.
func TestScheduledBackupSucceedsWhenItsNameIsTaken(t *testing.T) {
	t.Parallel()
	a, dir, now := backupTestApp(t, 7, nil)
	*now = time.Date(2026, 10, 8, 10, 0, 0, 0, time.UTC)
	for _, stamp := range []string{"20261005T030000Z", "20261006T030000Z", "20261006T030001Z", "20261007T030000Z", "20261008T030000Z"} {
		writeBackupTestFile(t, filepath.Join(dir, scheduledBackupPrefix+stamp+".db"), 0o600)
	}
	var waits []time.Time
	a.backupWait = func(_ context.Context, next time.Time) bool {
		waits = append(waits, next)
		switch len(waits) {
		case 1:
			*now = now.Add(-77 * time.Hour)
			return true
		case 2:
			*now = next
			return true
		}
		return false
	}
	waitForBackupWorker(t, a.startBackupWorker(context.Background()))
	planned := time.Date(2026, 10, 6, 3, 0, 0, 0, time.UTC)
	if len(waits) != 3 || !waits[1].Equal(planned) || !waits[2].Equal(planned.Add(24*time.Hour)) {
		t.Fatalf("scheduled times = %v, want the second at %s", waits, planned)
	}
	status := a.BackupStatus()
	if status.ConsecutiveFailures != 0 || !status.LastSuccessAt.Equal(planned) || status.LastBackup != "edgewatch-scheduled-20261006T030002Z.db" {
		t.Fatalf("status after the clock moved back = %+v", status)
	}
	if names := directoryNames(t, dir); len(names) != 6 || !slices.Contains(names, status.LastBackup) {
		t.Fatalf("copies = %v, want the five older ones and %q", names, status.LastBackup)
	}
}

func TestWaitRunningStopsWithTheDaemon(t *testing.T) {
	t.Parallel()
	if !waitRunning(context.Background(), -time.Second) {
		t.Fatal("a time that has passed was not reached")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitRunning(ctx, time.Hour) {
		t.Fatal("the wait outlived the daemon")
	}
}

func TestBoundedBackupErrorIsOneShortLine(t *testing.T) {
	t.Parallel()
	if got := boundedBackupError(errors.New("disk\nfull  now")); got != "disk full now" {
		t.Fatalf("bounded error = %q", got)
	}
	long := boundedBackupError(errors.New(strings.Repeat("é", backupErrorMaxBytes)))
	if len(long) > backupErrorMaxBytes || !utf8.ValidString(long) || len(long) < backupErrorMaxBytes-1 {
		t.Fatalf("bounded long error has %d bytes, valid %t", len(long), utf8.ValidString(long))
	}
}

func TestPruneScheduledBackupsReportsAMissingDirectory(t *testing.T) {
	t.Parallel()
	if _, err := pruneScheduledBackups(filepath.Join(t.TempDir(), "missing"), 1, ""); err == nil {
		t.Fatal("pruning a missing directory succeeded")
	}
	dir := t.TempDir()
	writeBackupTestFile(t, filepath.Join(dir, "edgewatch-scheduled-20200101T000000Z.db"), 0o600)
	if removed, err := pruneScheduledBackups(dir, 1, ""); err != nil || removed != nil {
		t.Fatalf("pruning within keep = %v, %v", removed, err)
	}
}

// A daemon start removes the temporary copies that a killed backup or
// verification left in the temporary directory, the backup directory and the
// directory of the database, before its workers start.
func TestDaemonStartRemovesAbandonedCopies(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	a, backups, _ := backupTestApp(t, 3, io.Discard)
	a.ReleaseChecker = nil
	old := time.Now().Add(-time.Hour)
	var abandoned []string
	for _, path := range []string{
		filepath.Join(temp, ".edgewatch-verify-1"),
		filepath.Join(backups, ".edgewatch-backup-2"),
		filepath.Join(filepath.Dir(a.Config.Database), ".edgewatch-backup-3"),
	} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
		writeBackupTestFile(t, filepath.Join(path, "payload"), 0o600)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		abandoned = append(abandoned, path)
	}
	other := filepath.Join(backups, ".edgewatch-backup-notes")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(other, old, old); err != nil {
		t.Fatal(err)
	}
	maintaining := make(chan struct{})
	a.pruneHistory = func(context.Context, time.Time) (store.PruneStats, error) {
		close(maintaining)
		return store.PruneStats{}, nil
	}
	startTestDaemon(t, a, a.Store)
	select {
	case <-maintaining:
	case <-time.After(time.Minute):
		t.Fatal("the maintenance worker did not start")
	}
	for _, path := range abandoned {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s after the start = %v, want it gone", path, err)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a directory with another name was removed: %v", err)
	}
}
