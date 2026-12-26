package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
)

const (
	// scheduledBackupPrefix starts the name of every scheduled backup. The
	// name continues with the UTC time the backup started, in
	// scheduledBackupTimeLayout, and ends in .db. See freeScheduledBackupName
	// for a time that an existing backup has.
	scheduledBackupPrefix     = "edgewatch-scheduled-"
	scheduledBackupTimeLayout = "20060102T150405Z"
	// backupStatusFile records the outcome of the scheduled backups beside
	// the database, so that edgewatch health can report it and a restarted
	// daemon keeps it. It is kept outside the backup directory, whose
	// failure it must be able to record.
	backupStatusFile = "backup-status.json"
	// backupStatusMaxBytes bounds the status file that health reads.
	backupStatusMaxBytes = 64 << 10
	// backupErrorMaxBytes bounds the recorded reason of a failed backup.
	backupErrorMaxBytes = 512
	// backupWaitPart bounds one part of the wait for the next backup. After
	// each part the worker reads the clock, so it notices that the clock
	// jumped or that the machine was suspended.
	backupWaitPart = time.Minute
)

// scheduledBackupName matches the names of the scheduled backups exactly.
// Pruning removes only files whose names match it, so an operator's own
// files in the backup directory, including backups made with the backup
// command under other names, are never removed.
var scheduledBackupName = regexp.MustCompile(`^edgewatch-scheduled-[0-9]{8}T[0-9]{6}Z\.db$`)

var (
	errScheduledBackupNotEligible = errors.New("new scheduled backup is not an eligible regular backup")
	errScheduledBackupPanicked    = errors.New("the backup stopped with an internal error; the daemon log has the details")
)

// BackupStatus is the outcome of the daemon's scheduled backups. It is
// deployment-wide and names no business unit's data: the configured
// directory, schedule, and number kept, the newest good backup, and the
// latest failure with a bounded reason.
type BackupStatus struct {
	Directory string    `json:"directory"`
	Schedule  string    `json:"schedule"`
	Keep      int       `json:"keep"`
	NextRunAt time.Time `json:"next_run_at,omitzero"`
	// FirstRunAt is when the first backup to Directory was planned. Each start
	// of the daemon replaces NextRunAt, so this is stored until a backup
	// succeeds.
	FirstRunAt time.Time `json:"first_run_at,omitzero"`
	// LastSuccessAt is when the newest good backup was taken, LastBackup its
	// file name in Directory, with its size and schema version.
	LastSuccessAt           time.Time `json:"last_success_at,omitzero"`
	LastBackup              string    `json:"last_backup,omitempty"`
	LastBackupBytes         int64     `json:"last_backup_bytes,omitempty"`
	LastBackupSchemaVersion int       `json:"last_backup_schema_version,omitempty"`
	// LastSuccessAgeSeconds is the age of the newest good backup when the
	// status was reported. It is not stored.
	LastSuccessAgeSeconds *int64 `json:"last_success_age_seconds,omitempty"`
	// Overdue reports that backups stopped: the newest good backup is older
	// than two backup intervals, or none succeeded although the first planned
	// time has passed. Like the age, it belongs to the time of the report and
	// is not stored.
	Overdue bool `json:"overdue,omitempty"`
	// LastFailureAt and LastError describe the latest failed backup.
	// ConsecutiveFailures counts the failures since the newest good backup;
	// it is zero once a backup succeeds again.
	LastFailureAt       time.Time `json:"last_failure_at,omitzero"`
	LastError           string    `json:"last_error,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
}

// Warnings lists the scheduled backup problems that edgewatch health
// reports without failing: the latest backup failed, or no backup succeeded
// for too long.
func (s *BackupStatus) Warnings() []string {
	if s == nil || s.ConsecutiveFailures == 0 && !s.Overdue {
		return nil
	}
	newest := "no scheduled backup has succeeded yet"
	if !s.LastSuccessAt.IsZero() {
		newest = "the newest good backup is " + s.LastBackup + " from " + s.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if s.ConsecutiveFailures == 0 {
		overdue := "older than two backup intervals"
		if s.LastSuccessAt.IsZero() {
			overdue = "the first one was planned for " + s.FirstRunAt.UTC().Format(time.RFC3339)
		}
		return []string{fmt.Sprintf("scheduled backups are overdue: %s, %s; check that the daemon runs at the times in backup.schedule (%s)", newest, overdue, s.Schedule)}
	}
	return []string{fmt.Sprintf("the scheduled backup failed %d time(s), last at %s: %s; %s", s.ConsecutiveFailures, s.LastFailureAt.UTC().Format(time.RFC3339), s.LastError, newest)}
}

// reported returns a copy of the status with what depends on now: the age of
// the newest good backup, and whether backups are overdue. location is the
// time zone of the schedule. This is not left to the backup worker, because a
// worker that stopped cannot report it.
func (s BackupStatus) reported(now time.Time, location *time.Location) *BackupStatus {
	s.LastSuccessAgeSeconds = nil
	if !s.LastSuccessAt.IsZero() {
		age := int64(now.Sub(s.LastSuccessAt) / time.Second)
		if age < 0 {
			age = 0
		}
		s.LastSuccessAgeSeconds = &age
	}
	s.Overdue = s.overdueAt(now, location)
	return &s
}

// overdueAt reports whether backups stopped. Two planned times without a new
// good backup are two backup intervals, also when the schedule leaves out some
// days.
func (s BackupStatus) overdueAt(now time.Time, location *time.Location) bool {
	if s.LastSuccessAt.IsZero() {
		return !s.FirstRunAt.IsZero() && now.After(s.FirstRunAt)
	}
	schedule, err := config.ParseBackupSchedule(s.Schedule)
	if err != nil {
		return false
	}
	planned := s.LastSuccessAt.In(location)
	for range 2 {
		if planned = schedule.Next(planned); planned.IsZero() {
			return false
		}
	}
	return now.After(planned)
}

// withNextRun returns the status with the next planned backup, and with the
// first one as long as no backup succeeded. A first time that has not come yet
// follows the schedule and the clock.
func (s BackupStatus) withNextRun(next, now time.Time) BackupStatus {
	if s.LastSuccessAt.IsZero() {
		if s.FirstRunAt.IsZero() {
			// A release without this field recorded only the next time.
			s.FirstRunAt = s.NextRunAt
		}
		if s.FirstRunAt.IsZero() || s.FirstRunAt.After(now) {
			s.FirstRunAt = next
		}
	}
	s.NextRunAt = next
	return s
}

func (s BackupStatus) hasSuccessfulBackup() bool {
	return !s.LastSuccessAt.IsZero() && s.LastBackup != ""
}

// BackupStatusPath returns the status file of the scheduled backups of the
// database: backup-status.json beside the database file. An in-memory
// database has none.
func BackupStatusPath(database string) string {
	path, err := store.DatabaseFilePath(database)
	if err != nil || path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(path), backupStatusFile)
}

// backupLocation is the time zone of backup.schedule: the deployment timezone,
// or UTC when none is set.
func backupLocation(cfg *config.Config) *time.Location {
	if location, err := cfg.Location(); err == nil && location != nil {
		return location
	}
	return time.UTC
}

// ReadBackupStatus returns the status of the scheduled backups that the
// daemon recorded for cfg, with the age of the newest good backup at now and
// whether backups are overdue then. It is nil when cfg turns scheduled backups
// off. Before the daemon recorded a status, it reports only the configuration.
// The status is still returned with the configuration when the file cannot be
// read.
func ReadBackupStatus(cfg *config.Config, now time.Time) (*BackupStatus, error) {
	if cfg == nil {
		return nil, nil
	}
	return readBackupStatus(cfg.Database, cfg, now)
}

// readBackupStatus is ReadBackupStatus for the database.
func readBackupStatus(database string, cfg *config.Config, now time.Time) (*BackupStatus, error) {
	if !cfg.Backup.Enabled() {
		return nil, nil
	}
	status, err := readBackupStatusFile(BackupStatusPath(database))
	status = withBackupSettings(status, cfg.Backup)
	return status.reported(now, backupLocation(cfg)), err
}

// withBackupSettings applies the configured settings to a recorded status.
// A status recorded for another directory describes backups that are not
// there, so it is dropped.
func withBackupSettings(status BackupStatus, settings config.Backup) BackupStatus {
	if status.Directory != settings.Directory {
		status = BackupStatus{}
	}
	status.Directory, status.Schedule, status.Keep = settings.Directory, settings.Schedule, settings.Keep
	return status
}

// readBackupStatusFile reads a recorded status. A missing file is an empty
// status.
func readBackupStatusFile(path string) (BackupStatus, error) {
	status, _, err := readBackupStatusFileWithPresence(path)
	return status, err
}

// readBackupStatusFileWithPresence also reports whether a valid status was
// recorded. A missing file remains an empty status for user-facing health
// reads, but deployment alert reconciliation must keep it distinct from an
// explicit healthy result.
func readBackupStatusFileWithPresence(path string) (BackupStatus, bool, error) {
	var status BackupStatus
	if path == "" {
		return status, false, nil
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return status, false, nil
	}
	if err != nil {
		return status, false, fmt.Errorf("read scheduled backup status: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return status, false, fmt.Errorf("read scheduled backup status: %w", err)
	}
	if !info.Mode().IsRegular() {
		return status, false, errors.New("read scheduled backup status: not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, backupStatusMaxBytes+1))
	if err != nil {
		return status, false, fmt.Errorf("read scheduled backup status: %w", err)
	}
	if len(raw) > backupStatusMaxBytes {
		return status, false, errors.New("read scheduled backup status: the file is too large")
	}
	if err := json.Unmarshal(raw, &status); err != nil {
		return BackupStatus{}, false, fmt.Errorf("read scheduled backup status: %w", err)
	}
	status.LastSuccessAgeSeconds, status.Overdue = nil, false
	return status, true, nil
}

// writeBackupStatusFile replaces the status file atomically with a private
// file. The rename replaces whatever has the name, a symbolic link
// included, without following it.
func writeBackupStatusFile(path string, status BackupStatus) error {
	if path == "" {
		return nil
	}
	status.LastSuccessAgeSeconds, status.Overdue = nil, false
	raw, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, "."+backupStatusFile+".tmp-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.Write(append(raw, '\n')); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	keep = true
	return syncBackupDirectory(dir)
}

// syncBackupDirectory makes a rename or a removal in dir durable.
func syncBackupDirectory(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := handle.Sync()
	return errors.Join(syncErr, handle.Close())
}

// BackupStatus returns the status of the scheduled backups as the daemon
// recorded it, with the age of the newest good backup now and whether backups
// are overdue, or nil when they are off. The console reads it as edgewatch
// health does.
func (a *App) BackupStatus() *BackupStatus {
	if a == nil || a.Config == nil || a.Store == nil {
		return nil
	}
	status, err := readBackupStatus(a.Store.Path, a.Config, a.nowUTC())
	if err != nil {
		a.backupLogger().Warn("the scheduled backup status could not be read", "error", err)
	}
	return status
}

// recordBackupStatus writes the status to the status file.
func (a *App) recordBackupStatus(status BackupStatus) {
	if err := writeBackupStatusFile(BackupStatusPath(a.Store.Path), status); err != nil {
		a.backupLogger().Warn("the scheduled backup status could not be recorded", "error", err)
	}
}

func (a *App) backupLogger() *slog.Logger {
	if a.Logger == nil {
		return slog.Default()
	}
	return a.Logger
}

// removeAbandonedCopies removes what a backup, an export or a verification
// that was killed left in the temporary directory, the backup directory and
// the directory of the database.
func (a *App) removeAbandonedCopies() {
	dirs := []string{os.TempDir()}
	if a.Config != nil {
		dirs = append(dirs, a.Config.Backup.Directory)
		if a.Config.Database != "" {
			dirs = append(dirs, filepath.Dir(a.Config.Database))
		}
	}
	store.RemoveAbandonedCopies(a.backupLogger(), dirs...)
}

// startBackupWorker takes the scheduled backups that config.yaml configures,
// until ctx ends. It does nothing when they are off.
func (a *App) startBackupWorker(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	settings := a.Config.Backup
	if !settings.Enabled() {
		close(done)
		return done
	}
	logger := a.backupLogger()
	schedule, err := config.ParseBackupSchedule(settings.Schedule)
	if err != nil {
		// Configuration validation refuses such a schedule before the
		// daemon starts; a library caller could still pass one.
		logger.Error("scheduled backups are off: invalid backup.schedule", "error", err)
		close(done)
		return done
	}
	location := backupLocation(a.Config)
	recorded, exists, err := readBackupStatusFileWithPresence(BackupStatusPath(a.Store.Path))
	if err != nil {
		logger.Warn("the recorded scheduled backup status is ignored", "error", err)
	}
	// The worker owns the status; the status file is how health and the
	// console read it. A changed directory starts with a schedule-only status
	// for the new settings, without carrying forward another directory's
	// backup names or results.
	status := withBackupSettings(BackupStatus{}, settings)
	if exists && recorded.Directory == settings.Directory {
		status = withBackupSettings(recorded, settings)
	}
	if info, err := os.Stat(settings.Directory); err != nil || !info.IsDir() {
		logger.Warn("the backup directory is not an existing directory; scheduled backups fail until it is created", "directory", settings.Directory)
	}
	wait := a.backupWait
	if wait == nil {
		wait = func(ctx context.Context, at time.Time) bool {
			return waitRunning(ctx, min(at.Sub(a.nowUTC()), backupWaitPart))
		}
	}
	go func() {
		defer close(done)
		defer a.recoverBackgroundPanic("scheduled-backup-worker")
		for {
			now := a.nowUTC()
			next := schedule.Next(now.In(location))
			if next.IsZero() {
				// Configuration validation refuses a schedule that never
				// fires. Without this stop, a library caller's would run
				// backups back to back.
				logger.Error("scheduled backups stopped: backup.schedule never fires", "schedule", settings.Schedule)
				return
			}
			status = status.withNextRun(next.UTC(), now)
			if status.Directory == settings.Directory {
				a.recordBackupStatus(status)
			}
			for now.Before(status.NextRunAt) && !plannedTooFar(schedule, status.NextRunAt, now.In(location)) {
				if !wait(ctx, status.NextRunAt) {
					return
				}
				now = a.nowUTC()
			}
			if now.Before(status.NextRunAt) {
				// The clock moved back far, so plan the next backup again.
				continue
			}
			status = a.runScheduledBackupSafely(ctx, settings, status)
		}
	}()
	return done
}

// waitRunning waits for the running time d, which does not follow a change of
// the system clock, and reports false when ctx ends first.
func waitRunning(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// runScheduledBackupSafely is runScheduledBackup, but a panic ends only this
// backup and counts as a failed one. The worker then waits for the next one.
func (a *App) runScheduledBackupSafely(ctx context.Context, settings config.Backup, status BackupStatus) (result BackupStatus) {
	finished := false
	defer func() {
		if !finished {
			result = a.scheduledBackupFailed(a.backupLogger(), settings, status, errScheduledBackupPanicked)
		}
	}()
	defer a.recoverBackgroundPanic("scheduled-backup")
	result = a.runScheduledBackup(ctx, settings, status)
	finished = true
	return result
}

// scheduledBackupFailed logs a failed backup and returns status with it.
func (a *App) scheduledBackupFailed(logger *slog.Logger, settings config.Backup, status BackupStatus, err error) BackupStatus {
	status.Directory, status.Schedule, status.Keep = settings.Directory, settings.Schedule, settings.Keep
	status.LastFailureAt, status.LastError = a.nowUTC(), boundedBackupError(err)
	status.ConsecutiveFailures++
	logger.Error("scheduled backup failed", "error", status.LastError, "consecutive_failures", status.ConsecutiveFailures)
	return status
}

// runScheduledBackup writes one scheduled backup through Store.Backup, which
// checks it before it publishes it, then removes the scheduled backups beyond
// the newest settings.Keep, and returns status with the outcome. A failed
// backup removes nothing, so the older good backups stay. Neither does a good
// one whose file system gives it another mode than the one that marks a
// scheduled backup. A backup that the daemon's shutdown interrupts leaves
// status as it was.
func (a *App) runScheduledBackup(ctx context.Context, settings config.Backup, status BackupStatus) BackupStatus {
	logger := a.backupLogger()
	started := a.nowUTC()
	name := freeScheduledBackupName(settings.Directory, started)
	result, err := a.Store.BackupWithOptions(ctx, filepath.Join(settings.Directory, name), store.BackupOptions{})
	if err != nil {
		if ctx.Err() != nil {
			return status
		}
		return a.scheduledBackupFailed(logger.With("backup", name), settings, status, err)
	}
	status.Directory, status.Schedule, status.Keep = settings.Directory, settings.Schedule, settings.Keep
	prune := a.scheduledBackupPruner
	if prune == nil {
		prune = pruneScheduledBackups
	}
	if later := scheduledBackupsAfter(settings.Directory, name); len(later) > 0 {
		logger.Warn("some scheduled backups have a later date than the new one, because the clock moved back after they were made; older copies are kept before them", "backup", name, "later_backups", len(later), "latest", later[len(later)-1])
	}
	removed, pruneErr := prune(settings.Directory, settings.Keep, name)
	if errors.Is(pruneErr, errScheduledBackupNotEligible) {
		return a.scheduledBackupFailed(logger.With("backup", name), settings, status, pruneErr)
	}
	if pruneErr != nil {
		logger.Warn("old scheduled backups could not be removed", "error", pruneErr)
	}
	logger.Info("scheduled backup written", "backup", name, "bytes", result.Bytes, "schema_version", result.SchemaVersion, "check", result.Check, "removed", len(removed))
	status.LastSuccessAt, status.LastBackup = started, name
	status.LastBackupBytes, status.LastBackupSchemaVersion = result.Bytes, result.SchemaVersion
	status.ConsecutiveFailures, status.FirstRunAt = 0, time.Time{}
	return status
}

// freeScheduledBackupName returns the name in dir of a scheduled backup that
// starts at started. After the clock moved back, an earlier backup can have
// that name. The new one then gets the time of the next free second.
func freeScheduledBackupName(dir string, started time.Time) string {
	for at := started; ; at = at.Add(time.Second) {
		name := scheduledBackupPrefix + at.Format(scheduledBackupTimeLayout) + ".db"
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			// The name is free, or the directory cannot be read. Writing the
			// backup reports the latter.
			return name
		}
	}
}

// boundedBackupError is the reason of a failed backup, on one line and at
// most backupErrorMaxBytes long.
func boundedBackupError(err error) string {
	reason := strings.Join(strings.Fields(err.Error()), " ")
	if len(reason) <= backupErrorMaxBytes {
		return reason
	}
	reason = reason[:backupErrorMaxBytes]
	for !utf8.ValidString(reason) {
		reason = reason[:len(reason)-1]
	}
	return reason
}

// scheduledBackupsAfter returns the names of the scheduled backups in dir that
// are dated after the one named name, oldest first.
func scheduledBackupsAfter(dir, name string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		// The removal of old copies reads the directory too and reports this.
		return nil
	}
	var later []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && entry.Name() > name && scheduledBackupName.MatchString(entry.Name()) {
			later = append(later, entry.Name())
		}
	}
	return later
}

// pruneScheduledBackups removes the scheduled backups in dir beyond the
// newest keep and returns the names it removed. It considers only regular
// files whose names match scheduledBackupName and that have the owner-only
// mode every backup is published with. The UTC timestamp in the name orders
// them. protected names the backup that was just written, which always stays.
// Backups dated after it were made before the clock moved back, so they stay
// only when there are fewer than keep others.
func pruneScheduledBackups(dir string, keep int, protected string) ([]string, error) {
	if keep < 1 {
		return nil, errors.New("scheduled backup retention must keep at least one file")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if !scheduledBackupName.MatchString(entry.Name()) {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			if entry.Name() == protected {
				return nil, fmt.Errorf("the new copy %q has file mode %04o instead of 0600, so no old copy is removed and the copies pile up; use a file system that keeps the mode, or mount a CIFS share with file_mode=0600", protected, mode)
			}
			continue
		}
		names = append(names, entry.Name())
	}
	if protected != "" && !slices.Contains(names, protected) {
		return nil, fmt.Errorf("%w: %q; skipping retention", errScheduledBackupNotEligible, protected)
	}
	if len(names) <= keep {
		return nil, nil
	}
	// protected comes first: it is the newest of the copies up to its own date.
	slices.SortFunc(names, func(a, b string) int {
		if aLater, bLater := a > protected, b > protected; aLater != bLater {
			if aLater {
				return 1
			}
			return -1
		}
		return strings.Compare(b, a)
	})
	var removed []string
	for _, name := range names[keep:] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed = append(removed, name)
	}
	return removed, syncBackupDirectory(dir)
}
