package store

import (
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/crypt0rr/edgewatch/internal/workdir"
)

// The prefixes of the private directories in which EdgeWatch prepares a
// file: a backup, an export or another output beside its destination, and
// the copy of a backup file that is being verified in the temporary
// directory.
const (
	backupDirPrefix = ".edgewatch-backup-"
	// ExportDirPrefix is the prefix that the commands pass to
	// AtomicWriteJSON.
	ExportDirPrefix = ".edgewatch-export-"
	outputDirPrefix = ".edgewatch-output-"
	verifyDirPrefix = ".edgewatch-verify-"
)

// temporaryCopyName is the name of the file that is being prepared.
const temporaryCopyName = "payload"

// isTemporaryCopyFile reports whether name is the prepared file or a file
// that SQLite keeps beside it.
func isTemporaryCopyFile(name string) bool {
	suffix, found := strings.CutPrefix(name, temporaryCopyName)
	return found && (suffix == "" || suffix == "-journal" || suffix == "-wal" || suffix == "-shm")
}

// RemoveAbandonedCopies removes the private directories directly below dirs
// in which a backup, an export or a verification was killed, with the
// complete or partial copy of the database that they hold, and logs each of
// them. workdir.RemoveStale describes what it leaves alone. A failure is
// logged only, because it does not concern the work that the caller is about
// to do.
func RemoveAbandonedCopies(logger *slog.Logger, dirs ...string) {
	if logger == nil {
		logger = slog.Default()
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		for _, prefix := range []string{backupDirPrefix, ExportDirPrefix, outputDirPrefix, verifyDirPrefix} {
			removed, err := workdir.RemoveStale(dir, prefix, time.Now(), isTemporaryCopyFile)
			for _, path := range removed {
				logger.Info("removed the temporary directory of an interrupted backup, export or verification", "path", path)
			}
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil {
				logger.Warn("the temporary directories of interrupted backups, exports and verifications could not all be removed", "directory", dir, "error", err)
				break
			}
		}
	}
}
