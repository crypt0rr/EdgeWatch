package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/sandbox"
	"github.com/crypt0rr/edgewatch/internal/scanner"
)

// failingUnitScanner is a resumable scanner whose first work unit fails.
type failingUnitScanner struct {
	transientResumableScanner
	err error
}

func (s *failingUnitScanner) ScanWorkUnit(context.Context, config.Job, scanner.WorkUnit, scanner.ProgressReporter) (model.Snapshot, error) {
	return model.Snapshot{}, s.err
}

func TestScanThatQuarantinesItsIdentityIsLogged(t *testing.T) {
	t.Parallel()
	quarantined := fmt.Errorf("nmap failed: %w", errors.Join(context.Canceled, &sandbox.IdentityQuarantinedError{UID: 60007, Err: errors.New("no cleanup proof")}))
	for _, test := range []struct {
		name    string
		scanner Scanner
		resume  config.Duration
		logged  bool
	}{
		{name: "whole scan", scanner: failingScanner{err: quarantined}, logged: true},
		{name: "work unit", scanner: &failingUnitScanner{err: quarantined}, resume: config.Duration(time.Hour), logged: true},
		{name: "whole scan without quarantine", scanner: failingScanner{err: errors.New("nmap failed")}},
		{name: "work unit without quarantine", scanner: &failingUnitScanner{err: errors.New("nmap failed")}, resume: config.Duration(time.Hour)},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			logs := &syncBuffer{}
			a, db := newLifecycleTestApp(t, test.scanner, nil)
			a.Logger = slog.New(slog.NewJSONHandler(logs, nil))
			job := lifecycleJob("identity")
			job.ResumeWindow = test.resume
			record, err := defaultTenant(db).CreateJob(ctx, job)
			if err != nil {
				t.Fatal(err)
			}
			scan, _, runErr := a.RunJobRecord(ctx, record)
			if runErr == nil {
				t.Fatalf("scan = %+v, want it to fail", scan)
			}
			var entries []map[string]any
			for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
				if !strings.Contains(line, "scanner identity quarantined") {
					continue
				}
				var entry map[string]any
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatalf("log line %q: %v", line, err)
				}
				entries = append(entries, entry)
			}
			if !test.logged {
				if len(entries) != 0 {
					t.Fatalf("log = %v, want no quarantine", entries)
				}
				return
			}
			if len(entries) != 1 || entries[0]["scan_id"] != scan.ID || entries[0]["job_id"] != record.ID || entries[0]["job"] != "identity" ||
				entries[0]["uid"] != float64(60007) || entries[0]["reason"] != "no cleanup proof" || entries[0]["level"] != "WARN" {
				t.Fatalf("log = %v, want one warning for scan %s of job %s", entries, scan.ID, record.ID)
			}
		})
	}
}
