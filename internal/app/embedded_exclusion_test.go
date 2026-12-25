package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/store"
)

// A job from before an exclusion covered its target does not keep the daemon
// from starting. Its next scan fails and says why.
func TestSavedJobWithAnExcludedEmbeddedAddressFailsItsScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	previous, db := newLifecycleTestApp(t, schedulerFake{}, nil)
	job := lifecycleJob("translated")
	job.Targets = []string{"64:ff9b::a00:1"}
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	cfg := *previous.Config
	cfg.Scanner.TargetExclusions = []string{"10.0.0.0/8"}
	a, err := New(&cfg, db, "missing-nmap", previous.Logger)
	if err != nil {
		t.Fatalf("start with a saved job that is now excluded: %v", err)
	}
	scan, _, runErr := a.RunJobRecord(ctx, record)
	const want = "target 64:ff9b::a00:1 is excluded by scanner.target_exclusions (10.0.0.0/8 through the embedded IPv4 address 10.0.0.1)"
	if runErr == nil || !strings.Contains(runErr.Error(), want) || scan.Status != "failed" || !strings.Contains(scan.Error, want) {
		t.Fatalf("scan = %s %q, %v; want it to fail with %q", scan.Status, scan.Error, runErr, want)
	}
	job.Name = "new"
	if _, err := defaultTenant(db).CreateJob(ctx, job); !errors.Is(err, store.ErrValidation) || !strings.Contains(err.Error(), "through the embedded IPv4 address 10.0.0.1") {
		t.Fatalf("a new job with the same target = %v, want a validation error", err)
	}
}
