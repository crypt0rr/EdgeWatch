package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/auth"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

func TestUsageAndPrintValue(t *testing.T) {
	t.Parallel()
	if err := usage(); err == nil || !strings.Contains(err.Error(), "invalid or missing command") {
		t.Fatalf("usage error = %v", err)
	}

	if err := printValue("text", "hello"); err != nil {
		t.Fatalf("text value: %v", err)
	}
	if err := printValue("text", map[string]string{"status": "ok"}); err != nil {
		t.Fatalf("default value: %v", err)
	}
	if err := printValue("json", map[string]string{"status": "ok"}); err != nil {
		t.Fatalf("json value: %v", err)
	}
	// Both output modes marshal structured values, so an unsupported value must
	// be returned to the caller instead of being silently discarded.
	if err := printValue("json", make(chan int)); err == nil {
		t.Fatal("unsupported JSON value did not fail")
	}
	if err := printValue("text", make(chan int)); err == nil {
		t.Fatal("unsupported default value did not fail")
	}
}

func TestOutputFormatIsValidatedBeforeLoadingConfiguration(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "missing-config.yaml")
	for _, format := range []string{"yaml", "JSON"} {
		t.Run(format, func(t *testing.T) {
			stdout, _, err := captureCLIOutput(t, func() error {
				return run([]string{"health", "--config", configPath, "--output", format})
			})
			if err == nil || err.Error() != `--output must be "text" or "json"` {
				t.Fatalf("health --output %q error = %v", format, err)
			}
			if stdout != "" {
				t.Fatalf("invalid output format printed %q", stdout)
			}
			if _, statErr := os.Stat(configPath); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("configuration was accessed before output validation (stat error %v)", statErr)
			}
		})
	}

}

func TestVersionRejectsConfigOption(t *testing.T) {
	err := run([]string{"version", "--config", filepath.Join(t.TempDir(), "missing-config.yaml")})
	if err == nil || !strings.Contains(err.Error(), "--config does not apply to version") {
		t.Fatalf("version --config error = %v, want command-specific flag rejection", err)
	}
	err = run([]string{"version", "--output", "json"})
	if err == nil || !strings.Contains(err.Error(), "--output does not apply to version") {
		t.Fatalf("version --output error = %v, want command-specific flag rejection", err)
	}
}

func TestNormalizedConfigIncludesDeploymentAndLegacyJobMetadata(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{
		Version:       1,
		Database:      "/var/lib/edgewatch/edgewatch.db",
		Web:           config.Web{Listen: "127.0.0.1:8080"},
		Scheduler:     config.Scheduler{MaxConcurrent: 2, MaxProbeCount: 500},
		Retention:     config.Duration(48 * time.Hour),
		Jobs:          []config.Job{{Name: "legacy", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.4"}}},
		Notifications: config.Notifications{URLs: []string{"generic://example.invalid"}},
	}
	value := normalizedConfig(cfg)
	if value["valid"] != true || value["version"] != 1 || value["database"] != cfg.Database || value["web_listen"] != cfg.Web.Listen {
		t.Fatalf("deployment metadata = %#v", value)
	}
	if value["max_probe_count"] != int64(500) || value["rdap_enabled"] != true || value["legacy_jobs_inactive"] != true || value["notification_destinations"] != 1 {
		t.Fatalf("normalized metadata = %#v", value)
	}
	if _, listed := value["web_allowed_peers"]; listed {
		t.Fatalf("a loopback listener without peers prints web_allowed_peers = %#v", value["web_allowed_peers"])
	}
	cfg.Web.AllowedPeers = []string{"10.89.0.2"}
	if peers, ok := normalizedConfig(cfg)["web_allowed_peers"].([]string); !ok || len(peers) != 1 || peers[0] != "10.89.0.2" {
		t.Fatalf("normalized peers = %#v", normalizedConfig(cfg)["web_allowed_peers"])
	}
	jobs, ok := value["jobs"].([]map[string]any)
	if !ok || len(jobs) != 1 || jobs[0]["name"] != "legacy" || jobs[0]["security_hash"] == "" {
		t.Fatalf("normalized jobs = %#v", value["jobs"])
	}
}

func TestDeploymentTimezoneControlsCLIStatusTimes(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{Timezone: "Europe/Amsterdam"}
	if value := normalizedConfig(cfg); value["timezone"] != "Europe/Amsterdam" {
		t.Fatalf("normalized timezone = %#v", value["timezone"])
	}
	display := deploymentLocation(cfg)
	if display == nil || display.String() != "Europe/Amsterdam" {
		t.Fatalf("deployment location = %v", display)
	}
	finished := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	if got := statusTime(finished, display); got != "2026-07-01T12:00:00+02:00" {
		t.Fatalf("configured status time = %q", got)
	}
	// Without a deployment timezone the CLI keeps the stored offset.
	if got := statusTime(finished, deploymentLocation(&config.Config{})); got != "2026-07-01T10:00:00Z" {
		t.Fatalf("unconfigured status time = %q", got)
	}
	// Recovery loaders skip deployment validation, so an invalid zone must fall
	// back instead of failing host-side status and history commands.
	if location := deploymentLocation(&config.Config{Timezone: "Not/AZone"}); location != nil {
		t.Fatalf("invalid timezone resolved to %v", location)
	}
	if location := deploymentLocation(nil); location != nil {
		t.Fatalf("nil config resolved to %v", location)
	}
}

func TestRunVersionHelpAndConfigValidation(t *testing.T) {
	t.Parallel()
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("version: %v", err)
	}
	if err := run([]string{"version", "--dry-run"}); err == nil || !strings.Contains(err.Error(), "--dry-run does not apply to version") {
		t.Fatalf("version --dry-run error = %v, want command-specific flag rejection", err)
	}
	for _, args := range [][]string{{"help"}, {"--help"}, {"-h"}, {"restore", "--help"}, {"admin", "reset-password", "-h"}, {"version", "--help"}} {
		if err := run(args); err != nil {
			t.Fatalf("%v: %v, want usage and success", args, err)
		}
	}
	if err := run([]string{"notify-send"}); err == nil || !strings.Contains(err.Error(), "invalid notification child request") {
		t.Fatalf("notification child dispatch error = %v", err)
	}
	if err := run(nil); err == nil {
		t.Fatal("empty command unexpectedly succeeded")
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	contents := "database: " + filepath.Join(dir, "edgewatch.db") + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"config", "validate", "--config", configPath}); err != nil {
		t.Fatalf("config validate: %v", err)
	}
	if err := run([]string{"config", "unknown", "--config", configPath}); err == nil {
		t.Fatal("unknown config action unexpectedly succeeded")
	}
	seed, err := store.Open(filepath.Join(dir, "edgewatch.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	// Unknown top-level commands still open an existing database only to return
	// the normal usage error. Exercise this fallback explicitly so the daemon's
	// migration-only branch remains covered without starting a second daemon.
	if err := run([]string{"unknown", "--config", configPath}); err == nil || !strings.Contains(err.Error(), "invalid or missing command") {
		t.Fatalf("unknown command error = %v", err)
	}
}

func TestDaemonSurfacesAdministratorCompatibilityMigrationFailure(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	databasePath := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	seed, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := seed.SaveAdmin(context.Background(), store.Admin{Username: "admin", DisplayName: "Admin", PasswordHash: "hash", CreatedAt: now, UpdatedAt: now}); err != nil {
		seed.Close()
		t.Fatal(err)
	}
	if _, err := seed.DB.ExecContext(context.Background(), `UPDATE users SET totp_secret=?,totp_enabled=1 WHERE id=?`, "ew2:malformed", store.LegacyAdminUserID); err != nil {
		seed.Close()
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("database: "+databasePath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"daemon", "--config", configPath}); err == nil || !strings.Contains(err.Error(), "migrate administrator compatibility state") {
		t.Fatalf("daemon administrator migration failure = %v", err)
	}
}

func TestRunRejectsUnexpectedOperandsBeforeDestructiveActions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.db")
	destinationPath := filepath.Join(dir, "destination.db")
	configPath := filepath.Join(dir, "config.yaml")
	for _, path := range []string{sourcePath, destinationPath} {
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(configPath, []byte("database: "+destinationPath+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotCLIFile(t, destinationPath)
	err := run([]string{"restore", "--from", sourcePath, "--config", configPath, "unexpected", "--dry-run"})
	if err == nil || !strings.Contains(err.Error(), `unexpected argument "unexpected"`) {
		t.Fatalf("stray restore operand error = %v", err)
	}
	assertCLIFileUnchanged(t, destinationPath, before)

	for _, args := range [][]string{
		{"admin", "disable-totp", "--config", configPath, "unexpected"},
		{"backup", "--config", configPath, "unexpected"},
		{"health", "--config", configPath, "unexpected"},
		{"baseline", "export", "--config", configPath, "unexpected"},
	} {
		if err := run(args); err == nil || !strings.Contains(err.Error(), `unexpected argument "unexpected"`) {
			t.Fatalf("args %v error = %v", args, err)
		}
	}
}

func TestRunRejectsUnsupportedFlagsBeforeMutatingCommands(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		command         string
		unsupportedFlag string
		args            func(configPath, passwordPath, backupPath, nmapPath string) []string
	}{
		{
			name:            "admin reset password",
			command:         "admin reset-password",
			unsupportedFlag: "dry-run",
			args: func(configPath, passwordPath, _, _ string) []string {
				return []string{"admin", "reset-password", "--config", configPath, "--password-file", passwordPath, "--dry-run"}
			},
		},
		{
			name:            "admin disable TOTP",
			command:         "admin disable-totp",
			unsupportedFlag: "dry-run",
			args: func(configPath, _, _, _ string) []string {
				return []string{"admin", "disable-totp", "--config", configPath, "--dry-run"}
			},
		},
		{
			name:            "baseline approve",
			command:         "baseline approve",
			unsupportedFlag: "dry-run",
			args: func(configPath, _, _, nmapPath string) []string {
				return []string{"baseline", "approve", "--config", configPath, "--job", "managed", "--scan-id", "managed-scan", "--nmap", nmapPath, "--dry-run"}
			},
		},
		{
			name:            "baseline reset",
			command:         "baseline reset",
			unsupportedFlag: "dry-run",
			args: func(configPath, _, _, nmapPath string) []string {
				return []string{"baseline", "reset", "--config", configPath, "--job", "managed", "--nmap", nmapPath, "--dry-run"}
			},
		},
		{
			name:            "scan",
			command:         "scan",
			unsupportedFlag: "dry-run",
			args: func(configPath, _, _, nmapPath string) []string {
				return []string{"scan", "--config", configPath, "--job", "managed", "--nmap", nmapPath, "--dry-run"}
			},
		},
		{
			name:            "notification test",
			command:         "notify test",
			unsupportedFlag: "dry-run",
			args: func(configPath, _, _, nmapPath string) []string {
				return []string{"notify", "test", "--config", configPath, "--nmap", nmapPath, "--dry-run"}
			},
		},
		{
			name:            "backup",
			command:         "backup",
			unsupportedFlag: "allow-active-daemon",
			args: func(configPath, _, backupPath, _ string) []string {
				return []string{"backup", "--config", configPath, "--out", backupPath, "--allow-active-daemon"}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			databasePath := storetest.FreshPath(t)
			dir := filepath.Dir(databasePath)
			configPath := filepath.Join(dir, "config.yaml")
			passwordPath := filepath.Join(dir, "new-password")
			backupPath := filepath.Join(dir, "backup.db")
			authKeyPath := filepath.Join(dir, "auth.key")
			writeAuthKeyFile(t, authKeyPath)
			if err := os.WriteFile(passwordPath, []byte("replacement password\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			seed, err := store.Open(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			seed.SetAuthKeyPath(authKeyPath)
			manager := auth.NewManager(seed)
			token, err := manager.EnsureSetupToken(ctx)
			if err != nil {
				seed.Close()
				t.Fatal(err)
			}
			if err := manager.Setup(ctx, token, "original administrator password"); err != nil {
				seed.Close()
				t.Fatal(err)
			}
			admin, err := seed.GetAdmin(ctx)
			if err != nil {
				seed.Close()
				t.Fatal(err)
			}
			admin.TOTPSecret, admin.TOTPEnabled = "JBSWY3DPEHPK3PXP", true
			if err := seed.SaveAdminSecurityWithAudit(ctx, admin, []string{"v2$original-recovery"}, true, false, store.AuditEntry{}); err != nil {
				seed.Close()
				t.Fatal(err)
			}
			job := managedCLIJob("managed")
			record, err := seed.Tenant(store.DefaultTenantScope()).CreateJob(ctx, job)
			if err != nil {
				seed.Close()
				t.Fatal(err)
			}
			now := time.Now().UTC()
			scan := model.Scan{
				ID: "managed-scan", JobID: record.ID, JobRevision: record.Revision, Job: job.Name,
				StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: job.SecurityHash(),
				Snapshot: model.Snapshot{Units: []model.Unit{{Target: "192.0.2.10", Protocol: "tcp", Ports: []model.PortState{{Port: 1, State: "open"}}}}},
			}
			if err := seed.System().SaveScan(ctx, scan); err != nil {
				seed.Close()
				t.Fatal(err)
			}
			if err := seed.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(configPath, []byte("database: "+databasePath+"\nweb:\n  auth_key_file: "+authKeyPath+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			nmapPath := writeFakeNmap(t, dir, false)
			before := snapshotCLIFile(t, databasePath)

			if err := run(tc.args(configPath, passwordPath, backupPath, nmapPath)); err == nil || !strings.Contains(err.Error(), "--"+tc.unsupportedFlag) || !strings.Contains(err.Error(), tc.command) {
				t.Errorf("unsupported flag error = %v, want it to name --%s and %s", err, tc.unsupportedFlag, tc.command)
			} else if !strings.Contains(err.Error(), "accepted by restore") {
				t.Errorf("unsupported flag error = %v, want it to identify the valid restore command", err)
			}
			assertCLIFileUnchanged(t, databasePath, before)
			if backup := snapshotCLIFile(t, backupPath); backup.exists {
				t.Errorf("refused command wrote backup file %s", backupPath)
			}

			check, err := store.Open(databasePath)
			if err != nil {
				t.Fatal(err)
			}
			defer check.Close()
			check.SetAuthKeyPath(authKeyPath)
			admin, err = check.GetAdmin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !auth.VerifyPassword(admin.PasswordHash, "original administrator password") || !admin.TOTPEnabled || admin.TOTPSecret != "JBSWY3DPEHPK3PXP" {
				t.Errorf("admin security state changed despite the rejected flag: password valid=%t, TOTP enabled=%t, secret=%q", auth.VerifyPassword(admin.PasswordHash, "original administrator password"), admin.TOTPEnabled, admin.TOTPSecret)
			}
		})
	}
}

func TestHealthRejectsScannerFlagWithoutConstructingApplication(t *testing.T) {
	t.Parallel()
	database := storetest.FreshPath(t)
	dir := filepath.Dir(database)
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.System().AcquireLease(context.Background(), "health-test"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "scanner-invoked")
	script := filepath.Join(dir, "scanner")
	contents := "#!/bin/sh\necho invoked > " + marker + "\n"
	if err := os.WriteFile(script, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"health", "--config", configPath, "--nmap", script}); err == nil || !strings.Contains(err.Error(), "--nmap does not apply to health") {
		t.Fatalf("health --nmap error = %v, want command-specific flag rejection", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("health invoked scanner constructor: stat=%v", err)
	}
}

func TestRunStatusReportsUnknownManagedJob(t *testing.T) {
	t.Parallel()
	database := storetest.FreshPath(t)
	dir := filepath.Dir(database)
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	contents := "database: " + database + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	err = run([]string{"status", "--config", configPath, "--job", "missing"})
	if err == nil || !strings.Contains(err.Error(), `unknown job "missing"`) {
		t.Fatalf("status error = %v", err)
	}
}

func TestStatusFallsBackToUTCForInvalidTimezone(t *testing.T) {
	t.Parallel()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Jobs: []config.Job{{Name: "invalid-zone", Schedule: "0 * * * *", Timezone: "Not/AZone"}}}
	if err := status(context.Background(), s.Tenant(store.DefaultTenantScope()), store.TenantStateActive, cfg, "", "json"); err != nil {
		t.Fatalf("status returned an error for an invalid timezone: %v", err)
	}
	// Only scheduled managed jobs compute a next run, and those zones are
	// validated when saved; a zone the runtime no longer knows falls back to UTC.
	if location := statusLocation("Not/AZone"); location != time.UTC {
		t.Fatalf("invalid schedule timezone resolved to %v, want UTC", location)
	}
}

// When a completed cycle's finalization fails, the run saves a failed
// fallback row, and the run that recovers the cycle saves the promoted scan
// at the cycle's own, earlier finish time. status reports the recovered
// scan as the job's last scan, as the Jobs list does, not the failure it
// superseded.
func TestStatusReportsARecoveredCycleAsTheLastScan(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := s.Tenant(store.DefaultTenantScope())
	job := config.NormalizeJob(config.Job{
		Name: "recovered", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced",
	})
	record, err := ts.CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	finished := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	for _, scan := range []model.Scan{
		{ID: "fallback", Status: "failed", Error: model.ScanFinalizationFailureMessage, FinishedAt: finished.Add(time.Second)},
		{ID: "recovered", Status: "success", FinishedAt: finished},
	} {
		scan.JobID, scan.JobRevision, scan.Job, scan.StartedAt = record.ID, record.Revision, job.Name, finished.Add(-time.Minute)
		scan.CycleID, scan.CycleStatus, scan.Resumable, scan.ConfigHash = "cycle", "completed", true, job.SecurityHash()
		if err := s.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	stdout, _, err := captureCLIOutput(t, func() error {
		return status(ctx, ts, store.TenantStateActive, &config.Config{}, "", "json")
	})
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name             string `json:"name"`
		LastScanID       string `json:"last_scan_id"`
		LastScanStatus   string `json:"last_scan_status"`
		LastScanFinished string `json:"last_scan_finished"`
	}
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("status output %q: %v", stdout, err)
	}
	if len(rows) != 1 || rows[0].Name != "recovered" || rows[0].LastScanID != "recovered" || rows[0].LastScanStatus != "success" || rows[0].LastScanFinished != finished.Format(time.RFC3339) {
		t.Fatalf("status rows = %+v; want the recovered scan as the last scan, with the cycle's finish time", rows)
	}
}

// status reads the latest attempts of all managed jobs in one query, and a
// failure of that query fails the command instead of printing jobs without
// their last scan.
func TestStatusReportsAnUnreadableScanHistory(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := s.Tenant(store.DefaultTenantScope())
	job := config.NormalizeJob(config.Job{
		Name: "unreadable", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced",
	})
	if _, err := ts.CreateJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `ALTER TABLE scans RENAME TO scans_unreadable`); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := captureCLIOutput(t, func() error {
		return status(ctx, ts, store.TenantStateActive, &config.Config{}, "", "json")
	})
	if err == nil || !strings.Contains(err.Error(), "scans") {
		t.Fatalf("status error = %v, output %q; want the scan history query error", err, stdout)
	}
}

func TestRunStatusHistoryAndBaselineForManagedJob(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	database := storetest.FreshPath(t)
	dir := filepath.Dir(database)
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	job := config.NormalizeJob(config.Job{
		Name: "managed", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced",
	})
	record, err := s.Tenant(store.DefaultTenantScope()).CreateJob(ctx, job)
	if err != nil {
		s.Close()
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scan := model.Scan{ID: "managed-scan", JobID: record.ID, JobRevision: record.Revision, Job: job.Name, StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: job.SecurityHash(), Snapshot: model.Snapshot{Units: []model.Unit{{Target: "127.0.0.1", Protocol: "tcp", Ports: []model.PortState{{Port: 1, State: "open"}}}}}}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.yaml")
	contents := "database: " + database + "\ntimezone: Europe/Amsterdam\njobs:\n  - name: legacy\n    schedule: \"0 * * * *\"\n    timezone: UTC\n    targets: [127.0.0.2]\n    tcp:\n      ports: \"1\"\n      mode: connect\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"status", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("managed status: %v", err)
	}
	if err := run([]string{"status", "--config", configPath, "--job", "managed"}); err != nil {
		t.Fatalf("filtered managed status: %v", err)
	}
	if err := run([]string{"history", "--config", configPath, "--job", "managed", "--limit", "2"}); err != nil {
		t.Fatalf("managed history: %v", err)
	}
	if err := run([]string{"baseline", "reset", "--config", configPath, "--job", "managed"}); err != nil {
		t.Fatalf("baseline reset: %v", err)
	}
	if err := run([]string{"baseline", "approve", "--config", configPath, "--job", "managed", "--scan-id", scan.ID}); err != nil {
		t.Fatalf("baseline approval: %v", err)
	}
	s, err = store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var audits int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_audit WHERE action IN ('baseline.reset','baseline.approved') AND actor_username='host-cli'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 2 {
		t.Fatalf("CLI baseline audit rows = %d, want two", audits)
	}
}

func TestRunBackupVerifyAndBaselineExport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	outputDir := filepath.Join(dir, "backups")
	if err := os.Mkdir(outputDir, 0o750); err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(outputDir, "edgewatch.db")
	if err := run([]string{"backup", "--config", configPath, "--out", backupPath, "--output", "json"}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if info, err := os.Stat(backupPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file = %v, %v", info, err)
	}
	exportPath := filepath.Join(outputDir, "baseline.json")
	if err := run([]string{"baseline", "export", "--config", configPath, "--out", exportPath, "--output", "json"}); err != nil {
		t.Fatalf("baseline export: %v", err)
	}
	if err := run([]string{"notify", "test", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("notification test: %v", err)
	}
	contents, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	var exported map[string]any
	if err := json.Unmarshal(contents, &exported); err != nil {
		t.Fatalf("decode baseline export: %v", err)
	}
	if exported["format_version"] != float64(store.BaselineExportVersion) {
		t.Fatalf("baseline export = %#v", exported)
	}
	s, err = store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.DB.QueryContext(context.Background(), `SELECT action,actor_username,detail FROM security_audit WHERE action IN ('database.verify','database.backup','baseline.export','notifications.test') ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var auditRows int
	for rows.Next() {
		var action, actor, detail string
		if err := rows.Scan(&action, &actor, &detail); err != nil {
			t.Fatal(err)
		}
		auditRows++
		if actor != "host-cli" || strings.Contains(detail, dir) || strings.Contains(detail, "generic://") {
			t.Fatalf("unsafe CLI audit row: action=%q actor=%q detail=%q", action, actor, detail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if auditRows != 2 {
		t.Fatalf("CLI audit rows = %d, want only mutating operations", auditRows)
	}
}

type cliFileSnapshot struct {
	exists  bool
	data    []byte
	mode    os.FileMode
	modTime time.Time
}

func snapshotCLIFile(t *testing.T, path string) cliFileSnapshot {
	t.Helper()
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return cliFileSnapshot{}
	}
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return cliFileSnapshot{exists: true, data: data, mode: info.Mode(), modTime: info.ModTime()}
}

func assertCLIFileUnchanged(t *testing.T, path string, before cliFileSnapshot) {
	t.Helper()
	after := snapshotCLIFile(t, path)
	if before.exists != after.exists || !bytes.Equal(before.data, after.data) || before.mode != after.mode || !before.modTime.Equal(after.modTime) {
		t.Fatalf("read-only command changed %s (exists %t -> %t, bytes %d -> %d, mode %v -> %v, modified %v -> %v)", path, before.exists, after.exists, len(before.data), len(after.data), before.mode, after.mode, before.modTime, after.modTime)
	}
}

func TestReadOnlyCommandsDoNotModifySQLiteArtifacts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().AcquireDaemonLease(context.Background(), "read-only-test"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// A live-safe read-only SQLite connection may initialize the WAL shared
	// memory pair even though it never writes application data. The main
	// database bytes and startup state must remain unchanged; companion files
	// are SQLite coordination artifacts rather than daemon state.
	paths := []string{database}
	before := make(map[string]cliFileSnapshot, len(paths))
	for _, path := range paths {
		before[path] = snapshotCLIFile(t, path)
	}

	if err := run([]string{"health", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("health: %v", err)
	}
	if err := run([]string{"status", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if err := run([]string{"history", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("history: %v", err)
	}
	if err := run([]string{"verify", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	exportPath := filepath.Join(dir, "baseline.json")
	if err := run([]string{"baseline", "export", "--config", configPath, "--out", exportPath, "--output", "json"}); err != nil {
		t.Fatalf("baseline export: %v", err)
	}
	for _, path := range paths {
		assertCLIFileUnchanged(t, path, before[path])
	}

	reader, err := store.OpenReadOnlyExisting(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var audits int
	if err := reader.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM security_audit WHERE actor_username='host-cli'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 0 {
		t.Fatalf("read-only commands wrote %d host-cli audit rows", audits)
	}
}

func TestHealthCommandNamesMissingDaemonHeartbeat(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", configPath, "--output", "json"})
	})
	if err == nil || !strings.Contains(err.Error(), "no daemon heartbeat recorded; the daemon is not running") {
		t.Fatalf("health error = %v, want a named missing-daemon-heartbeat error", err)
	}
	var document struct {
		Status         string `json:"status"`
		Error          string `json:"error"`
		ScannerSandbox struct {
			Mode  string `json:"mode"`
			State string `json:"state"`
		} `json:"scanner_sandbox"`
	}
	if decodeErr := json.Unmarshal([]byte(stdout), &document); decodeErr != nil {
		t.Fatalf("unhealthy health output is not one JSON document: %v\n%s", decodeErr, stdout)
	}
	if document.Status != "unhealthy" || document.Error != err.Error() {
		t.Fatalf("unhealthy health document = %+v, want status unhealthy and the error %q", document, err)
	}
	// A test binary is never confined, so the sandbox is reported unavailable.
	if document.ScannerSandbox.Mode != "auto" || document.ScannerSandbox.State != "unavailable" {
		t.Fatalf("health scanner sandbox = %+v, want auto and unavailable", document.ScannerSandbox)
	}

	stdout, _, err = captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", configPath})
	})
	if err == nil {
		t.Fatal("unhealthy text health unexpectedly succeeded")
	}
	if stdout != "" {
		t.Fatalf("unhealthy text health printed %q on stdout, want only the stderr reason", stdout)
	}

	belowFloorDB := storetest.FreshPath(t)
	setSQLiteUserVersion(t, belowFloorDB, belowFloorSchemaVersion)
	belowFloorBytes, err := os.ReadFile(belowFloorDB)
	if err != nil {
		t.Fatal(err)
	}
	invalidConfigPath := filepath.Join(dir, "invalid-config.yaml")
	if err := os.WriteFile(invalidConfigPath, []byte("definitely_unknown: value\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		configPath  string
		wantMessage string
		wantJSONErr string
		database    string
		wantFloor   bool
	}{
		{name: "missing configuration", configPath: filepath.Join(dir, "absent-config.yaml"), wantJSONErr: "configuration could not be loaded"},
		{name: "invalid configuration", configPath: invalidConfigPath, wantJSONErr: "configuration could not be loaded"},
		{name: "missing database", configPath: writeHealthConfig(t, dir, "missing", filepath.Join(dir, "missing.db")), wantMessage: "database", database: filepath.Join(dir, "missing.db")},
		{name: "below upgrade floor", configPath: writeHealthConfig(t, dir, "below-floor", belowFloorDB), wantMessage: "older than schema", database: belowFloorDB, wantFloor: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, err := captureHealthJSONFailure(t, tc.configPath, tc.wantJSONErr)
			if tc.wantMessage != "" && !strings.Contains(err.Error(), tc.wantMessage) {
				t.Fatalf("health error = %v, want it to contain %q", err, tc.wantMessage)
			}
			if exitStatus(err) == 0 {
				t.Fatalf("health error %v maps to success", err)
			}
			if tc.wantFloor && !errors.Is(err, store.ErrSchemaBelowUpgradeFloor) {
				t.Fatalf("health error %v does not wrap ErrSchemaBelowUpgradeFloor", err)
			}
			if tc.database != "" {
				if _, statErr := os.Stat(tc.database); tc.name == "missing database" && !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("missing database was created (stat error %v)", statErr)
				}
			}
			if tc.wantFloor {
				var full unhealthyStatus
				decodeHealthDocument(t, stdout, &full)
				if full.Status != "unhealthy" || full.Error != err.Error() {
					t.Fatalf("below-floor health report = status %q, error %q", full.Status, full.Error)
				}
				after, readErr := os.ReadFile(tc.database)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if !bytes.Equal(after, belowFloorBytes) {
					t.Fatal("health refusal changed the below-floor database")
				}
			}
			if stdout == "" {
				t.Fatal("health --output json returned no document")
			}
		})
	}
	belowFloorConfig := writeHealthConfig(t, dir, "below-floor-text", belowFloorDB)
	belowFloorText, _, belowFloorErr := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", belowFloorConfig})
	})
	if belowFloorErr == nil || belowFloorText != "" {
		t.Fatalf("below-floor text health = (%q, %v), want nonzero exit and no health document", belowFloorText, belowFloorErr)
	}

	newerDB := storetest.FreshPath(t)
	newerVersion := sqliteUserVersion(t, newerDB) + 1
	setSQLiteUserVersion(t, newerDB, newerVersion)
	newerConfig := writeHealthConfig(t, dir, "newer-schema", newerDB)
	newerJSON, newerErr := captureHealthJSONFailure(t, newerConfig, "no daemon heartbeat recorded; the daemon is not running")
	if strings.Contains(newerErr.Error(), "newer than supported") || strings.Contains(newerErr.Error(), "newer than schema") {
		t.Fatalf("health refused newer schema %d instead of reporting daemon state: %v", newerVersion, newerErr)
	}
	var newerUnhealthy unhealthyStatus
	decodeHealthDocument(t, newerJSON, &newerUnhealthy)
	if newerUnhealthy.Status != "unhealthy" || newerUnhealthy.Error != newerErr.Error() {
		t.Fatalf("newer-schema health report = status %q, error %q; want full unhealthy daemon-state report", newerUnhealthy.Status, newerUnhealthy.Error)
	}

	newerLeasedDB := storetest.FreshPath(t)
	owner, err := store.Open(newerLeasedDB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.System().AcquireDaemonLease(context.Background(), "newer-schema-health-test"); err != nil {
		owner.Close()
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	newerLeasedVersion := sqliteUserVersion(t, newerLeasedDB) + 1
	setSQLiteUserVersion(t, newerLeasedDB, newerLeasedVersion)
	newerLeasedConfig := writeHealthConfig(t, dir, "newer-schema-leased", newerLeasedDB)
	newerHealthyJSON, _, err := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", newerLeasedConfig, "--output", "json"})
	})
	if err != nil {
		t.Fatalf("health refused newer schema %d with a fresh lease: %v", newerLeasedVersion, err)
	}
	var newerHealthy healthReport
	decodeHealthDocument(t, newerHealthyJSON, &newerHealthy)
	if newerHealthy.Status != "ready" {
		t.Fatalf("newer-schema health with a fresh lease = %q, want ready", newerHealthy.Status)
	}
}

func decodeHealthDocument(t *testing.T, raw string, result any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		t.Fatalf("health output is not the documented full JSON shape: %v\n%s", err, raw)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		t.Fatalf("health output contains more than one JSON document (trailing error %v)", err)
	}
}

func writeHealthConfig(t *testing.T, dir, name, database string) string {
	t.Helper()
	path := filepath.Join(dir, name+"-config.yaml")
	if err := os.WriteFile(path, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func captureHealthJSONFailure(t *testing.T, configPath, wantJSONError string) (string, error) {
	t.Helper()
	stdout, _, err := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", configPath, "--output", "json"})
	})
	if err == nil {
		t.Fatal("health unexpectedly succeeded")
	}
	var document healthCommandFailure
	if decodeErr := json.Unmarshal([]byte(stdout), &document); decodeErr != nil {
		t.Fatalf("health failure output is not exactly one JSON document: %v\n%s", decodeErr, stdout)
	}
	if wantJSONError == "" {
		wantJSONError = err.Error()
	}
	if document.Status != "unhealthy" || document.Error != wantJSONError {
		t.Fatalf("health failure document = %+v, want status unhealthy and error %q", document, wantJSONError)
	}
	return stdout, err
}

func TestHealthJSONConfigFailureDoesNotEchoMalformedSecret(t *testing.T) {
	const secret = "s3cret"
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	contents := "database: /tmp/edgewatch-health.db\nnotifications:\n  urls: " + secret + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, err := captureHealthJSONFailure(t, configPath, "configuration could not be loaded")
	cause := errors.Unwrap(err)
	if cause == nil || !strings.Contains(cause.Error(), secret) {
		t.Fatalf("test fixture did not produce a decoder error containing the sentinel: %v", err)
	}
	if strings.Contains(stdout, secret) || strings.Contains(err.Error(), secret) {
		t.Fatalf("health CLI exposed a malformed configuration scalar: output=%q error=%v", stdout, err)
	}
}

func TestRunVerifyPreservesResultWhenAuditStoreIsReadOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// URI mode=ro keeps both the diagnostic store and its audit connection
	// read-only. Verify must still return its healthy result when the audit
	// insert cannot be committed.
	if err := os.WriteFile(configPath, []byte("database: file:"+database+"?mode=ro\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"verify", "--config", configPath, "--output", "json"}); err != nil {
		t.Fatalf("read-only verify: %v", err)
	}
}

// After an upgrade over a business unit that an earlier release deleted,
// edgewatch health reports the pending cleanup after it with its phase and
// progress, and edgewatch verify lists its checkpoint; neither fails.
func TestHealthAndVerifyReportThePendingCleanupAfterDeletedUnits(t *testing.T) {
	ctx := context.Background()
	database := storetest.FreshPath(t)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, statement := range []string{
		`INSERT INTO tenants(id,name,slug,state,purge_phase,created_at,updated_at) VALUES('earlier','Earlier','earlier','deleted','complete',?1,?1)`,
		`PRAGMA user_version=54`,
	} {
		if _, err := s.DB.ExecContext(ctx, statement, stamp); err != nil {
			s.Close()
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().AcquireDaemonLease(ctx, "running-daemon"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	healthOut, _, err := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", configPath, "--output", "json"})
	})
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	var health store.HealthStatus
	if err := json.Unmarshal([]byte(healthOut), &health); err != nil {
		t.Fatalf("health output %q: %v", healthOut, err)
	}
	if health.Status != "ready" || health.Maintenance == nil || health.Maintenance.Phase != "legacy-tenant-purge" || health.Maintenance.Progress != 0 || health.Maintenance.Total != 5 {
		t.Fatalf("health with the cleanup pending = %s", healthOut)
	}
	verifyOut, _, err := captureCLIOutput(t, func() error {
		return run([]string{"verify", "--config", configPath, "--output", "json"})
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var verification store.DatabaseVerification
	if err := json.Unmarshal([]byte(verifyOut), &verification); err != nil {
		t.Fatalf("verify output %q: %v", verifyOut, err)
	}
	listed := false
	for _, progress := range verification.FTSBackfill {
		listed = listed || (progress.TableName == "legacy_tenant_purge_maintenance" && !progress.Complete)
	}
	if !listed {
		t.Fatalf("verify with the cleanup pending = %s", verifyOut)
	}
}

func TestRunRestoreDryRunAndReplacement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	source := filepath.Join(dir, "source.db")
	createCLIStoreFixture(t, source, "source")
	createCLIStoreFixture(t, database, "destination")
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"restore", "--config", configPath, "--from", source, "--dry-run", "--output", "json"}); err != nil {
		t.Fatalf("restore dry-run: %v", err)
	}
	if err := os.WriteFile(database+"-wal", []byte("stale WAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"restore", "--config", configPath, "--from", source, "--output", "json"}); !errors.Is(err, store.ErrRestoreSidecars) {
		t.Fatalf("restore with stale sidecar error = %v, want ErrRestoreSidecars", err)
	}
	if err := os.Remove(database + "-wal"); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"restore", "--config", configPath, "--from", source, "--output", "json"}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	s, err := store.OpenReadOnlyExisting(database)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var value string
	if err := s.DB.QueryRowContext(context.Background(), `SELECT value FROM cli_restore_fixture`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "source" {
		t.Fatalf("restored CLI value = %q, want source", value)
	}
}

func createCLIStoreFixture(t *testing.T, path, value string) {
	t.Helper()
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`CREATE TABLE cli_restore_fixture (value TEXT NOT NULL); INSERT INTO cli_restore_fixture(value) VALUES (?)`, value); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAdminActionRequiresExplicitSetupTokenConfirmation(t *testing.T) {
	t.Parallel()
	err := adminActionForUser(context.Background(), "setup-token", nil, "", "admin", false)
	if err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("setup-token confirmation error = %v", err)
	}
	if err := adminActionForUser(context.Background(), "reissue-setup-token", nil, "", "admin", false); err == nil {
		t.Fatal("reissue setup token without force unexpectedly succeeded")
	}
}

func TestCommandHelpListsOnlyTheCommandOptions(t *testing.T) {
	stdout, _, err := captureCLIOutput(t, func() error {
		return run([]string{"history", "--help"})
	})
	if err != nil {
		t.Fatalf("history --help: %v", err)
	}
	for _, want := range []string{"Usage: edgewatch history [options]", "--limit\thistory limit (default 50)", "--tenant", "--config"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("history --help output lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "--password-file") {
		t.Fatalf("history --help lists another command's option:\n%s", stdout)
	}

	stdout, _, err = captureCLIOutput(t, func() error { return run([]string{"--help"}) })
	if err != nil || !strings.Contains(stdout, "reissue-setup-token") {
		t.Fatalf("--help = %v, output %q; want the full command list on stdout", err, stdout)
	}
}

// The notification child exits with the status of the class of a failed
// send, so the daemon learns the class without reading provider text. Every
// other failure exits with 1.
func TestExitStatusReportsTheNotificationChildFailureClass(t *testing.T) {
	t.Parallel()
	const childEnv = "EDGEWATCH_NOTIFY_SEND_TEST_CHILD"
	if os.Getenv(childEnv) != "" {
		// The child owns the default HTTP client of its process.
		os.Exit(exitStatus(run([]string{"notify-send"})))
	}
	err := run([]string{"notify-send"})
	if err == nil || exitStatus(err) != 1 {
		t.Fatalf("a malformed child request exits with %d: %v", exitStatus(err), err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestExitStatusReportsTheNotificationChildFailureClass$")
	child.Env = append(os.Environ(), childEnv+"=1")
	child.Stdin = strings.NewReader(`{"url":"generic://127.0.0.1:1/hook?disabletls=yes","message":"test"}`)
	var exited *exec.ExitError
	if err := child.Run(); !errors.As(err, &exited) || exited.ExitCode() != 11 {
		t.Fatalf("a child whose connection was refused = %v, want exit status 11", err)
	}
	if exitStatus(errors.New("any other failure")) != 1 {
		t.Fatal("an ordinary failure does not exit with 1")
	}
}

// health names the jobs whose targets expand beyond scanner.max_job_hosts.
func TestHealthCommandNamesJobsBeyondTheHostCeiling(t *testing.T) {
	dir := t.TempDir()
	database := filepath.Join(dir, "edgewatch.db")
	configPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(configPath, []byte("database: "+database+"\nscanner:\n  max_job_hosts: 1024\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	job := managedCLIJob("wide")
	job.Targets, job.MaxExpandedHosts = []string{"10.0.0.0/20"}, 1_000_000
	if _, err := s.Tenant(store.DefaultTenantScope()).CreateJob(context.Background(), job); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	stdout, _, _ := captureCLIOutput(t, func() error {
		return run([]string{"health", "--config", configPath, "--output", "json"})
	})
	var document struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(stdout), &document); err != nil {
		t.Fatalf("health output %q: %v", stdout, err)
	}
	if !strings.Contains(strings.Join(document.Warnings, "\n"), "expand to more than scanner.max_job_hosts=1024 hosts") {
		t.Fatalf("health warnings = %q", document.Warnings)
	}
}
