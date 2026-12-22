package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

func monitoringTestJob() store.JobRecord {
	return store.JobRecord{
		ID:      "monitoring-job",
		Enabled: true,
		Job: config.Job{
			Name:     "monitoring-job",
			Schedule: "30 2 * * *",
			Timezone: "Europe/Amsterdam",
		},
	}
}

func monitoringAttempt(status string) *store.JobScanStatusSummary {
	stamp := time.Date(2026, 10, 11, 8, 30, 0, 0, time.UTC)
	return &store.JobScanStatusSummary{ID: "scan-summary-id", Status: status, StartedAt: stamp, FinishedAt: stamp.Add(time.Minute)}
}

func monitoringView(record store.JobRecord, attempt *store.JobScanStatusSummary, historyAvailable bool, appActivity string, appActivityAvailable bool, cycleStatus string, cycleAvailable bool) jobMonitoringSummaryView {
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	var cycle *store.ScanCycleSummary
	if cycleAvailable && cycleStatus != "" {
		cycle = &store.ScanCycleSummary{ID: "cycle-id", Status: cycleStatus, TotalUnits: 2, ExpiresAt: time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC)}
	}
	return jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, historyAvailable, appActivity, appActivityAvailable, cycle, cycleAvailable, now.Add(-time.Hour), false, now)
}

func TestJobMonitoringSummaryStatusPrecedenceAndAvailability(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	failed := monitoringAttempt("failed")
	tests := []struct {
		name             string
		record           store.JobRecord
		attempt          *store.JobScanStatusSummary
		historyAvailable bool
		appActivity      string
		appAvailable     bool
		cycleStatus      string
		cycleAvailable   bool
		availability     string
		activity         *string
		scheduleState    string
		attention        string
	}{
		{name: "no scans yet", record: record, historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "none"},
		{name: "history query unavailable", record: record, historyAvailable: false, appAvailable: true, cycleAvailable: true, availability: "unavailable", activity: stringPointer("none"), scheduleState: "scheduled", attention: "none"},
		{name: "failed attempt", record: record, attempt: failed, historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "failed"},
		{name: "queued work supersedes failed attempt", record: record, attempt: failed, historyAvailable: true, appActivity: "queued", appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("queued"), scheduleState: "scheduled", attention: "none"},
		{name: "running work supersedes failed attempt", record: record, attempt: failed, historyAvailable: true, appActivity: "running", appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("running"), scheduleState: "scheduled", attention: "none"},
		{name: "paused resumable cycle retains failure without progress", record: record, attempt: failed, historyAvailable: true, appAvailable: true, cycleStatus: "paused", cycleAvailable: true, availability: "available", activity: stringPointer("resumable"), scheduleState: "scheduled", attention: "failed"},
		{name: "stalled cycle remains actionable", record: record, attempt: failed, historyAvailable: true, appAvailable: true, cycleStatus: "stalled", cycleAvailable: true, availability: "available", activity: stringPointer("stalled"), scheduleState: "scheduled", attention: "stalled_cycle"},
		{name: "queued manual retry preserves stalled attention", record: record, attempt: failed, historyAvailable: true, appActivity: "queued", appAvailable: true, cycleStatus: "stalled", cycleAvailable: true, availability: "available", activity: stringPointer("queued"), scheduleState: "scheduled", attention: "stalled_cycle"},
		{name: "running manual retry preserves stalled attention", record: record, attempt: failed, historyAvailable: true, appActivity: "running", appAvailable: true, cycleStatus: "stalled", cycleAvailable: true, availability: "available", activity: stringPointer("running"), scheduleState: "scheduled", attention: "stalled_cycle"},
		{name: "cycle lookup failure preserves known failure", record: record, attempt: failed, historyAvailable: true, appAvailable: true, cycleAvailable: false, availability: "unavailable", activity: nil, scheduleState: "scheduled", attention: "failed"},
		{name: "cycle lookup failure keeps known queued state", record: record, attempt: failed, historyAvailable: true, appActivity: "queued", appAvailable: true, cycleAvailable: false, availability: "unavailable", activity: stringPointer("queued"), scheduleState: "scheduled", attention: "none"},
		{name: "activity lookup failure preserves known failure", record: record, attempt: failed, historyAvailable: true, appAvailable: false, cycleAvailable: false, availability: "unavailable", activity: nil, scheduleState: "scheduled", attention: "failed"},
		{name: "timed out is failure", record: record, attempt: monitoringAttempt("timed_out"), historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "failed"},
		{name: "incomplete attempt", record: record, attempt: monitoringAttempt("incomplete"), historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "incomplete"},
		{name: "canceled attempt is neutral", record: record, attempt: monitoringAttempt("canceled"), historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "none"},
		{name: "later success clears earlier failure", record: record, attempt: monitoringAttempt("success"), historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "scheduled", attention: "none"},
		{name: "manual schedule keeps failure", record: manualMonitoringRecord(record), attempt: failed, historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "manual", attention: "failed"},
		{name: "paused schedule keeps failure", record: pausedMonitoringRecord(record), attempt: failed, historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "paused", attention: "failed"},
		{name: "archived schedule keeps failure", record: archivedMonitoringRecord(record), attempt: failed, historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "archived", attention: "failed"},
		{name: "invalid schedule is distinguishable", record: invalidScheduleMonitoringRecord(record), historyAvailable: true, appAvailable: true, cycleAvailable: true, availability: "available", activity: stringPointer("none"), scheduleState: "unavailable", attention: "none"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			view := monitoringView(test.record, test.attempt, test.historyAvailable, test.appActivity, test.appAvailable, test.cycleStatus, test.cycleAvailable)
			if view.Availability != test.availability || view.Activity == nil && test.activity != nil || view.Activity != nil && (test.activity == nil || *view.Activity != *test.activity) || view.ScheduleState != test.scheduleState || view.AttentionReason != test.attention {
				t.Fatalf("monitoring summary = %+v; want availability=%q activity=%v schedule=%q attention=%q", view, test.availability, test.activity, test.scheduleState, test.attention)
			}
			if test.scheduleState != "scheduled" && view.NextRunAt != nil {
				t.Fatalf("unscheduled job next run = %s", view.NextRunAt)
			}
			if test.name == "no scans yet" && !view.HistoryAvailable || test.name == "history query unavailable" && view.HistoryAvailable {
				t.Fatalf("history availability = %v for %s", view.HistoryAvailable, test.name)
			}
			if test.name == "no scans yet" && (view.LatestAttempt != nil || view.LatestSuccessfulScan != nil) {
				t.Fatalf("no-scan job has scan history: %+v", view)
			}
		})
	}
}

func TestJobMonitoringReportsProgressingResumableCycleWithoutFailureAttention(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	attempt := monitoringAttempt("timed_out")
	attempt.Resumable = true
	attempt.CycleID = "cycle-id"
	attempt.CycleStatus = "paused"
	attempt.ConfigHash = record.Job.SecurityHash()
	cycle := &store.ScanCycleSummary{
		ID: "cycle-id", Status: "paused", CompletedUnits: 1, TotalUnits: 2,
		UpdatedAt:      time.Date(2026, 10, 11, 7, 59, 0, 0, time.UTC),
		LastProgressAt: time.Date(2026, 10, 11, 7, 59, 0, 0, time.UTC),
		ExpiresAt:      time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC),
	}
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	reference := now.Add(-time.Hour)
	view := jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, true, "", true, cycle, true, reference, false, now)
	if view.Activity == nil || *view.Activity != "in_progress" || !view.CycleInProgress || view.CycleCompletedUnits != 1 || view.CycleTotalUnits != 2 || view.AttentionReason != "none" {
		t.Fatalf("monitoring summary = %+v; want visible progress without failure attention", view)
	}
	view = jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, true, "", false, cycle, true, reference, false, now)
	if view.Activity == nil || *view.Activity != "in_progress" || view.Availability != "unavailable" || view.AttentionReason != "none" {
		t.Fatalf("monitoring summary without live activity = %+v; want durable progress without failure attention", view)
	}

	cycle.CompletedUnits = 0
	view = jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, true, "", true, cycle, true, reference, false, now)
	if view.CycleInProgress || view.AttentionReason != "failed" {
		t.Fatalf("no-progress resumable cycle summary = %+v; want failure attention", view)
	}
	cycle.CompletedUnits = 1
	cycle.NoProgressAttempts = 1
	cycle.UpdatedAt = now
	cycle.LastProgressAt = now.Add(-72 * time.Hour)
	view = jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, true, "", true, cycle, true, reference, false, now)
	if view.CycleInProgress || view.AttentionReason != "failed" {
		t.Fatalf("no-progress pause after a stale checkpoint = %+v; want failure attention", view)
	}
}

func TestJobMonitoringDoesNotReportProgressForPausedCycleFromOldScope(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	record.Job.Targets = []string{"192.0.2.0/24"}
	oldScopeHash := record.Job.SecurityHash()
	record.Job.Targets = append(record.Job.Targets, "198.51.100.0/24")
	if record.Job.SecurityHash() == oldScopeHash {
		t.Fatal("test setup did not change the job security scope")
	}

	attempt := monitoringAttempt("timed_out")
	attempt.ConfigHash = oldScopeHash
	attempt.Resumable = true
	attempt.CycleID = "cycle-id"
	attempt.CycleStatus = "paused"
	cycle := &store.ScanCycleSummary{
		ID: "cycle-id", Status: "paused", CompletedUnits: 1, TotalUnits: 2,
		UpdatedAt:      time.Date(2026, 10, 11, 7, 59, 0, 0, time.UTC),
		LastProgressAt: time.Date(2026, 10, 11, 7, 59, 0, 0, time.UTC),
		ExpiresAt:      time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC),
	}
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	view := jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: attempt}, store.RuntimeStateSummary{}, true, "", true, cycle, true, now.Add(-time.Hour), false, now)
	if view.CycleInProgress || view.CycleCompletedUnits != 0 || view.CycleTotalUnits != 0 {
		t.Fatalf("stale-scope cycle progress = %+v; want no resumable progress", view)
	}
	if view.Activity == nil || *view.Activity != "none" || view.AttentionReason != "failed" {
		t.Fatalf("stale-scope cycle summary = %+v; want no resumable activity and failure attention", view)
	}
}

func TestJobMonitoringScheduledBudgetSkipPrecedence(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	failed := store.JobExecutionSummary{LatestAttempt: monitoringAttempt("failed")}
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name           string
		activity       string
		activityLoaded bool
		cycle          string
		cycleLoaded    bool
		want           string
	}{
		{name: "saved budget skip remains visible over an older failure", activity: "none", activityLoaded: true, cycleLoaded: true, want: "probe_budget_skipped"},
		{name: "active queued work suppresses older budget skip", activity: "queued", activityLoaded: true, cycleLoaded: true, want: "none"},
		{name: "active running work suppresses older budget skip", activity: "running", activityLoaded: true, cycleLoaded: true, want: "none"},
		{name: "stalled cycle has higher precedence", activity: "none", activityLoaded: true, cycle: "stalled", cycleLoaded: true, want: "stalled_cycle"},
		{name: "known budget skip survives unavailable activity", want: "probe_budget_skipped"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cycle *store.ScanCycleSummary
			if test.cycleLoaded && test.cycle != "" {
				cycle = &store.ScanCycleSummary{ID: "cycle-id", Status: test.cycle}
			}
			view := jobMonitoringSummary(record, failed, store.RuntimeStateSummary{BudgetSkipAlertKey: "scope-hash|65536"}, true, test.activity, test.activityLoaded, cycle, test.cycleLoaded, now.Add(-time.Hour), false, now)
			if view.AttentionReason != test.want {
				t.Fatalf("attention reason = %q, want %q", view.AttentionReason, test.want)
			}
		})
	}
}

// A first baseline that does not converge needs attention when nothing more
// recent or more direct does, also while the next scan waits or runs.
func TestJobMonitoringUnconvergedBaselinePrecedence(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	record.Job.Baseline.Samples = 2
	unconverged := store.RuntimeStateSummary{CandidateCount: 1, CandidateAttempts: 6}
	now := time.Date(2026, 10, 11, 8, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		runtime  store.RuntimeStateSummary
		attempt  string
		activity string
		cycle    string
		want     string
	}{
		{name: "unconverged baseline needs attention after a successful scan", runtime: unconverged, attempt: "success", activity: "none", want: "baseline_not_converged"},
		{name: "a canceled scan keeps it", runtime: unconverged, attempt: "canceled", activity: "none", want: "baseline_not_converged"},
		{name: "queued work does not supersede it", runtime: unconverged, attempt: "success", activity: "queued", want: "baseline_not_converged"},
		{name: "running work does not supersede it", runtime: unconverged, attempt: "success", activity: "running", want: "baseline_not_converged"},
		{name: "a failed latest scan comes first", runtime: unconverged, attempt: "failed", activity: "none", want: "failed"},
		{name: "an incomplete latest scan comes first", runtime: unconverged, attempt: "incomplete", activity: "none", want: "incomplete"},
		{name: "a budget skip comes first", runtime: store.RuntimeStateSummary{CandidateCount: 1, CandidateAttempts: 6, BudgetSkipAlertKey: "scope-hash|65536"}, attempt: "success", activity: "none", want: "probe_budget_skipped"},
		{name: "a stalled cycle comes first", runtime: unconverged, attempt: "success", activity: "none", cycle: "stalled", want: "stalled_cycle"},
		{name: "learning below the limit is normal", runtime: store.RuntimeStateSummary{CandidateCount: 1, CandidateAttempts: 5}, attempt: "success", activity: "none", want: "none"},
		{name: "enough matching scans after lowering the samples are normal", runtime: store.RuntimeStateSummary{CandidateCount: 6, CandidateAttempts: 6}, attempt: "success", activity: "none", want: "none"},
		{name: "incomplete coverage is the reason instead", runtime: store.RuntimeStateSummary{CandidateCount: 1, CandidateAttempts: 6, IncompleteCandidateAttempts: 3}, attempt: "canceled", activity: "none", want: "none"},
		{name: "an active baseline that relearns its scope is not affected", runtime: store.RuntimeStateSummary{HasBaseline: true, CandidateCount: 1, CandidateAttempts: 6}, attempt: "success", activity: "none", want: "none"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var cycle *store.ScanCycleSummary
			if test.cycle != "" {
				cycle = &store.ScanCycleSummary{ID: "cycle-id", Status: test.cycle}
			}
			view := jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: monitoringAttempt(test.attempt)}, test.runtime, true, test.activity, true, cycle, true, now.Add(-time.Hour), false, now)
			if view.AttentionReason != test.want {
				t.Fatalf("attention reason = %q, want %q", view.AttentionReason, test.want)
			}
		})
	}
}

func TestJobMonitoringSummaryNextRunUsesCronTimezoneDSTSemantics(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		schedule string
		now      time.Time
		want     time.Time
	}{
		{name: "spring gap", schedule: "30 2 * * *", now: time.Date(2027, 3, 27, 12, 0, 0, 0, time.UTC), want: time.Date(2027, 3, 29, 0, 30, 0, 0, time.UTC)},
		{name: "fall repeated hour", schedule: "30 2 * * *", now: time.Date(2027, 10, 30, 12, 0, 0, 0, time.UTC), want: time.Date(2027, 10, 31, 0, 30, 0, 0, time.UTC)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			record := monitoringTestJob()
			record.Job.Schedule = test.schedule
			view := jobMonitoringSummary(record, store.JobExecutionSummary{}, store.RuntimeStateSummary{}, true, "", true, nil, true, test.now.Add(-time.Hour), false, test.now)
			if view.ScheduleState != "scheduled" || view.NextRunAt == nil || !view.NextRunAt.Equal(test.want) {
				t.Fatalf("next run = %+v, state %q; want %s", view.NextRunAt, view.ScheduleState, test.want)
			}
			parser := cronParserForCoverage()
			wantFromScheduler, err := parser.Parse("CRON_TZ=" + record.Job.Timezone + " " + test.schedule)
			if err != nil {
				t.Fatal(err)
			}
			if actual := wantFromScheduler.Next(test.now.UTC()); !view.NextRunAt.Equal(actual) {
				t.Fatalf("next run %s differs from scheduler semantics %s", view.NextRunAt, actual)
			}
		})
	}
}

func TestJobMonitoringSummaryScanIDsAndNullTimesRespectPermission(t *testing.T) {
	t.Parallel()
	record := monitoringTestJob()
	scan := &store.JobScanStatusSummary{ID: "scan-private-id", Status: "failed"}
	now := time.Now().UTC()
	view := jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: scan}, store.RuntimeStateSummary{}, true, "", true, nil, true, now.Add(-time.Hour), false, now)
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "scan-private-id") || !strings.Contains(string(encoded), `"started_at":null`) || !strings.Contains(string(encoded), `"finished_at":null`) {
		t.Fatalf("jobs.read monitoring data = %s; scan ID must be omitted and missing times explicit", encoded)
	}
	allowed := jobMonitoringSummary(record, store.JobExecutionSummary{LatestAttempt: scan}, store.RuntimeStateSummary{}, true, "", true, nil, true, now.Add(-time.Hour), true, now)
	if allowed.LatestAttempt == nil || allowed.LatestAttempt.ScanID != scan.ID {
		t.Fatalf("scans.read latest attempt = %+v", allowed.LatestAttempt)
	}
}

func TestJobListMonitoringFieldsArePermissionScopedAndDoNotExposeScanErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	record, err := defaultTenantStore(server).CreateJob(ctx, config.NormalizeJob(config.Job{
		Name: "monitoring-permission", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.10"},
		TCP: &config.Protocol{Ports: "443", Mode: "connect"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.BudgetSkipAlertKey = "private-budget-projection|65536"
		return nil, nil
	}); err != nil {
		t.Fatalf("save scheduled budget skip: %v", err)
	}
	stamp := time.Date(2026, 10, 11, 8, 30, 0, 0, time.UTC)
	if err := db.System().SaveScan(ctx, model.Scan{ID: "private-success-id", JobID: record.ID, Job: record.Job.Name, Status: "success", StartedAt: stamp.Add(-time.Minute), FinishedAt: stamp.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := db.System().SaveScan(ctx, model.Scan{ID: "private-scan-id", JobID: record.ID, Job: record.Job.Name, Status: "failed", Error: "private diagnostic text", StartedAt: stamp, FinishedAt: stamp}); err != nil {
		t.Fatal(err)
	}
	viewerUser, err := storetest.CreateUser(ctx, db, store.DefaultTenantScope(), store.User{Username: "monitoring-viewer", DisplayName: "Viewer", Role: store.RoleViewer, PasswordHash: "unused-hash", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	viewer := store.Session{UserID: viewerUser.ID, Username: viewerUser.Username, Role: store.RoleViewer, CSRFToken: "viewer-csrf"}
	admin.CSRFToken = "admin-csrf"
	createSession := func(session store.Session, raw string) {
		t.Helper()
		now := time.Now().UTC()
		if err := storetest.CreateSession(ctx, db, session.UserID, digest(raw), session.CSRFToken, now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	const viewerToken = "monitoring-viewer-token"
	const adminToken = "monitoring-admin-token"
	createSession(viewer, viewerToken)
	createSession(admin, adminToken)
	responseFor := func(session store.Session, token string) (map[string]any, string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/jobs?include_archived=true", nil)
		addTestSessionCookie(request, token)
		response := httptest.NewRecorder()
		server.api(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET /jobs = %d: %s", response.Code, response.Body.String())
		}
		var body struct {
			Jobs []map[string]any `json:"jobs"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Jobs) != 1 {
			t.Fatalf("GET /jobs payload = %s, %v", response.Body.String(), err)
		}
		return body.Jobs[0], response.Body.String()
	}
	viewerJob, viewerRaw := responseFor(viewer, viewerToken)
	viewerMonitoring := viewerJob["monitoring"].(map[string]any)
	viewerAttempt := viewerMonitoring["latest_attempt"].(map[string]any)
	viewerSuccess := viewerMonitoring["latest_successful_scan"].(map[string]any)
	if viewerAttempt["status"] != "failed" || viewerAttempt["scan_id"] != nil || viewerSuccess["status"] != "success" || viewerSuccess["scan_id"] != nil || viewerMonitoring["attention_reason"] != "probe_budget_skipped" || strings.Contains(viewerRaw, "private diagnostic text") || strings.Contains(viewerRaw, "private-scan-id") || strings.Contains(viewerRaw, "private-success-id") || strings.Contains(viewerRaw, "private-budget-projection") {
		t.Fatalf("jobs.read viewer response = %s", viewerRaw)
	}
	adminJob, adminRaw := responseFor(admin, adminToken)
	adminMonitoring := adminJob["monitoring"].(map[string]any)
	adminAttempt := adminMonitoring["latest_attempt"].(map[string]any)
	adminSuccess := adminMonitoring["latest_successful_scan"].(map[string]any)
	if adminAttempt["scan_id"] != "private-scan-id" || adminSuccess["scan_id"] != "private-success-id" || adminMonitoring["attention_reason"] != "probe_budget_skipped" || strings.Contains(adminRaw, "private-budget-projection") || !strings.Contains(adminRaw, "private-scan-id") || !strings.Contains(adminRaw, "private-success-id") {
		t.Fatalf("scans.read admin response = %s", adminRaw)
	}
}

// completingCycleScanner plans a two-unit resumable cycle and completes it
// in one attempt.
type completingCycleScanner struct{}

func (completingCycleScanner) Version(context.Context) string { return "completing-cycle" }
func (completingCycleScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	return model.Snapshot{}, errors.New("ordinary scan path is not expected")
}
func (completingCycleScanner) Plan(context.Context, config.Job) (scanner.WorkPlan, error) {
	target := []scanner.ResolvedTarget{{Name: "192.0.2.1", ConfiguredTarget: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}
	return scanner.WorkPlan{CreatedAt: time.Now().UTC(), Scopes: []model.Scope{{Target: "192.0.2.1", Protocol: "tcp", Ports: "1-2"}}, Units: []scanner.WorkUnit{
		{Sequence: 0, Protocol: "tcp", Family: 4, Targets: target, Addresses: []string{"192.0.2.1"}, Ports: "1", PortCount: 1, Probes: 1},
		{Sequence: 1, Protocol: "tcp", Family: 4, Targets: target, Addresses: []string{"192.0.2.1"}, Ports: "2", PortCount: 1, Probes: 1},
	}, TotalUnits: 2, TotalProbes: 2}, nil
}
func (completingCycleScanner) ScanWorkUnit(_ context.Context, _ config.Job, unit scanner.WorkUnit, _ scanner.ProgressReporter) (model.Snapshot, error) {
	return model.Snapshot{Units: []model.Unit{{Target: "192.0.2.1", Protocol: "tcp", Addresses: unit.Addresses, Ports: []model.PortState{{Port: unit.Sequence + 1, State: "open"}}}}}, nil
}

// A completed cycle whose finalization fails leaves a failed fallback row,
// and the next run recovers the cycle with a scan that keeps the cycle's
// earlier finish time. The Jobs list shows that recovered scan as the latest
// attempt, without failure attention.
func TestJobListShowsRecoveredCycleAfterFinalizationFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	server.App.Scanner = completingCycleScanner{}
	record, err := defaultTenantStore(server).CreateJob(ctx, config.NormalizeJob(config.Job{
		Name: "recovered-cycle", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"},
		TCP: &config.Protocol{Ports: "1-2", Mode: "connect"}, Timeout: config.Duration(time.Minute), ResumeWindow: config.Duration(time.Hour),
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The promotion of the completed cycle fails once.
	if _, err := db.DB.ExecContext(ctx, `CREATE TRIGGER reject_cycle_promotion BEFORE INSERT ON scans WHEN NEW.status='success' BEGIN SELECT RAISE(ABORT, 'injected finalization failure'); END`); err != nil {
		t.Fatal(err)
	}
	failed, _, err := server.App.RunJobRecord(ctx, record)
	if err == nil || failed.Status != "failed" || failed.Error != model.ScanFinalizationFailureMessage || failed.CycleStatus != "completed" {
		t.Fatalf("first run = %+v, %v; want a finalization failure of the completed cycle", failed, err)
	}
	if _, err := db.DB.ExecContext(ctx, `DROP TRIGGER reject_cycle_promotion`); err != nil {
		t.Fatal(err)
	}
	recovered, _, err := server.App.RunJobRecord(ctx, record)
	if err != nil || recovered.Status != "success" || recovered.CycleID != failed.CycleID || !recovered.FinishedAt.Before(failed.FinishedAt) {
		t.Fatalf("recovery run = %+v, %v; want the cycle promoted at its earlier finish time (fallback row finished %s)", recovered, err, failed.FinishedAt)
	}

	const token = "recovered-cycle-admin-token"
	now := time.Now().UTC()
	if err := storetest.CreateSession(ctx, db, admin.UserID, digest(token), "recovered-cycle-csrf", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/jobs", nil)
	addTestSessionCookie(request, token)
	response := httptest.NewRecorder()
	server.api(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /jobs = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Jobs []struct {
			ID         string                   `json:"id"`
			Monitoring jobMonitoringSummaryView `json:"monitoring"`
		} `json:"jobs"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Jobs) != 1 || body.Jobs[0].ID != record.ID {
		t.Fatalf("GET /jobs payload = %s, %v", response.Body.String(), err)
	}
	monitoring := body.Jobs[0].Monitoring
	if attempt := monitoring.LatestAttempt; attempt == nil || attempt.ScanID != recovered.ID || attempt.Status != "success" {
		t.Fatalf("latest attempt = %+v; want the recovered scan %s (%s)", attempt, recovered.ID, response.Body.String())
	}
	if monitoring.AttentionReason != "none" {
		t.Fatalf("attention reason = %q, want none after the recovery (%s)", monitoring.AttentionReason, response.Body.String())
	}
}

func stringPointer(value string) *string { return &value }

func manualMonitoringRecord(record store.JobRecord) store.JobRecord {
	record.Job.Schedule = ""
	return record
}

func pausedMonitoringRecord(record store.JobRecord) store.JobRecord {
	record.Enabled = false
	return record
}

func archivedMonitoringRecord(record store.JobRecord) store.JobRecord {
	record.Archived = true
	return record
}

func invalidScheduleMonitoringRecord(record store.JobRecord) store.JobRecord {
	record.Job.Schedule = "not a cron expression"
	return record
}
