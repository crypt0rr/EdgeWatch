package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/engine"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
)

// learningJob is a job without a baseline whose scans pass through the real
// engine and store.
type learningJob struct {
	server   *Server
	db       *store.Store
	admin    store.Session
	record   store.JobRecord
	finished time.Time
	scans    int
	// alerts counts the baseline-stalled events of all scans.
	alerts int
}

func newLearningJob(t *testing.T, samples int) *learningJob {
	t.Helper()
	server, db, admin := newUsersTestServer(t)
	record, err := defaultTenant(db).CreateJob(context.Background(), config.NormalizeJob(config.Job{
		Name: "flapping-port", Schedule: "0 * * * *", Timezone: "UTC",
		Targets: []string{"192.0.2.10"}, TCP: &config.Protocol{Ports: "80,8443", Mode: "connect"},
		Timing: "balanced", Timeout: config.Duration(time.Minute),
		Baseline: config.Baseline{Samples: samples}, Change: config.Change{Confirmations: 1},
	}))
	if err != nil {
		t.Fatal(err)
	}
	return &learningJob{server: server, db: db, admin: admin, record: record, finished: time.Now().UTC().Add(-time.Hour)}
}

// finalize records a complete scan that finds ports open.
func (j *learningJob) finalize(t *testing.T, ports ...int) {
	t.Helper()
	j.scans++
	j.finished = j.finished.Add(time.Minute)
	unit := model.Unit{Target: "192.0.2.10", Protocol: "tcp", Addresses: []string{"192.0.2.10"}}
	for _, port := range ports {
		unit.Ports = append(unit.Ports, model.PortState{Port: port, State: "open", Evidence: []string{"192.0.2.10"}})
	}
	scan := model.Scan{
		ID: fmt.Sprintf("scan-%d", j.scans), JobID: j.record.ID, JobRevision: j.record.Revision, Job: j.record.Job.Name,
		StartedAt: j.finished, FinishedAt: j.finished, Status: "success", ConfigHash: j.record.Job.SecurityHash(),
		Snapshot: model.Snapshot{Scopes: []model.Scope{{Target: "192.0.2.10", Protocol: "tcp", Ports: "80,8443"}}, Units: []model.Unit{unit}},
	}
	finalizer := &engine.Engine{Store: j.db}
	events, err := finalizer.FinalizeManagedScan(context.Background(), j.record.ID, j.record.Job, &scan, nil)
	if err != nil {
		t.Fatalf("finalize scan %d: %v", j.scans, err)
	}
	for _, event := range events {
		if event.Type == "baseline-stalled" {
			j.alerts++
		}
	}
}

// setSamples changes only the job's baseline samples, as the job editor does.
func (j *learningJob) setSamples(t *testing.T, samples int) {
	t.Helper()
	payload := fromConfig(j.record.Job)
	payload.Revision, payload.BaselineSamples = j.record.Revision, samples
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, "/api/v1/jobs/"+j.record.ID, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	j.server.jobRoute(response, request, j.admin, defaultTenantStore(j.server), j.record.ID)
	if response.Code != http.StatusOK {
		t.Fatalf("PUT job = %d: %s", response.Code, response.Body.String())
	}
	if j.record, err = defaultTenant(j.db).GetJob(context.Background(), j.record.ID); err != nil {
		t.Fatal(err)
	}
}

// expect checks the baseline of the job, the jobs list, and the baseline page,
// and the attention reason of the jobs list.
func (j *learningJob) expect(t *testing.T, status string, reason any, attention string) {
	t.Helper()
	page := httptest.NewRecorder()
	j.server.jobRoute(page, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+j.record.ID+"/baseline", nil), j.admin, defaultTenantStore(j.server), j.record.ID+"/baseline")
	list := httptest.NewRecorder()
	j.server.listJobs(list, httptest.NewRequest(http.MethodGet, "/api/v1/jobs", nil), defaultTenantStore(j.server))
	var paged map[string]any
	var listed struct {
		Jobs []map[string]any `json:"jobs"`
	}
	if err := json.Unmarshal(page.Body.Bytes(), &paged); err != nil || page.Code != http.StatusOK {
		t.Fatalf("GET baseline = %d %s, %v", page.Code, page.Body.String(), err)
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil || list.Code != http.StatusOK || len(listed.Jobs) != 1 {
		t.Fatalf("GET jobs = %d %s, %v", list.Code, list.Body.String(), err)
	}
	for source, value := range map[string]any{
		"job":           getJobJSON(t, j.server, j.admin, j.record.ID)["baseline"],
		"jobs list":     listed.Jobs[0]["baseline"],
		"baseline page": paged["baseline"],
	} {
		baseline := value.(map[string]any)
		if baseline["status"] != status || baseline["stalled_reason"] != reason {
			t.Fatalf("after scan %d: %s baseline = %v, want status %q and reason %v", j.scans, source, baseline, status, reason)
		}
	}
	if got := listed.Jobs[0]["monitoring"].(map[string]any)["attention_reason"]; got != attention {
		t.Fatalf("after scan %d: attention reason = %v, want %q", j.scans, got, attention)
	}
}

// A job whose scans alternate one port never gets two matching samples in a
// row (#1920). From the engine's limit on, the job, the jobs list, and the
// baseline page report the baseline as stalled because it does not converge,
// and the list marks the job for attention. The alert is sent once. Matching
// scans still complete the baseline and clear the state.
func TestUnconvergedBaselineIsReportedAsStalled(t *testing.T) {
	t.Parallel()
	job := newLearningJob(t, 2)
	for scan := 1; scan <= 15; scan++ {
		if scan%2 == 0 {
			job.finalize(t, 80, 8443)
		} else {
			job.finalize(t, 80)
		}
		if scan < 6 {
			job.expect(t, "collecting", nil, "none")
		} else {
			job.expect(t, "stalled", "not_converged", "baseline_not_converged")
		}
	}
	if job.alerts != 1 {
		t.Fatalf("baseline-stalled alerts = %d, want 1", job.alerts)
	}

	job.finalize(t, 80)
	job.expect(t, "complete", nil, "none")
	if job.alerts != 1 {
		t.Fatalf("baseline-stalled alerts after completion = %d, want 1", job.alerts)
	}
}

// Lowering the samples keeps the learning progress, so a job can have more
// complete scans than its new limit although every scan matched. It still
// collects, and the next matching scan completes its baseline.
func TestLoweredBaselineSamplesDoNotStallMatchingScans(t *testing.T) {
	t.Parallel()
	job := newLearningJob(t, 10)
	for range 6 {
		job.finalize(t, 80)
	}
	job.expect(t, "collecting", nil, "none")
	job.setSamples(t, 2)
	job.expect(t, "collecting", nil, "none")
	job.finalize(t, 80)
	job.expect(t, "complete", nil, "none")
	if job.alerts != 0 {
		t.Fatalf("baseline-stalled alerts = %d, want none", job.alerts)
	}
}

// The lowered limit does apply when the last scans differ.
func TestLoweredBaselineSamplesReportDifferingScans(t *testing.T) {
	t.Parallel()
	job := newLearningJob(t, 10)
	for range 3 {
		job.finalize(t, 80)
		job.finalize(t, 80, 8443)
	}
	job.expect(t, "collecting", nil, "none")
	job.setSamples(t, 2)
	job.expect(t, "stalled", "not_converged", "baseline_not_converged")
}
