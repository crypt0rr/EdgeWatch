package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/engine"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// A job whose scans alternate one port never gets two matching samples in a
// row (#1920). From the engine's limit on, the job, the jobs list, and the
// baseline page report the baseline as stalled because it does not converge,
// and the list marks the job for attention. The alert is sent once. Matching
// scans still complete the baseline and clear the state.
func TestUnconvergedBaselineIsReportedAsStalled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{
		Name: "flapping-port", Schedule: "0 * * * *", Timezone: "UTC",
		Targets: []string{"192.0.2.10"}, TCP: &config.Protocol{Ports: "80,8443", Mode: "connect"},
		Timing: "balanced", Timeout: config.Duration(time.Minute),
		Baseline: config.Baseline{Samples: 2}, Change: config.Change{Confirmations: 1},
	}))
	if err != nil {
		t.Fatal(err)
	}

	finalizer := &engine.Engine{Store: db}
	finished := time.Now().UTC().Add(-time.Hour)
	number, alerts := 0, 0
	finalize := func(ports ...int) {
		t.Helper()
		number++
		finished = finished.Add(time.Minute)
		unit := model.Unit{Target: "192.0.2.10", Protocol: "tcp", Addresses: []string{"192.0.2.10"}}
		for _, port := range ports {
			unit.Ports = append(unit.Ports, model.PortState{Port: port, State: "open", Evidence: []string{"192.0.2.10"}})
		}
		scan := model.Scan{
			ID: fmt.Sprintf("scan-%d", number), JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
			StartedAt: finished, FinishedAt: finished, Status: "success", ConfigHash: record.Job.SecurityHash(),
			Snapshot: model.Snapshot{Scopes: []model.Scope{{Target: "192.0.2.10", Protocol: "tcp", Ports: "80,8443"}}, Units: []model.Unit{unit}},
		}
		events, err := finalizer.FinalizeManagedScan(ctx, record.ID, record.Job, &scan, nil)
		if err != nil {
			t.Fatalf("finalize scan %d: %v", number, err)
		}
		for _, event := range events {
			if event.Type == "baseline-stalled" {
				alerts++
			}
		}
	}
	expect := func(status string, reason any, attention string) {
		t.Helper()
		page := httptest.NewRecorder()
		server.jobRoute(page, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline", nil), admin, defaultTenantStore(server), record.ID+"/baseline")
		list := httptest.NewRecorder()
		server.listJobs(list, httptest.NewRequest(http.MethodGet, "/api/v1/jobs", nil), defaultTenantStore(server))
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
			"job":           getJobJSON(t, server, admin, record.ID)["baseline"],
			"jobs list":     listed.Jobs[0]["baseline"],
			"baseline page": paged["baseline"],
		} {
			baseline := value.(map[string]any)
			if baseline["status"] != status || baseline["stalled_reason"] != reason {
				t.Fatalf("after scan %d: %s baseline = %v, want status %q and reason %v", number, source, baseline, status, reason)
			}
		}
		if got := listed.Jobs[0]["monitoring"].(map[string]any)["attention_reason"]; got != attention {
			t.Fatalf("after scan %d: attention reason = %v, want %q", number, got, attention)
		}
	}

	for scan := 1; scan <= 15; scan++ {
		if scan%2 == 0 {
			finalize(80, 8443)
		} else {
			finalize(80)
		}
		if scan < 6 {
			expect("collecting", nil, "none")
		} else {
			expect("stalled", "not_converged", "baseline_not_converged")
		}
	}
	if alerts != 1 {
		t.Fatalf("baseline-stalled alerts = %d, want 1", alerts)
	}

	finalize(80)
	expect("complete", nil, "none")
	if alerts != 1 {
		t.Fatalf("baseline-stalled alerts after completion = %d, want 1", alerts)
	}
}
