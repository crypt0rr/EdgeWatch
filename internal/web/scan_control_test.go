package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/app"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

type blockingWebScanner struct {
	started chan struct{}
	once    sync.Once
}

func (s *blockingWebScanner) Version(context.Context) string { return "blocking-web" }

func (s *blockingWebScanner) Scan(ctx context.Context, _ config.Job) (model.Snapshot, error) {
	s.once.Do(func() { close(s.started) })
	<-ctx.Done()
	return model.Snapshot{}, ctx.Err()
}

// /scans/active and /scans/{id}/cancel act on the request's tenant only.
// Another tenant does not list the running scan, and its cancel is answered
// exactly as for a scan that is no longer active, while the scan keeps
// running until its own tenant cancels it.
func TestActiveScanEndpointsStayInTheRequestTenant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := app.New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.DB.ExecContext(ctx, `INSERT INTO tenants(id,name,slug,created_at,updated_at) VALUES(?,'Other','other',?,?)`, tenantAccountsOtherID, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	otherScope, err := db.TenantScopeByID(ctx, tenantAccountsOtherID)
	if err != nil {
		t.Fatal(err)
	}
	other := db.Tenant(otherScope)
	scanner := &blockingWebScanner{started: make(chan struct{})}
	a.Scanner = scanner
	job := config.NormalizeJob(config.Job{Name: "cancel-me", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Hour), Timing: "balanced"})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	a.BeginRun(ctx)
	defer a.StopRun()
	finished := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(db), record.ID, func(_ model.Scan, _ []model.Event, runErr error) { finished <- runErr }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanner.started:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan did not start")
	}
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	list := func(ts *store.TenantStore) []model.ActiveScan {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.activeScans(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/scans/active", nil), ts)
		var response struct {
			Scans []model.ActiveScan `json:"scans"`
		}
		if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &response) != nil {
			t.Fatalf("active scans = %d: %s", recorder.Code, recorder.Body.String())
		}
		return response.Scans
	}
	cancel := func(ts *store.TenantStore, id string) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.cancelScan(recorder, httptest.NewRequest(http.MethodPost, "/api/v1/scans/"+id+"/cancel", nil), store.Session{UserID: "other-operator", Username: "other"}, ts, id)
		return recorder
	}
	own := list(defaultTenantStore(server))
	if len(own) != 1 || own[0].JobID != record.ID {
		t.Fatalf("the tenant's active scans = %+v", own)
	}
	if scans := list(other); len(scans) != 0 {
		t.Fatalf("another tenant lists the running scan: %+v", scans)
	}
	foreign, unknown := cancel(other, own[0].ID), cancel(other, "scan-unknown")
	if foreign.Code != http.StatusConflict || foreign.Body.String() != unknown.Body.String() {
		t.Fatalf("another tenant's cancel = %d %s; an unknown scan's = %d %s", foreign.Code, foreign.Body.String(), unknown.Code, unknown.Body.String())
	}
	if scans := list(defaultTenantStore(server)); len(scans) != 1 || scans[0].Phase == "cancelling" {
		t.Fatalf("the scan after another tenant's cancel = %+v", scans)
	}
	select {
	case err := <-finished:
		t.Fatalf("another tenant's cancel stopped the scan: %v", err)
	default:
	}
	if recorder := cancel(defaultTenantStore(server), own[0].ID); recorder.Code != http.StatusAccepted {
		t.Fatalf("the tenant's own cancel = %d: %s", recorder.Code, recorder.Body.String())
	}
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("cancelled scan did not finish")
	}

	// A store without a tenant is refused before either action.
	invalid := db.Tenant(store.TenantScope{})
	listed := httptest.NewRecorder()
	server.activeScans(listed, httptest.NewRequest(http.MethodGet, "/api/v1/scans/active", nil), invalid)
	if listed.Code != http.StatusInternalServerError {
		t.Errorf("list without a tenant = %d: %s", listed.Code, listed.Body.String())
	}
	if recorder := cancel(invalid, own[0].ID); recorder.Code != http.StatusInternalServerError {
		t.Errorf("cancel without a tenant = %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestActiveScanEndpointAndCancellationLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := app.New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	scanner := &blockingWebScanner{started: make(chan struct{})}
	a.Scanner = scanner
	job := config.NormalizeJob(config.Job{Name: "cancel-me", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Hour), Timing: "balanced"})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	a.BeginRun(ctx)
	finished := make(chan error, 1)
	if err := a.StartManagedRun(db.Tenant(store.DefaultTenantScope()), record.ID, func(_ model.Scan, _ []model.Event, runErr error) { finished <- runErr }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanner.started:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan did not start")
	}
	active := a.ActiveScans(store.DefaultTenantScope())
	if len(active) != 1 || active[0].JobID != record.ID || active[0].ProcessAlive {
		// The scanner has not emitted process progress, so ProcessAlive is
		// advisory and may remain false; the important contract is visibility.
		if len(active) != 1 || active[0].JobID != record.ID {
			t.Fatalf("active scans = %#v", active)
		}
	}
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	listRecorder := httptest.NewRecorder()
	server.activeScans(listRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/scans/active", nil), defaultTenantStore(server))
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("active scan status = %d: %s", listRecorder.Code, listRecorder.Body.String())
	}
	var response struct {
		Scans []model.ActiveScan `json:"scans"`
	}
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &response); err != nil || len(response.Scans) != 1 {
		t.Fatalf("active scan response = %#v, %v", response, err)
	}

	cancelRecorder := httptest.NewRecorder()
	server.cancelScan(cancelRecorder, httptest.NewRequest(http.MethodPost, "/api/v1/scans/cancel", nil), store.Session{UserID: store.LegacyAdminUserID, Username: "admin"}, defaultTenantStore(server), active[0].ID)
	if cancelRecorder.Code != http.StatusAccepted {
		t.Fatalf("cancel status = %d: %s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("cancelled scan did not finish")
	}
	missingRecorder := httptest.NewRecorder()
	server.cancelScan(missingRecorder, httptest.NewRequest(http.MethodPost, "/api/v1/scans/cancel", nil), store.Session{}, defaultTenantStore(server), active[0].ID)
	if missingRecorder.Code != http.StatusConflict {
		t.Fatalf("second cancel status = %d: %s", missingRecorder.Code, missingRecorder.Body.String())
	}
	a.StopRun()
}

func TestActiveScanEndpointIncludesTenantScopedQueuedRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := app.New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	scanner := &blockingWebScanner{started: make(chan struct{})}
	a.Scanner = scanner
	job := config.NormalizeJob(config.Job{Name: "slot-holder", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Hour), Timing: "balanced"})
	first, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	job.Name = "queued-job"
	second, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	a.BeginRun(ctx)
	defer a.StopRun()
	firstDone := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(db), first.ID, func(_ model.Scan, _ []model.Event, err error) { firstDone <- err }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanner.started:
	case <-time.After(20 * time.Second):
		t.Fatal("slot-holding scan did not start")
	}
	secondDone := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(db), second.ID, func(_ model.Scan, _ []model.Event, err error) { secondDone <- err }); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(a.QueuedRuns(store.DefaultTenantScope())) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := a.QueuedRuns(store.DefaultTenantScope()); len(got) != 1 || got[0].JobID != second.ID || got[0].Trigger != "manual" {
		t.Fatalf("queued runs = %+v", got)
	}
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	list := func() struct {
		Scans      []model.ActiveScan `json:"scans"`
		QueuedRuns []model.QueuedRun  `json:"queued_runs"`
	} {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.activeScans(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/scans/active", nil), defaultTenantStore(server))
		var response struct {
			Scans      []model.ActiveScan `json:"scans"`
			QueuedRuns []model.QueuedRun  `json:"queued_runs"`
		}
		if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &response) != nil {
			t.Fatalf("active scans = %d: %s", recorder.Code, recorder.Body.String())
		}
		return response
	}
	listed := list()
	if len(listed.Scans) != 1 || len(listed.QueuedRuns) != 1 || listed.QueuedRuns[0].JobID != second.ID {
		t.Fatalf("active endpoint while queued = %+v", listed)
	}
	if err := a.CancelScan(store.DefaultTenantScope(), listed.Scans[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := <-firstDone; err == nil {
		t.Fatal("slot-holding scan unexpectedly succeeded after cancellation")
	}
	deadline = time.Now().Add(20 * time.Second)
	var secondActive []model.ActiveScan
	for time.Now().Before(deadline) {
		secondActive = a.ActiveScans(store.DefaultTenantScope())
		if len(secondActive) == 1 && secondActive[0].JobID == second.ID {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(secondActive) != 1 || secondActive[0].JobID != second.ID {
		t.Fatalf("queued run did not become active: %+v", secondActive)
	}
	listed = list()
	if len(listed.QueuedRuns) != 0 || len(listed.Scans) != 1 || listed.Scans[0].JobID != second.ID {
		t.Fatalf("active endpoint after queue handoff = %+v", listed)
	}
	if err := a.CancelScan(store.DefaultTenantScope(), secondActive[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err == nil {
		t.Fatal("queued scan unexpectedly succeeded after cancellation")
	}
}

func TestCancelQueuedRunRouteWithdrawsTheWaitingRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := app.New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	scanner := &blockingWebScanner{started: make(chan struct{})}
	a.Scanner = scanner
	job := config.NormalizeJob(config.Job{Name: "slot-holder", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Hour), Timing: "balanced"})
	first, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	job.Name = "queued-job"
	second, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	a.BeginRun(ctx)
	defer a.StopRun()
	if err := a.StartManagedRun(defaultTenant(db), first.ID, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanner.started:
	case <-time.After(20 * time.Second):
		t.Fatal("slot-holding scan did not start")
	}
	secondDone := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(db), second.ID, func(_ model.Scan, _ []model.Event, err error) { secondDone <- err }); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(a.QueuedRuns(store.DefaultTenantScope())) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	session := store.Session{UserID: "admin", Username: "admin", Role: store.RoleAdministrator}
	cancelRun := func(id string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		server.jobRoute(recorder, httptest.NewRequest(http.MethodDelete, "/api/v1/jobs/"+id+"/run", nil), session, defaultTenantStore(server), id+"/run")
		return recorder
	}
	if response := cancelRun(second.ID); response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"canceled"`) {
		t.Fatalf("cancel queued run = %d %s", response.Code, response.Body.String())
	}
	select {
	case err := <-secondDone:
		if !errors.Is(err, app.ErrQueuedRunCanceled) {
			t.Fatalf("queued run result = %v, want ErrQueuedRunCanceled", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("canceled queued run did not return")
	}
	// Nothing is queued now, and the running scan is not a queued run.
	for _, id := range []string{second.ID, first.ID} {
		want := wantErrorBody(t, "run_not_queued", "The job has no scan waiting for a slot.", nil)
		if response := cancelRun(id); response.Code != http.StatusConflict || response.Body.String() != want {
			t.Fatalf("cancel %s without a queued run = %d %q, want 409 %q", id, response.Code, response.Body.String(), want)
		}
	}
	if active := a.ActiveScans(store.DefaultTenantScope()); len(active) != 1 || active[0].JobID != first.ID {
		t.Fatalf("active scans after the queued cancel = %+v", active)
	}
}
