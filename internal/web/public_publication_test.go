package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

// blockFirstPublicBuild makes the first shared cache fill wait for release,
// as a slow store would, and renders later fills immediately.
func blockFirstPublicBuild(server *Server) (started <-chan struct{}, release chan<- struct{}, calls *atomic.Int32) {
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var count atomic.Int32
	server.publicDashboardBuildFunc = func(ctx context.Context, dashboard store.PublicDashboard) (publicDashboardResponse, error) {
		if count.Add(1) == 1 {
			close(startedCh)
			select {
			case <-releaseCh:
			case <-ctx.Done():
				return publicDashboardResponse{}, ctx.Err()
			}
		}
		return publicDashboardResponse{Title: dashboard.Title, Introduction: dashboard.Introduction, Hosts: []publicHostResponse{}}, nil
	}
	return startedCh, releaseCh, &count
}

func anonymousPublicRequest(server *Server, remote string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, "/api/public/v1/dashboard", nil)
	request.RemoteAddr = remote
	recorder := httptest.NewRecorder()
	server.publicAPI(recorder, request)
	return recorder
}

// savePublicationAsAdministrator performs the admin save sequence: commit the
// publication, then invalidate the anonymous cache.
func savePublicationAsAdministrator(t *testing.T, server *Server, dashboard store.PublicDashboard) {
	t.Helper()
	if err := defaultTenant(server.Store).SavePublicDashboard(context.Background(), dashboard, nil, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	server.invalidatePublicDashboardCache()
}

func awaitPublicResponse(t *testing.T, responses <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case response := <-responses:
		return response
	case <-time.After(20 * time.Second):
		t.Fatal("anonymous public request did not finish")
		return nil
	}
}

func TestInFlightPublicBuildCannotRepublishAWithdrawnPage(t *testing.T) {
	t.Parallel()
	server, db, _ := newUsersTestServer(t)
	if err := defaultTenant(db).SavePublicDashboard(context.Background(), store.PublicDashboard{Enabled: true, Title: "published-v1"}, nil, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	started, release, calls := blockFirstPublicBuild(server)
	inFlight := make(chan *httptest.ResponseRecorder, 1)
	go func() { inFlight <- anonymousPublicRequest(server, "198.51.100.30:1000") }()
	<-started

	savePublicationAsAdministrator(t, server, store.PublicDashboard{Enabled: false, Title: "published-v1"})
	if response := anonymousPublicRequest(server, "198.51.100.31:1000"); response.Code != http.StatusNotFound {
		t.Fatalf("request during the blocked build = %d: %s", response.Code, response.Body.String())
	}
	close(release)

	// The request that read the page before the save re-reads it instead of
	// rebuilding the withdrawn publication.
	if response := awaitPublicResponse(t, inFlight); response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "published-v1") {
		t.Fatalf("in-flight request after the save = %d: %s", response.Code, response.Body.String())
	}
	for i := 0; i < 3; i++ {
		if response := anonymousPublicRequest(server, "198.51.100.32:1000"); response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "published-v1") {
			t.Fatalf("request %d after the save = %d: %s", i+1, response.Code, response.Body.String())
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("builds after withdrawal = %d, want only the original shared build", got)
	}
}

func TestInFlightPublicBuildCannotServeAReplacedPublication(t *testing.T) {
	t.Parallel()
	server, db, _ := newUsersTestServer(t)
	if err := defaultTenant(db).SavePublicDashboard(context.Background(), store.PublicDashboard{Enabled: true, Title: "published-v1", Introduction: "old introduction"}, nil, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	started, release, _ := blockFirstPublicBuild(server)
	inFlight := make(chan *httptest.ResponseRecorder, 1)
	go func() { inFlight <- anonymousPublicRequest(server, "198.51.100.40:1000") }()
	<-started

	savePublicationAsAdministrator(t, server, store.PublicDashboard{Enabled: true, Title: "published-v2", Introduction: "new introduction"})
	close(release)

	check := func(name string, response *httptest.ResponseRecorder) {
		t.Helper()
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "published-v2") || strings.Contains(response.Body.String(), "published-v1") || strings.Contains(response.Body.String(), "old introduction") {
			t.Fatalf("%s = %d: %s", name, response.Code, response.Body.String())
		}
	}
	check("in-flight request", awaitPublicResponse(t, inFlight))
	for i := 0; i < 3; i++ {
		check("later request", anonymousPublicRequest(server, "198.51.100.41:1000"))
	}
}

// publicDashboardToken returns the updated_at concurrency token that an
// editor would send back from its GET of the public-status configuration.
func publicDashboardToken(t *testing.T, server *Server, admin store.Session) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.publicDashboardRoute(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/public-dashboard", nil), admin, defaultTenantStore(server))
	if recorder.Code != http.StatusOK {
		t.Fatalf("public dashboard GET = %d: %s", recorder.Code, recorder.Body.String())
	}
	var loaded struct {
		UpdatedAt string `json:"updated_at"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &loaded); err != nil || loaded.UpdatedAt == "" {
		t.Fatalf("public dashboard GET has no updated_at token: %s (%v)", recorder.Body.String(), err)
	}
	return loaded.UpdatedAt
}

type publicDashboardConfigResponse struct {
	Enabled      bool   `json:"enabled"`
	Title        string `json:"title"`
	Introduction string `json:"introduction"`
	UpdatedAt    string `json:"updated_at"`
}

func TestPublicDashboardEditorRejectsStaleSaves(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	get := func() publicDashboardConfigResponse {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.publicDashboardRoute(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/public-dashboard", nil), admin, defaultTenantStore(server))
		if recorder.Code != http.StatusOK {
			t.Fatalf("public dashboard GET = %d: %s", recorder.Code, recorder.Body.String())
		}
		var loaded publicDashboardConfigResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &loaded); err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	put := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/api/v1/public-dashboard", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.publicDashboardRoute(recorder, request, admin, defaultTenantStore(server))
		return recorder
	}
	saved := func(recorder *httptest.ResponseRecorder) publicDashboardConfigResponse {
		t.Helper()
		if recorder.Code != http.StatusOK {
			t.Fatalf("public dashboard PUT = %d: %s", recorder.Code, recorder.Body.String())
		}
		var result publicDashboardConfigResponse
		if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}

	// Administrator A publishes the page.
	initial := get()
	published := saved(put(`{"enabled":true,"title":"Status","introduction":"v1","hosts":[],"updated_at":"` + initial.UpdatedAt + `"}`))
	if published.UpdatedAt == "" || published.UpdatedAt == initial.UpdatedAt {
		t.Fatalf("save did not advance the concurrency token: %q -> %q", initial.UpdatedAt, published.UpdatedAt)
	}
	// Administrator B opens the editor while the page is published.
	stale := get()
	if !stale.Enabled || stale.UpdatedAt != published.UpdatedAt {
		t.Fatalf("editor view = %#v, want the published state", stale)
	}
	// A withdraws the page.
	withdrawn := saved(put(`{"enabled":false,"title":"Status","introduction":"v1","hosts":[],"updated_at":"` + published.UpdatedAt + `"}`))

	// B's save from the outdated view must not re-publish the page.
	conflict := put(`{"enabled":true,"title":"Status","introduction":"edited by B","hosts":[],"updated_at":"` + stale.UpdatedAt + `"}`)
	if body := decodeAPIError(t, conflict); conflict.Code != http.StatusConflict || body.Error.Code != "conflict" {
		t.Fatalf("stale save = %d %#v, want 409 conflict", conflict.Code, body.Error)
	}
	for name, body := range map[string]string{
		"missing token":   `{"enabled":true,"title":"Status","introduction":"edited by B","hosts":[]}`,
		"malformed token": `{"enabled":true,"title":"Status","introduction":"edited by B","hosts":[],"updated_at":"yesterday"}`,
	} {
		if recorder := put(body); recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s save = %d: %s", name, recorder.Code, recorder.Body.String())
		}
	}
	current, err := defaultTenant(db).GetPublicDashboard(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if current.Enabled || current.Introduction != "v1" {
		t.Fatalf("rejected saves changed the publication: %#v", current)
	}
	if response := anonymousPublicRequest(server, "198.51.100.50:1000"); response.Code != http.StatusNotFound {
		t.Fatalf("anonymous request after rejected save = %d: %s", response.Code, response.Body.String())
	}

	// After reloading, B saves on top of the current state.
	reloaded := get()
	if reloaded.UpdatedAt != withdrawn.UpdatedAt || reloaded.Enabled {
		t.Fatalf("reloaded view = %#v, want the withdrawn state", reloaded)
	}
	edited := saved(put(`{"enabled":false,"title":"Status","introduction":"edited by B","hosts":[],"updated_at":"` + reloaded.UpdatedAt + `"}`))
	if edited.Introduction != "edited by B" || edited.Enabled || edited.UpdatedAt == reloaded.UpdatedAt {
		t.Fatalf("save after reload = %#v", edited)
	}
}

// Retention can remove every scan of a published host while the selection
// remains. Such a selection must not block switching the page off, editing its
// text, or removing another host, and only a selection that the page already
// holds gets this.
func TestPublicDashboardSaveKeepsASelectionWhoseScansAreGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	job, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "expired", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.10", "198.51.100.11"}, TCP: &config.Protocol{Ports: "443", Mode: "syn"}}))
	if err != nil {
		t.Fatal(err)
	}
	scanned := time.Now().UTC().Add(-48 * time.Hour)
	observed := func(address string) model.HostObservation {
		return model.HostObservation{Address: address, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 443, State: "open"}}}}}
	}
	saveScan := func(id string, at time.Time, addresses ...string) {
		t.Helper()
		scan := model.Scan{ID: id, JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: at, FinishedAt: at, Status: "success"}
		for _, address := range addresses {
			scan.Snapshot.Hosts = append(scan.Snapshot.Hosts, observed(address))
		}
		if err := db.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	saveScan("expired-scan", scanned, "198.51.100.10", "198.51.100.11")
	put := func(token, enabled, title string, addresses ...string) *httptest.ResponseRecorder {
		t.Helper()
		hosts := make([]string, 0, len(addresses))
		for _, address := range addresses {
			hosts = append(hosts, `{"job_id":"`+job.ID+`","address":"`+address+`"}`)
		}
		request := httptest.NewRequest(http.MethodPut, "/api/v1/public-dashboard", strings.NewReader(`{"enabled":`+enabled+`,"title":"`+title+`","hosts":[`+strings.Join(hosts, ",")+`],"updated_at":"`+token+`"}`))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		server.publicDashboardRoute(recorder, request, admin, defaultTenantStore(server))
		return recorder
	}
	token := func() string { return publicDashboardToken(t, server, admin) }
	first := token()
	if response := put(first, "true", "Status", "198.51.100.10", "198.51.100.11"); response.Code != http.StatusOK {
		t.Fatalf("publish = %d: %s", response.Code, response.Body.String())
	}
	// Retention keeps the newest scan of a job, which no longer has the hosts.
	saveScan("newest-scan", time.Now().UTC(), "198.51.100.13")
	if _, err := db.System().Prune(ctx, time.Now().UTC().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if scans, err := defaultTenant(db).ListScans(ctx, job.Job.Name, 10); err != nil || len(scans) != 1 || scans[0].ID != "newest-scan" {
		t.Fatalf("retained scans = %#v, %v; want only the newest", scans, err)
	}

	for _, step := range []struct {
		name, enabled, title string
		addresses            []string
	}{
		{"change the title", "true", "New title", []string{"198.51.100.10", "198.51.100.11"}},
		{"switch the page off", "false", "New title", []string{"198.51.100.10", "198.51.100.11"}},
		{"switch the page on", "true", "New title", []string{"198.51.100.10", "198.51.100.11"}},
		{"remove the other host", "true", "New title", []string{"198.51.100.10"}},
	} {
		if response := put(token(), step.enabled, step.title, step.addresses...); response.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", step.name, response.Code, response.Body.String())
		}
		current, err := defaultTenant(db).GetPublicDashboard(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if current.Enabled != (step.enabled == "true") || current.Title != step.title || len(current.Hosts) != len(step.addresses) {
			t.Fatalf("%s saved %#v", step.name, current)
		}
	}
	// The page itself shows nothing about a host without a retained scan.
	if page := anonymousPublicRequest(server, "198.51.100.50:1000"); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "198.51.100.10") {
		t.Fatalf("public page = %d: %s", page.Code, page.Body.String())
	}

	// A selection that the page does not hold still needs a scan, also while
	// the page is off, and one that was removed counts as new.
	for _, address := range []string{"198.51.100.12", "198.51.100.11"} {
		for _, enabled := range []string{"true", "false"} {
			response := put(token(), enabled, "New title", "198.51.100.10", address)
			if body := decodeAPIError(t, response); response.Code != http.StatusBadRequest || body.Error.Code != "validation_failed" {
				t.Fatalf("new selection %s with enabled=%s = %d %#v, want 400", address, enabled, response.Code, body.Error)
			}
		}
	}
	// A draft from before the removal gets the conflict, not a complaint
	// about the host that another administrator removed.
	if response := put(first, "true", "New title", "198.51.100.10", "198.51.100.11"); response.Code != http.StatusConflict {
		t.Fatalf("stale draft = %d: %s, want 409", response.Code, response.Body.String())
	}
}

func TestPublicDashboardSaveStaysAdministratorOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, _ := newUsersTestServer(t)
	httpServer := httptest.NewServer(server.Handler())
	defer httpServer.Close()
	token := publicDashboardToken(t, server, store.Session{UserID: store.LegacyAdminUserID, Username: "admin", Role: store.RoleAdministrator})
	now := time.Now().UTC()
	for _, role := range []string{store.RoleOperator, store.RoleViewer} {
		user, err := storetest.CreateUser(ctx, db, store.DefaultTenantScope(), store.User{Username: "public-" + role, DisplayName: role, Role: role, PasswordHash: "unused-hash", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		raw := "public-dashboard-" + role
		if err := storetest.CreateSession(ctx, db, user.ID, digest(raw), "csrf-"+role, now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPut, httpServer.URL+"/api/v1/public-dashboard", strings.NewReader(`{"enabled":true,"title":"Status","hosts":[],"updated_at":"`+token+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		addTestSessionCookie(request, raw)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", "csrf-"+role)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("%s public dashboard save = %d, want 403", role, response.StatusCode)
		}
	}
	current, err := defaultTenant(db).GetPublicDashboard(ctx)
	if err != nil || current.Enabled {
		t.Fatalf("denied saves changed the publication: %#v (%v)", current, err)
	}
}
