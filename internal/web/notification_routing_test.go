package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/app"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

type routingJobResponse struct {
	ID       string `json:"id"`
	Revision int64  `json:"revision"`
	Job      struct {
		NotificationDestinations []string `json:"notification_destinations"`
	} `json:"job"`
	MissingNotificationDestinations []string `json:"missing_notification_destinations"`
}

func routingRequest(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:9100"
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func decodeRoutingJob(t *testing.T, response *httptest.ResponseRecorder) routingJobResponse {
	t.Helper()
	var job routingJobResponse
	if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil {
		t.Fatalf("decode job response %s: %v", response.Body.String(), err)
	}
	return job
}

func routingJobUpdateBody(schedule string, revision int64, selection []string) string {
	encoded, _ := json.Marshal(selection)
	return fmt.Sprintf(`{"name":"routed","schedule":%q,"timezone":"UTC","targets":["127.0.0.1"],"tcp":{"ports":"1","mode":"connect","engine":"nmap"},"timeout":"1m","timing":"balanced","baseline_samples":1,"change_confirmations":1,"max_expanded_hosts":256,"revision":%d,"notification_destinations":%s}`, schedule, revision, encoded)
}

func TestDeletingManagedDestinationUnblocksJobEdits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	created := httptest.NewRecorder()
	server.createNotificationDestination(created, routingRequest(t, http.MethodPost, "/api/v1/notifications/destinations", `{"name":"Ops","url":"generic://localhost/ops?disabletls=yes","password":"administrator password"}`), admin, defaultTenantStore(server))
	if created.Code != http.StatusCreated {
		t.Fatalf("create destination = %d: %s", created.Code, created.Body.String())
	}
	var destination struct {
		ID       string `json:"id"`
		Revision int64  `json:"revision"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &destination); err != nil {
		t.Fatal(err)
	}
	createdJob := httptest.NewRecorder()
	server.createJob(createdJob, routingRequest(t, http.MethodPost, "/api/v1/jobs", `{"name":"routed","schedule":"0 * * * *","timezone":"UTC","targets":["127.0.0.1"],"tcp":{"ports":"1","mode":"connect","engine":"nmap"},"timeout":"1m","timing":"balanced","baseline_samples":1,"change_confirmations":1,"max_expanded_hosts":256,"notification_destinations":["`+destination.ID+`"]}`), admin, defaultTenantStore(server))
	if createdJob.Code != http.StatusCreated {
		t.Fatalf("create job = %d: %s", createdJob.Code, createdJob.Body.String())
	}
	job := decodeRoutingJob(t, createdJob)
	routing := httptest.NewRecorder()
	server.updateNotificationRouting(routing, routingRequest(t, http.MethodPut, "/api/v1/notifications/update-routing", `{"destinations":["`+destination.ID+`"],"password":"administrator password"}`), admin, defaultTenantStore(server))
	if routing.Code != http.StatusOK {
		t.Fatalf("update routing = %d: %s", routing.Code, routing.Body.String())
	}

	deleted := httptest.NewRecorder()
	server.notificationDestinationRoute(deleted, routingRequest(t, http.MethodDelete, "/api/v1/notifications/destinations/"+destination.ID, fmt.Sprintf(`{"password":"administrator password","revision":%d}`, destination.Revision)), admin, defaultTenantStore(server), destination.ID)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete destination = %d: %s", deleted.Code, deleted.Body.String())
	}
	broadcastJobUpdate := false
	for _, message := range server.history {
		if strings.Contains(string(message.payload), `"type":"job.updated"`) && strings.Contains(string(message.payload), job.ID) {
			broadcastJobUpdate = true
		}
	}

	loaded := httptest.NewRecorder()
	server.jobRoute(loaded, routingRequest(t, http.MethodGet, "/api/v1/jobs/"+job.ID, ""), admin, defaultTenantStore(server), job.ID)
	if loaded.Code != http.StatusOK {
		t.Fatalf("get job = %d: %s", loaded.Code, loaded.Body.String())
	}
	current := decodeRoutingJob(t, loaded)
	if current.Job.NotificationDestinations == nil || len(current.Job.NotificationDestinations) != 0 || current.Revision != job.Revision+1 || len(current.MissingNotificationDestinations) != 0 {
		t.Fatalf("job after destination delete = %#v", current)
	}
	updated := httptest.NewRecorder()
	server.jobRoute(updated, routingRequest(t, http.MethodPut, "/api/v1/jobs/"+job.ID, routingJobUpdateBody("30 * * * *", current.Revision, current.Job.NotificationDestinations)), admin, defaultTenantStore(server), job.ID)
	if updated.Code != http.StatusOK {
		t.Fatalf("schedule-only edit after destination delete = %d: %s", updated.Code, updated.Body.String())
	}
	updateRouting, err := defaultTenant(db).ApplicationUpdateRouting(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !updateRouting.Configured || len(updateRouting.Destinations) != 0 {
		t.Fatalf("update routing after destination delete = %#v", updateRouting)
	}
	if !broadcastJobUpdate {
		t.Fatal("destination delete did not announce the job routing change to open consoles")
	}
}

func TestCreatingDestinationFreezesPausedLegacyJobDestination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server, db, admin := newUsersTestServer(t)
	defer db.Close()
	ts := defaultTenantStore(server)
	first := createUpdateRoutingTestDestination(t, server, admin, "First", "first")
	second := createUpdateRoutingTestDestination(t, server, admin, "Second", "second")
	record, err := ts.CreateJob(ctx, config.NormalizeJob(config.Job{
		Name: "legacy-paused-routing", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect", Engine: "nmap"}, Timeout: config.Duration(time.Minute), Timing: "balanced",
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	}))
	if err != nil || record.Job.NotificationDestinations != nil {
		t.Fatalf("create nil-routed job = %#v, %v; want legacy nil routing", record, err)
	}
	paused := false
	pausedDestination, err := server.App.Notifier.Tenant(ts).UpdateManagedWithAudit(ctx, first, 1, "First", nil, &paused, store.AuditEntry{Action: "notifications.updated", ActorUserID: admin.UserID, ActorUsername: admin.Username})
	if err != nil || pausedDestination.Enabled {
		t.Fatalf("pause First = %+v, %v", pausedDestination, err)
	}

	createUpdateRoutingTestDestination(t, server, admin, "Third", "third")
	job, err := ts.GetJob(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantSelection := []string{first, second}
	slices.Sort(wantSelection)
	if job.Job.NotificationDestinations == nil || !slices.Equal(job.Job.NotificationDestinations, wantSelection) {
		t.Fatalf("job routing after a new destination was added = %v; want paused First retained in %v", job.Job.NotificationDestinations, wantSelection)
	}
	keys, err := server.App.Notifier.Tenant(ts).QueueDestinationsForJob(ctx, job.Job)
	if err != nil || !slices.Equal(keys, []string{"managed:" + second + ":1"}) {
		t.Fatalf("queue while First is paused = %v, %v; want only Second", keys, err)
	}
	enabled := true
	if _, err := server.App.Notifier.Tenant(ts).UpdateManagedWithAudit(ctx, first, pausedDestination.Revision, "First", nil, &enabled, store.AuditEntry{Action: "notifications.updated", ActorUserID: admin.UserID, ActorUsername: admin.Username}); err != nil {
		t.Fatalf("resume First: %v", err)
	}
	keys, err = server.App.Notifier.Tenant(ts).QueueDestinationsForJob(ctx, job.Job)
	wantKeys := []string{"managed:" + first + ":3", "managed:" + second + ":1"}
	slices.Sort(wantKeys)
	if err != nil || !slices.Equal(keys, wantKeys) {
		t.Fatalf("queue after First resumes = %v, %v; want %v", keys, err, wantKeys)
	}
}

// newRoutingTestServer starts a server on an existing database with the
// supplied deployment URLs, as a daemon restart with an edited config.yaml does.
// legacySelection returns the default tenant's destinations for a job
// without routing of its own.
func legacySelection(t *testing.T, server *Server) []string {
	t.Helper()
	selection, err := server.App.Notifier.Tenant(defaultTenantStore(server)).LegacySelection(context.Background())
	if err != nil || len(selection) == 0 {
		t.Fatalf("legacy selection = %v, %v", selection, err)
	}
	return selection
}

func newRoutingTestServer(t *testing.T, db *store.Store, urls ...string) *Server {
	t.Helper()
	cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}, Notifications: config.Notifications{URLs: urls}}
	a, err := app.New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestJobAPIReportsRoutingToRotatedDeploymentDestination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, db, admin := newUsersTestServer(t)
	record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "routed", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect", Engine: "nmap"}, Timeout: config.Duration(time.Minute), Timing: "balanced", Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1}}))
	if err != nil {
		t.Fatal(err)
	}
	oldURL := "generic://localhost/hook?token=old-secret&disabletls=yes&template=json"
	newRoutingTestServer(t, db, oldURL)
	frozen, err := defaultTenant(db).GetJob(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	oldSelector := frozen.Job.NotificationDestinations[0]

	newURL := "generic://localhost/hook?token=new-secret&disabletls=yes&template=json"
	server := newRoutingTestServer(t, db, newURL)
	newSelector := legacySelection(t, server)[0]
	if newSelector == oldSelector {
		t.Fatalf("changed deployment URL kept selector %q", oldSelector)
	}
	loaded := httptest.NewRecorder()
	server.jobRoute(loaded, routingRequest(t, http.MethodGet, "/api/v1/jobs/"+record.ID, ""), admin, defaultTenantStore(server), record.ID)
	current := decodeRoutingJob(t, loaded)
	if loaded.Code != http.StatusOK || strings.Join(current.MissingNotificationDestinations, ",") != oldSelector || strings.Join(current.Job.NotificationDestinations, ",") != oldSelector {
		t.Fatalf("job after URL rotation = %d %#v, want missing %q", loaded.Code, current, oldSelector)
	}
	listed := httptest.NewRecorder()
	server.listJobs(listed, routingRequest(t, http.MethodGet, "/api/v1/jobs", ""), defaultTenantStore(server))
	var list struct {
		Jobs []routingJobResponse `json:"jobs"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &list); err != nil || len(list.Jobs) != 1 || strings.Join(list.Jobs[0].MissingNotificationDestinations, ",") != oldSelector {
		t.Fatalf("job list after URL rotation = %s (%v)", listed.Body.String(), err)
	}
	for _, body := range []string{loaded.Body.String(), listed.Body.String()} {
		if strings.Contains(body, "secret") || strings.Contains(body, "generic://") {
			t.Fatalf("job response exposed a destination URL: %s", body)
		}
	}

	// The console drops the unresolved selector and opts into the new
	// destination; the server accepts that save and stops reporting it.
	updated := httptest.NewRecorder()
	server.jobRoute(updated, routingRequest(t, http.MethodPut, "/api/v1/jobs/"+record.ID, routingJobUpdateBody("30 * * * *", current.Revision, []string{newSelector})), admin, defaultTenantStore(server), record.ID)
	if updated.Code != http.StatusOK {
		t.Fatalf("repair save = %d: %s", updated.Code, updated.Body.String())
	}
	repaired := decodeRoutingJob(t, updated)
	if strings.Join(repaired.Job.NotificationDestinations, ",") != newSelector || len(repaired.MissingNotificationDestinations) != 0 {
		t.Fatalf("repaired job = %#v", repaired)
	}
}

func TestJobAPIShowsLegacyDeploymentDigestAsCurrentSelector(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, db, admin := newUsersTestServer(t)
	url := "generic://localhost/hook?token=legacy&disabletls=yes&template=json"
	digest := sha256.Sum256([]byte(url))
	legacySelector := "file:" + hex.EncodeToString(digest[:])
	record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "legacy-digest", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect", Engine: "nmap"}, Timeout: config.Duration(time.Minute), Timing: "balanced", NotificationDestinations: []string{legacySelector}}))
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultTenant(db).SetApplicationUpdateDestinations(ctx, []string{legacySelector}, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	server := newRoutingTestServer(t, db, url)
	currentSelector := legacySelection(t, server)[0]
	loaded := httptest.NewRecorder()
	server.jobRoute(loaded, routingRequest(t, http.MethodGet, "/api/v1/jobs/"+record.ID, ""), admin, defaultTenantStore(server), record.ID)
	job := decodeRoutingJob(t, loaded)
	if loaded.Code != http.StatusOK || strings.Join(job.Job.NotificationDestinations, ",") != currentSelector || len(job.MissingNotificationDestinations) != 0 {
		t.Fatalf("legacy digest job = %d %#v, want selector %q", loaded.Code, job, currentSelector)
	}
	if strings.Contains(loaded.Body.String(), legacySelector) {
		t.Fatalf("job response exposed the legacy URL digest: %s", loaded.Body.String())
	}
	listed := httptest.NewRecorder()
	server.listNotificationDestinations(listed, routingRequest(t, http.MethodGet, "/api/v1/notifications/destinations", ""), defaultTenantStore(server))
	var destinations struct {
		UpdateRouting struct {
			Destinations []string `json:"destinations"`
		} `json:"update_routing"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &destinations); err != nil || strings.Join(destinations.UpdateRouting.Destinations, ",") != currentSelector {
		t.Fatalf("update routing with legacy digest = %s (%v)", listed.Body.String(), err)
	}
}

func deploymentDigestSelector(url string) string {
	digest := sha256.Sum256([]byte(url))
	return "file:" + hex.EncodeToString(digest[:])
}

var digestSelector = regexp.MustCompile(`file:[0-9a-fA-F]{64}`)

// Saved routing can name a deployment destination by the digest of its URL.
// Responses show the destination's ID instead, also when config.yaml no longer
// lists the URL, or a placeholder when it never had an ID. The destination is
// still reported as missing.
func TestAPIShowsNoDeploymentURLDigest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, db, admin := newUsersTestServer(t)
	const current = "generic://localhost/hook?token=current&disabletls=yes&template=json"
	const removed = "generic://localhost/hook?token=removed&disabletls=yes&template=json"
	const older = "generic://localhost/hook?token=older&disabletls=yes&template=json"
	saved := []string{deploymentDigestSelector(current), deploymentDigestSelector(removed), deploymentDigestSelector(older)}
	record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "routed", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect", Engine: "nmap"}, Timeout: config.Duration(time.Minute), Timing: "balanced", Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1}, NotificationDestinations: saved}))
	if err != nil {
		t.Fatal(err)
	}
	if err := defaultTenant(db).SetApplicationUpdateDestinations(ctx, saved, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	removedID := legacySelection(t, newRoutingTestServer(t, db, removed))[0]
	server := newRoutingTestServer(t, db, current)
	currentID := legacySelection(t, server)[0]
	missing := []string{removedID, "file:removed"}
	slices.Sort(missing)
	shown := append([]string{currentID}, missing...)
	slices.Sort(shown)

	now := time.Now().UTC()
	users := map[string]string{store.RoleAdministrator: admin.UserID}
	for _, role := range []string{store.RoleOperator, store.RoleViewer} {
		user, err := storetest.CreateUser(ctx, db, store.DefaultTenantScope(), store.User{Username: "routing-" + role, DisplayName: role, Role: role, PasswordHash: "unused-hash", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		users[role] = user.ID
	}
	for role, userID := range users {
		if err := storetest.CreateSession(ctx, db, userID, digest("routing-"+role), "csrf", now, now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	enrollAdministratorsInTOTP(t, db)
	call := func(role, method, path, body string, status int, into any) {
		t.Helper()
		request := routingRequest(t, method, path, body)
		addTestSessionCookie(request, "routing-"+role)
		request.Header.Set("X-CSRF-Token", "csrf")
		response := httptest.NewRecorder()
		server.api(response, request)
		if response.Code != status || digestSelector.MatchString(response.Body.String()) {
			t.Fatalf("%s: %s %s = %d %s; want %d without a digest", role, method, path, response.Code, response.Body.String(), status)
		}
		if err := json.Unmarshal(response.Body.Bytes(), into); err != nil {
			t.Fatalf("%s: %s %s: %v", role, method, path, err)
		}
	}
	type routing struct {
		Destinations  []string `json:"destinations"`
		UpdateRouting struct {
			Destinations []string `json:"destinations"`
		} `json:"update_routing"`
	}
	type jobList struct {
		Jobs []routingJobResponse `json:"jobs"`
	}
	checkJob := func(role string, job routingJobResponse, wantShown, wantMissing []string) {
		t.Helper()
		if !slices.Equal(job.Job.NotificationDestinations, wantShown) || !slices.Equal(job.MissingNotificationDestinations, wantMissing) {
			t.Fatalf("%s: job routing = %v, missing %v; want %v, missing %v", role, job.Job.NotificationDestinations, job.MissingNotificationDestinations, wantShown, wantMissing)
		}
	}
	for role := range users {
		var job routingJobResponse
		call(role, http.MethodGet, "/api/v1/jobs/"+record.ID, "", http.StatusOK, &job)
		checkJob(role, job, shown, missing)
		var list jobList
		call(role, http.MethodGet, "/api/v1/jobs", "", http.StatusOK, &list)
		if len(list.Jobs) != 1 {
			t.Fatalf("%s: jobs = %#v", role, list)
		}
		checkJob(role, list.Jobs[0], shown, missing)
		if role == store.RoleViewer {
			continue // may not read the destinations
		}
		var options struct {
			UpdateRouting struct {
				Destinations []string `json:"destinations"`
			} `json:"update_routing"`
		}
		call(role, http.MethodGet, "/api/v1/notifications/options", "", http.StatusOK, &options)
		if !slices.Equal(options.UpdateRouting.Destinations, shown) {
			t.Fatalf("%s: update routing = %v, want %v", role, options.UpdateRouting.Destinations, shown)
		}
	}

	// A client that still sends a digest gets the ID back, and the destination
	// that it names is the one that changes.
	const password = `"password":"administrator password"`
	var saving routing
	updateRouting := "/api/v1/notifications/update-routing"
	call(store.RoleAdministrator, http.MethodPut, updateRouting, fmt.Sprintf(`{"destinations":[%q],%s}`, saved[0], password), http.StatusOK, &saving)
	if !slices.Equal(saving.Destinations, []string{currentID}) {
		t.Fatalf("saved update routing = %v, want %v", saving.Destinations, currentID)
	}
	call(store.RoleAdministrator, http.MethodPatch, updateRouting, fmt.Sprintf(`{"destination_id":%q,"enabled":false,%s}`, saved[0], password), http.StatusOK, &saving)
	if len(saving.Destinations) != 0 {
		t.Fatalf("update routing after its last destination was turned off = %v", saving.Destinations)
	}
	var refused any
	call(store.RoleAdministrator, http.MethodPut, updateRouting, fmt.Sprintf(`{"destinations":[%q],%s}`, saved[1], password), http.StatusBadRequest, &refused)
	call(store.RoleAdministrator, http.MethodPatch, updateRouting, fmt.Sprintf(`{"destination_id":%q,"enabled":true,%s}`, saved[2], password), http.StatusBadRequest, &refused)

	// The saved routing is shown without digests when the destinations cannot
	// be read, or when there is no notifier.
	unread := []string{"file:removed"}
	value := (&Server{}).addNotificationRouting(ctx, nil, map[string]any{"job": fromConfig(record.Job)})
	if selection := value["job"].(jobPayload).NotificationDestinations; selection == nil || !slices.Equal(*selection, unread) {
		t.Fatalf("job routing without a notifier = %v, want %v", selection, unread)
	}
	if _, err := db.DB.Exec(`DROP TABLE managed_notifications`); err != nil {
		t.Fatal(err)
	}
	for role := range users {
		var job routingJobResponse
		call(role, http.MethodGet, "/api/v1/jobs/"+record.ID, "", http.StatusOK, &job)
		checkJob(role, job, unread, nil)
		var list jobList
		call(role, http.MethodGet, "/api/v1/jobs", "", http.StatusOK, &list)
		checkJob(role, list.Jobs[0], unread, nil)
	}
}
