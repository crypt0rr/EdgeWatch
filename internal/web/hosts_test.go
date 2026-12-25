package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/app"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

func TestBaselineHostExplorerReturnsDetailedAndFilteredHosts(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	job := config.NormalizeJob(config.Job{Name: "host-test", Schedule: "0 * * * *", Targets: []string{"198.51.100.0/30"}, TCP: &config.Protocol{Ports: "22,443", Mode: "syn"}})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scan := model.Scan{ID: "host-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name, StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: record.Job.SecurityHash(), Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.1", AddressFamily: "IPv4", SourceTargets: []string{"198.51.100.0/30"}, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22,443", ScannedPortCount: 2, Ports: []model.PortObservation{{Port: 443, State: "open"}}}}}, {Address: "2001:db8::1", AddressFamily: "IPv6", SourceTargets: []string{"router.example"}, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1}}}}}}
	if err := db.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(db).ApproveRuntime(ctx, record.ID, record.Job.Name, scan); err != nil {
		t.Fatal(err)
	}
	recordRequest := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts?protocol=tcp&has_open_ports=true", nil)
	recorder := httptest.NewRecorder()
	server.jobRoute(recorder, recordRequest, store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		DataQuality string        `json:"data_quality"`
		Hosts       []hostSummary `json:"hosts"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.DataQuality != "detailed" || len(response.Hosts) != 1 || response.Hosts[0].Address != "198.51.100.1" {
		t.Fatalf("unexpected host response: %#v", response)
	}

	detailRequest := httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts/198.51.100.1", nil)
	detailRecorder := httptest.NewRecorder()
	server.jobRoute(detailRecorder, detailRequest, store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts/198.51.100.1")
	if detailRecorder.Code != http.StatusOK || !bytes.Contains(detailRecorder.Body.Bytes(), []byte(`"open"`)) {
		t.Fatalf("unexpected detail response %d: %s", detailRecorder.Code, detailRecorder.Body.String())
	}

	// Widen the live job scope after the scan. Historical evidence must retain
	// the expression and detection settings captured by that scan rather than
	// being rewritten from the current job revision.
	changed := record.Job
	changed.TCP = &config.Protocol{Ports: "1-65535", Mode: record.Job.TCP.Mode, ServiceDetection: record.Job.TCP.ServiceDetection}
	if _, _, err := defaultTenant(db).UpdateJob(ctx, record.ID, record.Revision, changed, true, false, true); err != nil {
		t.Fatal(err)
	}
	historicalRecorder := httptest.NewRecorder()
	server.jobRoute(historicalRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.1", nil), store.Session{}, defaultTenantStore(server), record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.1")
	if historicalRecorder.Code != http.StatusOK {
		t.Fatalf("historical detail after scope edit status %d: %s", historicalRecorder.Code, historicalRecorder.Body.String())
	}
	var historical struct {
		Host model.HostObservation `json:"host"`
	}
	if err := json.Unmarshal(historicalRecorder.Body.Bytes(), &historical); err != nil {
		t.Fatal(err)
	}
	if len(historical.Host.Protocols) != 1 || historical.Host.Protocols[0].ScannedPorts != "22,443" || historical.Host.Protocols[0].ScannedPortCount != 2 {
		t.Fatalf("historical scope was overwritten: %#v", historical.Host.Protocols)
	}
}

func TestAcceptedIncidentUsesMutatedRuntimeBaselineForHostListAndDetail(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	job := config.NormalizeJob(config.Job{Name: "accepted-host", Schedule: "0 * * * *", Targets: []string{"198.51.100.1"}, TCP: &config.Protocol{Ports: "22,443", Mode: "syn"}})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scan := model.Scan{
		ID: "accepted-baseline-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
		StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: record.Job.SecurityHash(),
		Snapshot: model.Snapshot{
			Units:  []model.Unit{{Target: "198.51.100.1", Protocol: "tcp", Addresses: []string{"198.51.100.1"}, Ports: []model.PortState{{Port: 22, State: "open"}}}},
			Scopes: []model.Scope{{Target: "198.51.100.1", Protocol: "tcp", Ports: "22,443"}},
			Hosts:  []model.HostObservation{{Address: "198.51.100.1", SourceTargets: []string{"198.51.100.1"}, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22,443", ScannedPortCount: 2, Ports: []model.PortObservation{{Port: 22, State: "open"}}}}}},
		},
	}
	if err := db.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(db).ApproveRuntime(ctx, record.ID, record.Job.Name, scan); err != nil {
		t.Fatal(err)
	}
	key := "port|198.51.100.1|tcp|443"
	if _, err := db.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Incidents[key] = model.Incident{Change: model.Change{Key: key, Kind: "port", Target: "198.51.100.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "critical"}}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(db).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, key, store.AuditEntry{}); err != nil {
		t.Fatal(err)
	}

	listRecorder := httptest.NewRecorder()
	server.jobRoute(listRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts", nil), store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts")
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("baseline host list status %d: %s", listRecorder.Code, listRecorder.Body.String())
	}
	var listResponse struct {
		Hosts []hostSummary `json:"hosts"`
	}
	if err := json.Unmarshal(listRecorder.Body.Bytes(), &listResponse); err != nil {
		t.Fatal(err)
	}
	if len(listResponse.Hosts) != 1 || listResponse.Hosts[0].OpenPorts != 2 {
		t.Fatalf("accepted baseline list = %#v", listResponse.Hosts)
	}
	// The accepted incident makes the baseline modified, so searches use the
	// projected overlay. Indexed trigram searches cover partial addresses and
	// positive port evidence.
	for _, query := range []string{"198", "443"} {
		searchRecorder := httptest.NewRecorder()
		server.jobRoute(searchRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts?q="+query, nil), store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts")
		if searchRecorder.Code != http.StatusOK {
			t.Fatalf("baseline host search q=%s status %d: %s", query, searchRecorder.Code, searchRecorder.Body.String())
		}
		var searchResponse struct {
			Hosts []hostSummary `json:"hosts"`
		}
		if err := json.Unmarshal(searchRecorder.Body.Bytes(), &searchResponse); err != nil {
			t.Fatal(err)
		}
		if len(searchResponse.Hosts) != 1 || searchResponse.Hosts[0].Address != "198.51.100.1" {
			t.Fatalf("baseline host search q=%s = %#v", query, searchResponse.Hosts)
		}
	}
	shortSearchRecorder := httptest.NewRecorder()
	server.jobRoute(shortSearchRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts?q=22", nil), store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts")
	if shortSearchRecorder.Code != http.StatusBadRequest {
		t.Fatalf("short baseline search status %d: %s", shortSearchRecorder.Code, shortSearchRecorder.Body.String())
	}

	detailRecorder := httptest.NewRecorder()
	server.jobRoute(detailRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/baseline/hosts/198.51.100.1", nil), store.Session{}, defaultTenantStore(server), record.ID+"/baseline/hosts/198.51.100.1")
	if detailRecorder.Code != http.StatusOK {
		t.Fatalf("baseline host detail status %d: %s", detailRecorder.Code, detailRecorder.Body.String())
	}
	var detailResponse struct {
		Host model.HostObservation `json:"host"`
	}
	if err := json.Unmarshal(detailRecorder.Body.Bytes(), &detailResponse); err != nil {
		t.Fatal(err)
	}
	if len(detailResponse.Host.Protocols) != 1 || len(detailResponse.Host.Protocols[0].Ports) != 2 {
		t.Fatalf("accepted baseline detail = %#v", detailResponse.Host)
	}

	// Historical host pages must expose the same current expectation as the
	// baseline explorer. The source scan remains immutable, but accepted
	// runtime overlays are authoritative for the expected field.
	historicalRecorder := httptest.NewRecorder()
	server.jobRoute(historicalRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.1", nil), store.Session{}, defaultTenantStore(server), record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.1")
	if historicalRecorder.Code != http.StatusOK {
		t.Fatalf("historical host detail status %d: %s", historicalRecorder.Code, historicalRecorder.Body.String())
	}
	var historicalResponse struct {
		Expected model.HostObservation `json:"expected"`
	}
	if err := json.Unmarshal(historicalRecorder.Body.Bytes(), &historicalResponse); err != nil {
		t.Fatal(err)
	}
	if len(historicalResponse.Expected.Protocols) != 1 || len(historicalResponse.Expected.Protocols[0].Ports) != 2 {
		t.Fatalf("historical accepted baseline = %#v", historicalResponse.Expected)
	}
}

func TestHostSearchRejectsShortAndOversizedQueriesAtAPI(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, query := range []string{"1", "ab", strings.Repeat("x", store.MaxHostSearchQueryRunes+1)} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q="+query, nil).WithContext(ctx)
		recorder := httptest.NewRecorder()
		server.listHosts(recorder, request, defaultTenantStore(server))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("inventory search length %d status %d: %s", len([]rune(query)), recorder.Code, recorder.Body.String())
		}
		scanRecorder := httptest.NewRecorder()
		server.renderScanHosts(scanRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/scans/scan/hosts?q="+query, nil), defaultTenantStore(server), "", "job", model.ScanSummary{ID: "scan"})
		if scanRecorder.Code != http.StatusBadRequest {
			t.Errorf("scan search length %d status %d: %s", len([]rune(query)), scanRecorder.Code, scanRecorder.Body.String())
		}
	}
}

func TestHistoricalHostUsesAcceptedPortAndServiceRemovals(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	job := config.NormalizeJob(config.Job{Name: "accepted-removal-host", Schedule: "0 * * * *", Targets: []string{"198.51.100.20"}, TCP: &config.Protocol{Ports: "25,80", Mode: "connect", ServiceDetection: true}})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scan := model.Scan{
		ID: "accepted-removal-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name,
		StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: record.Job.SecurityHash(),
		Snapshot: model.Snapshot{
			Units: []model.Unit{{
				Target: "198.51.100.20", Protocol: "tcp", Addresses: []string{"198.51.100.20"},
				Ports: []model.PortState{{Port: 25, State: "open", Service: "smtp"}, {Port: 80, State: "open", Service: "http"}},
			}},
			Scopes: []model.Scope{{Target: "198.51.100.20", Protocol: "tcp", Ports: "25,80", ServiceDetection: true}},
			Hosts: []model.HostObservation{{
				Address: "198.51.100.20", SourceTargets: []string{"198.51.100.20"}, Status: "up",
				Protocols: []model.ProtocolObservation{{
					Protocol: "tcp", ScanType: "tcp connect", ScannedPorts: "25,80", ScannedPortCount: 2, ServiceDetection: true,
					Ports: []model.PortObservation{{Port: 25, State: "open", Service: &model.ServiceObservation{Product: "smtp"}}, {Port: 80, State: "open", Service: &model.ServiceObservation{Product: "http"}}},
				}},
			}},
		},
	}
	if err := db.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(db).ApproveRuntime(ctx, record.ID, record.Job.Name, scan); err != nil {
		t.Fatal(err)
	}
	portKey := "port|198.51.100.20|tcp|25"
	serviceKey := "service|198.51.100.20|tcp|25"
	_, err = db.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Incidents[portKey] = model.Incident{Change: model.Change{Key: portKey, Kind: "port", Target: "198.51.100.20", Protocol: "tcp", Port: 25, Old: "open", New: "not-open", Severity: "info"}, ScanID: scan.ID}
		state.Incidents[serviceKey] = model.Incident{Change: model.Change{Key: serviceKey, Kind: "service", Target: "198.51.100.20", Protocol: "tcp", Port: 25, Old: "smtp", New: "not-open", Severity: "info"}, ScanID: scan.ID}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A service/port pair from the same scan is one operator decision. The
	// selected service row removes both related changes atomically, so the
	// historical expected view cannot retain the old positive port.
	events, err := defaultTenant(db).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, serviceKey, store.AuditEntry{})
	if err != nil {
		t.Fatalf("accept service removal = %v", err)
	}
	if len(events) != 1 || len(events[0].Changes) != 2 {
		t.Fatalf("grouped removal events = %#v", events)
	}
	if _, err := defaultTenant(db).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, portKey, store.AuditEntry{}); !errors.Is(err, store.ErrIncidentNotFound) {
		t.Fatalf("stale port removal error = %v", err)
	}

	recorder := httptest.NewRecorder()
	server.jobRoute(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/jobs/"+record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.20", nil), store.Session{}, defaultTenantStore(server), record.ID+"/scans/"+scan.ID+"/hosts/198.51.100.20")
	if recorder.Code != http.StatusOK {
		t.Fatalf("historical removal detail status %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Expected model.HostObservation `json:"expected"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Expected.Protocols) != 1 || len(response.Expected.Protocols[0].Ports) != 1 || response.Expected.Protocols[0].Ports[0].Port != 80 {
		t.Fatalf("historical removal expectation = %#v", response.Expected)
	}
}

func TestAllHostsReturnsLatestSuccessfulResultPerAddress(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	job := config.NormalizeJob(config.Job{Name: "global-hosts", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.0/30"}, TCP: &config.Protocol{Ports: "22,443", Mode: "syn"}})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := model.Scan{ID: "old-host-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name, StartedAt: now.Add(-time.Minute), FinishedAt: now.Add(-time.Minute), Status: "success", ConfigHash: record.Job.SecurityHash(), Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.1", Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 22, State: "open"}}}}}}}}
	latest := model.Scan{ID: "latest-host-scan", JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name, StartedAt: now, FinishedAt: now, Status: "success", ConfigHash: record.Job.SecurityHash(), Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.1", SourceTargets: []string{"router.example"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 443, State: "open"}}}}}, {Address: "198.51.100.222", SourceTargets: []string{"switch-222.example"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "443", ScannedPortCount: 1}}}, {Address: "2001:db8::1", Protocols: []model.ProtocolObservation{{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1}}}}}}
	for _, scan := range []model.Scan{old, latest} {
		if err := db.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q=198.51.100.1&protocol=tcp", nil)
	recorder := httptest.NewRecorder()
	server.listHosts(recorder, req, defaultTenantStore(server))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Hosts []allHostSummary `json:"hosts"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 1 || response.Hosts[0].ScanID != latest.ID || response.Hosts[0].OpenPorts != 1 || response.Hosts[0].SourceTargets[0] != "router.example" {
		t.Fatalf("unexpected global host response: %#v", response.Hosts)
	}
	queryRequest := httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q=222", nil)
	queryRecorder := httptest.NewRecorder()
	server.listHosts(queryRecorder, queryRequest, defaultTenantStore(server))
	if queryRecorder.Code != http.StatusOK {
		t.Fatalf("query status %d: %s", queryRecorder.Code, queryRecorder.Body.String())
	}
	response = struct {
		Hosts []allHostSummary `json:"hosts"`
	}{}
	if err := json.Unmarshal(queryRecorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 1 || response.Hosts[0].Address != "198.51.100.222" {
		t.Fatalf("query returned unrelated hosts: %#v", response.Hosts)
	}
	jobRecorder := httptest.NewRecorder()
	server.listHosts(jobRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q=global-hosts", nil), defaultTenantStore(server))
	if jobRecorder.Code != http.StatusOK {
		t.Fatalf("job search status %d: %s", jobRecorder.Code, jobRecorder.Body.String())
	}
	response = struct {
		Hosts []allHostSummary `json:"hosts"`
	}{}
	if err := json.Unmarshal(jobRecorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 3 {
		t.Fatalf("job search returned %d hosts, want all three hosts in the matching job: %#v", len(response.Hosts), response.Hosts)
	}
	for _, host := range response.Hosts {
		if host.Job != "global-hosts" {
			t.Fatalf("job search returned a different job: %#v", response.Hosts)
		}
	}
}

func TestAllHostsNamesTheOtherJobsThatCoverAnAddress(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	const shared, alone, legacy = "198.51.100.40", "198.51.100.41", "198.51.100.42"
	now := time.Now().UTC().Truncate(time.Second)
	jobIDs := map[string]string{}
	// The newest scan is the UDP job's. The jobs behind it are older by one
	// minute each, and there are more of them than a host names.
	names := []string{"udp-hourly", "tcp-daily", "third", "fourth", "fifth", "sixth", "seventh"}
	for age, name := range names {
		record, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: name, Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.40/30"}, TCP: &config.Protocol{Ports: "22", Mode: "syn"}}))
		if err != nil {
			t.Fatal(err)
		}
		jobIDs[name] = record.ID
		protocols := []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22,443", ScannedPortCount: 2, Ports: []model.PortObservation{{Port: 22, State: "open"}, {Port: 443, State: "open"}}}}
		hosts := []model.HostObservation{}
		switch name {
		case "udp-hourly":
			protocols = []model.ProtocolObservation{{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 53, State: "open|filtered"}}}}
			hosts = append(hosts, model.HostObservation{Address: alone, Protocols: protocols})
		case "tcp-daily":
			hosts = append(hosts, model.HostObservation{Address: legacy, Protocols: protocols})
		}
		finished := now.Add(-time.Duration(age) * time.Minute)
		scan := model.Scan{ID: name + "-scan", JobID: record.ID, JobRevision: record.Revision, Job: name, StartedAt: finished, FinishedAt: finished, Status: "success", Snapshot: model.Snapshot{Hosts: append(hosts, model.HostObservation{Address: shared, Protocols: protocols})}}
		if err := db.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	list := func(query string) map[string]allHostSummary {
		t.Helper()
		recorder := httptest.NewRecorder()
		server.listHosts(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts"+query, nil), defaultTenantStore(server))
		var response struct {
			Hosts []allHostSummary `json:"hosts"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); recorder.Code != http.StatusOK || err != nil {
			t.Fatalf("host list = %d, %v: %s", recorder.Code, err, recorder.Body.String())
		}
		byAddress := map[string]allHostSummary{}
		for _, host := range response.Hosts {
			byAddress[host.Address] = host
		}
		return byAddress
	}
	check := func(hosts map[string]allHostSummary) {
		t.Helper()
		host := hosts[shared]
		if host.Job != "udp-hourly" || host.OtherJobsTotal != 6 || len(host.OtherJobs) != maxHostOtherJobs {
			t.Fatalf("shared address = job %q with %d of %d other jobs", host.Job, len(host.OtherJobs), host.OtherJobsTotal)
		}
		for index, job := range host.OtherJobs {
			name := names[index+1]
			want := hostJobSummary{JobID: jobIDs[name], Job: name, ScanID: name + "-scan", ScannedAt: now.Add(-time.Duration(index+1) * time.Minute), Protocols: []hostJobPortsSummary{{Protocol: "tcp", OpenPorts: 2}}}
			if !reflect.DeepEqual(job, want) {
				t.Errorf("other job %d = %+v, want %+v", index, job, want)
			}
		}
	}

	hosts := list("")
	check(hosts)
	if host := hosts[alone]; host.Job != "udp-hourly" || host.OtherJobsTotal != 0 || host.OtherJobs != nil {
		t.Fatalf("an address of one job names other jobs: %+v", host)
	}
	// The filter reads the newest result, which has no TCP coverage.
	if filtered := list("?protocol=tcp"); len(filtered) != 1 || filtered[legacy].Job != "tcp-daily" {
		t.Fatalf("TCP hosts = %+v", filtered)
	}

	// The list also names them when it merges scans from before the host
	// index, which it builds from the snapshots in memory.
	if _, err := db.DB.ExecContext(ctx, `DELETE FROM scan_hosts WHERE scan_id='seventh-scan'`); err != nil {
		t.Fatal(err)
	}
	merged := list("")
	if host := merged[shared]; host.OtherJobsTotal != 5 || len(host.OtherJobs) != maxHostOtherJobs || host.OtherJobs[0].Job != "tcp-daily" {
		t.Fatalf("merged list = %+v", host)
	}
}

func TestAllHostsSeparatesArchivedJobsAfterActiveHosts(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	archivedJob, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "archived-host", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.40"}, TCP: &config.Protocol{Ports: "22", Mode: "syn"}}))
	if err != nil {
		t.Fatal(err)
	}
	activeJob, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "active-host", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.41"}, TCP: &config.Protocol{Ports: "22", Mode: "syn"}}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, item := range []struct {
		job store.JobRecord
		id  string
		ip  string
	}{
		{job: archivedJob, id: "archived-host-scan", ip: "198.51.100.40"},
		{job: activeJob, id: "active-host-scan", ip: "198.51.100.41"},
	} {
		scan := model.Scan{ID: item.id, JobID: item.job.ID, JobRevision: item.job.Revision, Job: item.job.Job.Name, StartedAt: now, FinishedAt: now, Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: item.ip, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22", ScannedPortCount: 1}}}}}}
		if err := db.System().SaveScan(ctx, scan); err != nil {
			t.Fatal(err)
		}
	}
	if err := defaultTenant(db).SetJobArchived(ctx, archivedJob.ID, true); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	server.listHosts(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil), defaultTenantStore(server))
	if recorder.Code != http.StatusOK {
		t.Fatalf("host list status = %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Hosts []allHostSummary `json:"hosts"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 2 || response.Hosts[0].Address != "198.51.100.41" || response.Hosts[0].Archived || response.Hosts[1].Address != "198.51.100.40" || !response.Hosts[1].Archived {
		t.Fatalf("host archive ordering = %#v", response.Hosts)
	}
}

func TestAllHostsMergesIndexedAndLegacySuccessfulScans(t *testing.T) {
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
	server := NewServer(a, db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	job, err := defaultTenant(db).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "indexed-job", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"198.51.100.10"}, TCP: &config.Protocol{Ports: "22", Mode: "connect"}}))
	if err != nil {
		t.Fatal(err)
	}
	when := time.Unix(500, 0).UTC()
	indexed := model.Scan{ID: "indexed-mixed", JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: when, FinishedAt: when, Status: "success", Snapshot: model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.10", SourceTargets: []string{"198.51.100.10"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", ScannedPorts: "22", ScannedPortCount: 1, Ports: []model.PortObservation{{Port: 22, State: "open"}}}}}}}}
	if err := db.System().SaveScan(ctx, indexed); err != nil {
		t.Fatal(err)
	}
	legacy := model.Scan{ID: "legacy-mixed", Job: "legacy-job", StartedAt: when.Add(-time.Minute), FinishedAt: when.Add(-time.Minute), Status: "success", Snapshot: model.Snapshot{Scopes: []model.Scope{{Target: "legacy.example", Protocol: "tcp", Ports: "80"}}, Units: []model.Unit{{Target: "legacy.example", Protocol: "tcp", Addresses: []string{"198.51.100.11"}, Ports: []model.PortState{{Port: 80, State: "open", Service: "legacy-http"}}}}}}
	if err := db.System().SaveScan(ctx, legacy); err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	server.listHosts(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil), defaultTenantStore(server))
	if recorder.Code != http.StatusOK {
		t.Fatalf("host list status = %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Hosts []allHostSummary `json:"hosts"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 2 || response.Hosts[0].Address != "198.51.100.10" || response.Hosts[1].Address != "198.51.100.11" || !response.Hosts[1].Legacy {
		t.Fatalf("mixed host projection = %#v", response.Hosts)
	}
	queryRecorder := httptest.NewRecorder()
	server.listHosts(queryRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q=legacy.example", nil), defaultTenantStore(server))
	if queryRecorder.Code != http.StatusOK {
		t.Fatalf("legacy query status = %d: %s", queryRecorder.Code, queryRecorder.Body.String())
	}
	response = struct {
		Hosts []allHostSummary `json:"hosts"`
	}{}
	if err := json.Unmarshal(queryRecorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 1 || response.Hosts[0].Address != "198.51.100.11" {
		t.Fatalf("legacy query result = %#v", response.Hosts)
	}
	serviceRecorder := httptest.NewRecorder()
	server.listHosts(serviceRecorder, httptest.NewRequest(http.MethodGet, "/api/v1/hosts?q=legacy-http", nil), defaultTenantStore(server))
	if serviceRecorder.Code != http.StatusOK {
		t.Fatalf("legacy service query status = %d: %s", serviceRecorder.Code, serviceRecorder.Body.String())
	}
	response = struct {
		Hosts []allHostSummary `json:"hosts"`
	}{}
	if err := json.Unmarshal(serviceRecorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Hosts) != 1 || response.Hosts[0].Address != "198.51.100.11" {
		t.Fatalf("legacy service query result = %#v", response.Hosts)
	}
}

func TestSummaryForHostCollapsesChunkedProtocolObservations(t *testing.T) {
	t.Parallel()
	host := model.HostObservation{
		Address: "198.51.100.10",
		Protocols: []model.ProtocolObservation{
			{Protocol: "tcp", ScannedPorts: "1-4096", ScannedPortCount: 4096, Ports: []model.PortObservation{{Port: 22, State: "open"}}},
			{Protocol: "tcp", ScannedPorts: "4097-8192", ScannedPortCount: 4096, Ports: []model.PortObservation{{Port: 443, State: "open|filtered"}}},
			{Protocol: "udp", ScannedPorts: "53", ScannedPortCount: 1},
		},
	}
	summary := summaryForHost(host, false)
	if len(summary.Protocols) != 2 {
		t.Fatalf("protocol summaries = %#v, want one TCP and one UDP record", summary.Protocols)
	}
	if summary.OpenPorts != 1 || summary.OpenFilteredPorts != 1 {
		t.Fatalf("positive port counts = %d open, %d open|filtered", summary.OpenPorts, summary.OpenFilteredPorts)
	}
	for _, protocol := range summary.Protocols {
		if protocol.Protocol == "tcp" && protocol.OpenPorts != 1 {
			t.Fatalf("TCP summary = %#v", protocol)
		}
	}
}

func TestSummaryForHostUsesRDAPSpecialUseVisibilityPolicy(t *testing.T) {
	t.Parallel()
	tests := []struct {
		address string
		want    string
	}{
		{address: "8.8.8.8", want: "public"},
		{address: "2001:4860:4860::8888", want: "public"},
		{address: "100.64.0.1", want: "non_public"},
		{address: "192.0.2.1", want: "non_public"},
		{address: "198.18.0.1", want: "non_public"},
		{address: "::ffff:192.168.1.1", want: "non_public"},
		{address: "2001:db8::1", want: "non_public"},
		{address: "not-an-ip", want: "unknown"},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			if got := summaryForHost(model.HostObservation{Address: test.address}, false).Visibility; got != test.want {
				t.Fatalf("visibility = %q, want %q", got, test.want)
			}
		})
	}
}
