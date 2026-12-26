package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/engine"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// The service of a host changes, and then the host is taken out of use. After
// the outage is accepted, no incident is left that cannot be accepted.
func TestAcceptedDownHostLeavesNoServiceIncident(t *testing.T) {
	t.Parallel()
	const address = "192.0.2.10"
	//nolint:contextcheck // the shared test fixture owns its background setup context.
	server, db, admin := newUsersTestServer(t)
	ctx := t.Context()
	assumeAlive := false
	job := config.NormalizeJob(config.Job{
		Name: "ssh", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{address}, AssumeAlive: &assumeAlive,
		TCP:      &config.Protocol{Ports: "22", Mode: "connect", ServiceDetection: true},
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	})
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	finalize := &engine.Engine{Store: db}
	scans := 0
	// scan returns the keys of the detected changes. An empty service means that
	// the host is down.
	scan := func(service string) []string {
		t.Helper()
		scans++
		snapshot := model.Snapshot{
			Scopes: []model.Scope{{Target: address, Protocol: "tcp", Ports: "22", ServiceDetection: true}},
			Hosts:  []model.HostObservation{{Address: address, SourceTargets: []string{address}, Status: "unreachable", StatusReason: "no-response", Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "unreachable", StatusReason: "no-response", DiscoveryState: "down"}}}},
		}
		if service != "" {
			snapshot.Units = []model.Unit{{Target: address, Protocol: "tcp", Addresses: []string{address}, Ports: []model.PortState{{Port: 22, State: "open", Service: service, Evidence: []string{address}}}}}
			snapshot.Hosts = []model.HostObservation{{Address: address, SourceTargets: []string{address}, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "up", DiscoveryState: "up", Ports: []model.PortObservation{{Port: 22, State: "open"}}}}}}
		}
		result := model.Scan{ID: fmt.Sprintf("scan-%d", scans), JobID: record.ID, JobRevision: record.Revision, Job: record.Job.Name, Status: "success", ConfigHash: record.Job.SecurityHash(), Snapshot: snapshot, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
		events, err := finalize.FinalizeManagedScan(ctx, record.ID, record.Job, &result, nil)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, event := range events {
			if event.Type == "changes-recovered" {
				t.Fatalf("scan %d reports a recovery: %#v", scans, event)
			}
			if event.Type != "changes-detected" {
				continue
			}
			for _, change := range event.Changes {
				keys = append(keys, change.Key)
			}
		}
		slices.Sort(keys)
		return keys
	}
	runtime := func() model.JobState {
		t.Helper()
		state, err := defaultTenant(db).RuntimeState(context.WithoutCancel(ctx), record.ID)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	const host, port, service = "host|" + address, "port|" + address + "|tcp|22", "service|" + address + "|tcp|22"
	expect := func(step string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: detected %q, want %q", step, got, want)
		}
	}
	scan("ssh | OpenSSH | 9.0")
	expect("the banner changes", scan("ssh | OpenSSH | 9.9"), service)
	expect("the host goes down", scan(""), host)

	state := runtime()
	hostChange, serviceChange := state.Incidents[host].Change, state.Incidents[service].Change
	body, err := json.Marshal(incidentActionRequest{Key: host, ExpectedChange: &hostChange})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	path := record.ID + "/incidents/accept"
	server.jobRoute(response, scanHandlerRequest(http.MethodPost, "/api/v1/jobs/"+path, string(body)), admin, defaultTenantStore(server), path)
	if response.Code != http.StatusNoContent {
		t.Fatalf("accept the host change = %d: %s", response.Code, response.Body.String())
	}
	if incidents := runtime().Incidents; len(incidents) != 0 {
		t.Fatalf("incidents after the host change was accepted = %#v", incidents)
	}
	events, err := defaultTenant(db).ListJobEvents(ctx, record.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "incident-accepted" || !slices.Equal(events[0].Changes, []model.Change{hostChange, serviceChange}) {
		t.Fatalf("accepted event = %#v", events)
	}
	expect("the host stays down", scan(""))
	expect("the host returns", scan("ssh | OpenSSH | 9.9"), host, port, service)
}
