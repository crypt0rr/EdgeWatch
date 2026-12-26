package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

func TestAcceptIncidentUpdatesBaselineAndRecordsAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-incident"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	key := "port|127.0.0.1|tcp|443"
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Scopes: []model.Scope{{Target: "127.0.0.1", Protocol: "tcp", Ports: "1-65535"}}}
		state.Incidents[key] = model.Incident{Change: model.Change{Key: key, Kind: "port", Target: "127.0.0.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "critical"}, ScanID: "scan-2", OpenedAt: now, LastSeenAt: now}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, key, AuditEntry{Action: "incident.accepted", Detail: record.ID + ":" + key})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "incident-accepted" {
		t.Fatalf("accept events = %#v", events)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Incidents) != 0 || len(state.Baseline.Units) != 1 || len(state.Baseline.Units[0].Ports) != 1 || state.Baseline.Units[0].Ports[0].Port != 443 {
		t.Fatalf("accepted state = %#v", state)
	}
	var audits int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_audit WHERE action=?`, "incident.accepted").Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 1 {
		t.Fatalf("audit rows = %d, want 1", audits)
	}
	if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, key, AuditEntry{Action: "incident.accepted", Detail: "stale"}); !errors.Is(err, ErrIncidentNotFound) {
		t.Fatalf("stale acceptance error = %v", err)
	}
}

func TestAcceptHostDownIncidentUpdatesExpectedBaselineState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-host-down"))
	if err != nil {
		t.Fatal(err)
	}
	address := "192.0.2.44"
	key := "host|" + address
	change := model.Change{Key: key, Kind: "host", Target: address, Old: "up", New: "down", Severity: "warning"}
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{
			Scopes:     []model.Scope{{Target: address, Protocol: "tcp", Ports: "443"}},
			Units:      []model.Unit{{Target: address, Protocol: "tcp", Addresses: []string{address}, Ports: []model.PortState{{Port: 443, State: "open"}}}},
			Hosts:      []model.HostObservation{{Address: address, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "up", DiscoveryState: "up", Ports: []model.PortObservation{{Port: 443, State: "open"}}}}}},
			HostStates: []model.HostState{{Address: address, State: "up"}},
		}
		state.Incidents[key] = model.Incident{Change: change, ScanID: "scan-down", OpenedAt: time.Now().UTC(), LastSeenAt: time.Now().UTC()}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if events, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, key, AuditEntry{Action: "incident.accepted", Detail: record.ID + ":" + key}); err != nil {
		t.Fatalf("accept host-down incident: events=%#v err=%v", events, err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Incidents) != 0 || state.Baseline == nil || len(state.Baseline.HostStates) != 1 || state.Baseline.HostStates[0] != (model.HostState{Address: address, State: "down"}) {
		t.Fatalf("accepted host-state baseline = %#v", state)
	}
	if len(state.Baseline.Units) != 1 || len(state.Baseline.Units[0].Ports) != 0 {
		t.Fatalf("accepted down host retained baseline ports: %#v", state.Baseline.Units)
	}
	if len(state.Baseline.Hosts) != 1 || state.Baseline.Hosts[0].Status != "unreachable" || state.Baseline.Hosts[0].Protocols[0].DiscoveryState != "down" {
		t.Fatalf("accepted down host evidence = %#v", state.Baseline.Hosts)
	}
}

func TestIncidentActionsQueueNotificationOutboxAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("incident-outbox"))
	if err != nil {
		t.Fatal(err)
	}
	key := "port|127.0.0.1|tcp|443"
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Scopes: []model.Scope{{Target: "127.0.0.1", Protocol: "tcp", Ports: "443"}}}
		state.Incidents[key] = model.Incident{Change: model.Change{Key: key, Kind: "port", Target: "127.0.0.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "critical"}, ScanID: "scan-1"}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).AcceptIncidentWithOutboxAndAudit(ctx, record.ID, record.Job.Name, key, []string{"destination"}, AuditEntry{Action: "incident.accepted", Detail: "incident-outbox"}); err != nil {
		t.Fatal(err)
	}
	var events, deliveries int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE type=?`, "incident-accepted").Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE destination=?`, "destination").Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if events != 1 || deliveries != 1 {
		t.Fatalf("incident notification persistence = events %d, deliveries %d", events, deliveries)
	}
}

func TestAcceptIncidentDiscardsPausedScanCycle(t *testing.T) {
	t.Parallel()
	ctx, s, record, plan := cycleFixture(t)
	acceptKey := "port|192.0.2.1|tcp|1"
	suppressKey := "port|192.0.2.1|tcp|2"
	if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Scopes: []model.Scope{{Target: "192.0.2.1", Protocol: "tcp", Ports: "1-2"}}}
		state.Incidents[acceptKey] = model.Incident{Change: model.Change{Key: acceptKey, Kind: "port", Target: "192.0.2.1", Protocol: "tcp", Port: 1, Old: "not-open", New: "open", Severity: "critical"}, ScanID: "scan-1"}
		state.Incidents[suppressKey] = model.Incident{Change: model.Change{Key: suppressKey, Kind: "port", Target: "192.0.2.1", Protocol: "tcp", Port: 2, Old: "not-open", New: "open", Severity: "critical"}, ScanID: "scan-1"}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	epoch, err := defaultTenant(s).RuntimeBaselineEpoch(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	cycle, err := s.System().CreateScanCycle(ctx, ScanCycleRecord{JobID: record.ID, Job: record.Job.Name, JobRevision: record.Revision, ConfigHash: record.Job.SecurityHash(), ExecutionHash: record.Job.ExecutionHash(), BaselineEpoch: epoch, Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().StartScanCycleAttempt(ctx, cycle.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().PauseScanCycle(ctx, cycle.ID, false, "scan timed out"); err != nil {
		t.Fatal(err)
	}

	// Suppression leaves the comparison baseline untouched, so paused
	// progress stays valid.
	if _, err := defaultTenant(s).SuppressIncidentWithAudit(ctx, record.ID, record.Job.Name, suppressKey, AuditEntry{Action: "incident.suppressed", Detail: suppressKey}); err != nil {
		t.Fatal(err)
	}
	if got, err := defaultTenant(s).GetScanCycle(ctx, cycle.ID); err != nil || got.Status != "paused" {
		t.Fatalf("cycle after suppression = %#v, %v", got, err)
	}

	if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, acceptKey, AuditEntry{Action: "incident.accepted", Detail: acceptKey}); err != nil {
		t.Fatal(err)
	}
	got, err := defaultTenant(s).GetScanCycle(ctx, cycle.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "discarded" || got.LastError != "incident accepted" || got.FinishedAt.IsZero() {
		t.Fatalf("cycle after accept = status %q last_error %q finished_at %v", got.Status, got.LastError, got.FinishedAt)
	}
	var units int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_cycle_units WHERE cycle_id=?`, cycle.ID).Scan(&units); err != nil {
		t.Fatal(err)
	}
	if units != 0 {
		t.Fatalf("discarded cycle retained %d work units", units)
	}
	if _, err := defaultTenant(s).GetActiveScanCycle(ctx, record.ID); !errors.Is(err, ErrNoScanCycle) {
		t.Fatalf("active cycle after accept = %v, want ErrNoScanCycle", err)
	}
}

func TestSuppressIncidentStoresOneScanWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("suppress-incident"))
	if err != nil {
		t.Fatal(err)
	}
	key := "port|127.0.0.1|tcp|443"
	incident := model.Incident{Change: model.Change{Key: key, Kind: "port", Target: "127.0.0.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "critical"}, ScanID: "scan-2", Addresses: []string{"192.0.2.10", "2001:db8::10"}}
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Incidents[key] = incident
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := defaultTenant(s).SuppressIncidentWithAudit(ctx, record.ID, record.Job.Name, key, AuditEntry{Action: "incident.suppressed", Detail: record.ID + ":" + key})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "incident-suppressed" {
		t.Fatalf("suppress events = %#v", events)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Incidents) != 0 || state.Suppressed[key] != 1 {
		t.Fatalf("suppressed state = %#v", state)
	}
	if state.SuppressedChanges[key].Key != key {
		t.Fatalf("suppressed change = %#v", state.SuppressedChanges[key])
	}
	if !slices.Equal(state.SuppressedAddresses[key], incident.Addresses) {
		t.Fatalf("suppressed addresses = %q", state.SuppressedAddresses[key])
	}
}

// A new or cleared baseline forgets the suppressed findings, and what the job
// knows about them.
func TestNewBaselineForgetsSuppressedFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("new-baseline"))
	if err != nil {
		t.Fatal(err)
	}
	name, now := record.Job.Name, time.Now().UTC()
	scan := model.Scan{ID: "scan-1", JobID: record.ID, JobRevision: record.Revision, Job: name, Status: "success", ConfigHash: record.Job.SecurityHash(), StartedAt: now, FinishedAt: now}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	const key = "port|edge.example|tcp|443"
	seed := func(state *model.JobState) ([]model.Event, error) {
		state.Suppressed = map[string]int{key: 1}
		state.SuppressedChanges = map[string]model.Change{key: {Key: key}}
		state.SuppressedAddresses = map[string][]string{key: {"192.0.2.10"}}
		return nil, nil
	}
	tenant := defaultTenant(s)
	for _, test := range []struct {
		name   string
		seed   func() ([]model.Event, error)
		action func() ([]model.Event, error)
		state  func() (model.JobState, error)
	}{
		{
			"reset", func() ([]model.Event, error) { return s.System().UpdateRuntime(ctx, record.ID, seed) },
			func() ([]model.Event, error) { return tenant.ResetRuntime(ctx, record.ID, name) },
			func() (model.JobState, error) { return tenant.RuntimeState(ctx, record.ID) },
		},
		{
			"approve", func() ([]model.Event, error) { return s.System().UpdateRuntime(ctx, record.ID, seed) },
			func() ([]model.Event, error) { return tenant.ApproveRuntime(ctx, record.ID, name, scan) },
			func() (model.JobState, error) { return tenant.RuntimeState(ctx, record.ID) },
		},
		{
			"reset of a job in config.yaml", func() ([]model.Event, error) { return s.System().UpdateState(ctx, name, seed) },
			func() ([]model.Event, error) { return s.System().ResetBaseline(ctx, name) },
			func() (model.JobState, error) { return tenant.State(ctx, name) },
		},
		{
			"approval for a job in config.yaml", func() ([]model.Event, error) { return s.System().UpdateState(ctx, name, seed) },
			func() ([]model.Event, error) { return s.System().Approve(ctx, name, scan) },
			func() (model.JobState, error) { return tenant.State(ctx, name) },
		},
	} {
		if _, err := test.seed(); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if state, err := test.state(); err != nil || len(state.SuppressedAddresses) != 1 {
			t.Fatalf("%s: seeded state = %#v, %v", test.name, state, err)
		}
		if _, err := test.action(); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		state, err := test.state()
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if len(state.Suppressed) != 0 || len(state.SuppressedChanges) != 0 || len(state.SuppressedAddresses) != 0 {
			t.Fatalf("%s: suppressed %v, changes %v, addresses %v", test.name, state.Suppressed, state.SuppressedChanges, state.SuppressedAddresses)
		}
	}
}

func TestIncidentActionsRejectStaleExpectedChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("stale-incident-action"))
	if err != nil {
		t.Fatal(err)
	}
	key := "port|127.0.0.1|tcp|443"
	reviewed := model.Change{Key: key, Kind: "port", Target: "127.0.0.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "critical"}
	if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Scopes: []model.Scope{{Target: "127.0.0.1", Protocol: "tcp", Ports: "443"}}}
		state.Incidents[key] = model.Incident{Change: reviewed, ScanID: "scan-1"}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate a newer scan changing the observed value while the original
	// confirmation dialog is still open.
	current := reviewed
	current.New = "not-open"
	if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Incidents[key] = model.Incident{Change: current, ScanID: "scan-2"}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	expectation := &IncidentExpectation{Change: reviewed}
	if _, err := defaultTenant(s).AcceptIncidentWithExpectedOutboxAndAudit(ctx, record.ID, record.Job.Name, key, expectation, nil, AuditEntry{}); !errors.Is(err, ErrIncidentConflict) {
		t.Fatalf("stale acceptance error = %v", err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := state.Incidents[key].Change.New; got != current.New {
		t.Fatalf("stale acceptance mutated incident to %q", got)
	}
	if _, err := defaultTenant(s).SuppressIncidentWithExpectedOutboxAndAudit(ctx, record.ID, record.Job.Name, key, expectation, nil, AuditEntry{}); !errors.Is(err, ErrIncidentConflict) {
		t.Fatalf("stale suppression error = %v", err)
	}
	state, err = defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Incidents[key]; !ok {
		t.Fatal("stale suppression removed the current incident")
	}
}

func TestAcceptRelatedPortAndServiceRemovalsInEitherOrder(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"port", "service"} {
		t.Run(first+"-first", func(t *testing.T) {
			ctx := context.Background()
			s := openTestStore(t)
			record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-related-removals-"+first))
			if err != nil {
				t.Fatal(err)
			}
			portKey := "port|192.0.2.10|tcp|25"
			serviceKey := "service|192.0.2.10|tcp|25"
			changePort := model.Change{Key: portKey, Kind: "port", Target: "192.0.2.10", Protocol: "tcp", Port: 25, Old: "open", New: "not-open", Severity: "info"}
			changeService := model.Change{Key: serviceKey, Kind: "service", Target: "192.0.2.10", Protocol: "tcp", Port: 25, Old: "smtp", New: "not-open", Severity: "info"}
			_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
				state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.10", Protocol: "tcp", Ports: []model.PortState{{Port: 25, State: "open", Service: "smtp"}}}}}
				state.Incidents[portKey] = model.Incident{Change: changePort, ScanID: "scan-1"}
				state.Incidents[serviceKey] = model.Incident{Change: changeService, ScanID: "scan-1"}
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			firstKey := portKey
			secondKey := serviceKey
			if first == "service" {
				firstKey, secondKey = serviceKey, portKey
			}
			events, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, firstKey, AuditEntry{Action: "incident.accepted", Detail: record.ID + ":" + firstKey})
			if err != nil {
				t.Fatalf("accept %s change = %v", first, err)
			}
			if len(events) != 1 || len(events[0].Changes) != 2 {
				t.Fatalf("grouped acceptance events = %#v", events)
			}
			if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, secondKey, AuditEntry{Action: "incident.accepted", Detail: "stale"}); !errors.Is(err, ErrIncidentNotFound) {
				t.Fatalf("stale related acceptance error = %v", err)
			}
			state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(state.Incidents) != 0 || len(state.Baseline.Units) != 1 || len(state.Baseline.Units[0].Ports) != 0 {
				t.Fatalf("related removals state = %#v", state)
			}
		})
	}
}

func TestAcceptIncidentDoesNotFoldUnrelatedScanOrServiceChanges(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-related-guard"))
	if err != nil {
		t.Fatal(err)
	}
	portKey := "port|192.0.2.12|tcp|25"
	serviceKey := "service|192.0.2.12|tcp|25"
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.12", Protocol: "tcp", Ports: []model.PortState{{Port: 25, State: "open", Service: "smtp"}}}}}
		state.Incidents[portKey] = model.Incident{Change: model.Change{Key: portKey, Kind: "port", Target: "192.0.2.12", Protocol: "tcp", Port: 25, Old: "open", New: "not-open"}, ScanID: "scan-new"}
		state.Incidents[serviceKey] = model.Incident{Change: model.Change{Key: serviceKey, Kind: "service", Target: "192.0.2.12", Protocol: "tcp", Port: 25, Old: "smtp", New: "not-open"}, ScanID: "scan-old"}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, portKey, AuditEntry{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || len(events[0].Changes) != 1 {
		t.Fatalf("cross-scan acceptance grouped = %#v", events)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Incidents[serviceKey]; !ok {
		t.Fatal("service incident from another scan was accepted unexpectedly")
	}

}

func TestAcceptServiceChangeOnOpenPortRemainsIndependent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-service-independent"))
	if err != nil {
		t.Fatal(err)
	}
	portKey := "port|192.0.2.13|tcp|25"
	serviceKey := "service|192.0.2.13|tcp|25"
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.13", Protocol: "tcp", Ports: []model.PortState{{Port: 25, State: "open", Service: "smtp"}}}}}
		state.Incidents[serviceKey] = model.Incident{Change: model.Change{Key: serviceKey, Kind: "service", Target: "192.0.2.13", Protocol: "tcp", Port: 25, Old: "smtp", New: "postfix"}, ScanID: "scan-1"}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, serviceKey, AuditEntry{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || len(events[0].Changes) != 1 {
		t.Fatalf("service acceptance unexpectedly grouped = %#v", events)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Baseline.Units) != 1 || len(state.Baseline.Units[0].Ports) != 1 || state.Baseline.Units[0].Ports[0].Service != "postfix" {
		t.Fatalf("service acceptance changed port expectation = %#v", state.Baseline)
	}
	if _, ok := state.Incidents[portKey]; ok {
		t.Fatal("unexpected port incident was created")
	}
}

func TestAcceptServiceOnNewPortIncludesOpenPortIncident(t *testing.T) {
	t.Parallel()
	for _, portScanID := range []string{"scan-3", "scan-2"} {
		t.Run("port-from-"+portScanID, func(t *testing.T) {
			ctx := context.Background()
			s := openTestStore(t)
			record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-service-new-port-"+portScanID))
			if err != nil {
				t.Fatal(err)
			}
			portKey := "port|192.0.2.14|tcp|8080"
			serviceKey := "service|192.0.2.14|tcp|8080"
			portChange := model.Change{Key: portKey, Kind: "port", Target: "192.0.2.14", Protocol: "tcp", Port: 8080, Old: "not-open", New: "open", Severity: "critical"}
			serviceChange := model.Change{Key: serviceKey, Kind: "service", Target: "192.0.2.14", Protocol: "tcp", Port: 8080, Old: "not-open", New: "http", Severity: "warning"}
			_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
				state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.14", Protocol: "tcp", Ports: []model.PortState{{Port: 22, State: "open", Service: "ssh"}}}}}
				state.Incidents[portKey] = model.Incident{Change: portChange, ScanID: portScanID}
				state.Incidents[serviceKey] = model.Incident{Change: serviceChange, ScanID: "scan-3"}
				state.FingerprintCandidates[serviceKey] = model.ValueCount{Value: "http", Count: 1}
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			events, err := defaultTenant(s).AcceptIncidentWithExpectedOutboxAndAudit(ctx, record.ID, record.Job.Name, serviceKey, &IncidentExpectation{Change: serviceChange}, nil, AuditEntry{Action: "incident.accepted", Detail: record.ID + ":" + serviceKey})
			if err != nil {
				t.Fatalf("accept service on a new port: %v", err)
			}
			if len(events) != 1 || len(events[0].Changes) != 2 || events[0].Changes[0] != portChange || events[0].Changes[1] != serviceChange {
				t.Fatalf("service acceptance did not include the port it depends on: %#v", events)
			}
			if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, portKey, AuditEntry{}); !errors.Is(err, ErrIncidentNotFound) {
				t.Fatalf("port incident remained after its service was accepted: %v", err)
			}
			state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(state.Incidents) != 0 || len(state.FingerprintCandidates) != 0 || !state.BaselineModified {
				t.Fatalf("accepted runtime state = %#v", state)
			}
			ports := state.Baseline.Units[0].Ports
			if len(ports) != 2 || ports[1].Port != 8080 || ports[1].State != "open" || ports[1].Service != "http" {
				t.Fatalf("accepted baseline ports = %#v", ports)
			}
		})
	}
}

// A port accepted without its reported service keeps that service under
// normal comparison until an administrator decides on it. Accepting a service
// or the port's removal ends that decision, and a state change of a port that
// is already expected does not start one.
func TestAcceptIncidentRecordsServiceDecisionForPortAcceptedAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-port-service-decision"))
	if err != nil {
		t.Fatal(err)
	}
	change := func(kind string, port int, old, current string) model.Change {
		return model.Change{Key: fmt.Sprintf("%s|192.0.2.15|tcp|%d", kind, port), Kind: kind, Target: "192.0.2.15", Protocol: "tcp", Port: port, Old: old, New: current}
	}
	newPort := change("port", 8080, "not-open", "open")
	newService := change("service", 8080, "not-open", "http")
	stateChange := change("port", 443, "open|filtered", "open")
	removal := change("port", 25, "open", "not-open")
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.15", Protocol: "tcp", Ports: []model.PortState{
			{Port: 25, State: "open"}, {Port: 443, State: "open|filtered"},
		}}}}
		for _, tracked := range []model.Change{newPort, newService, stateChange, removal} {
			state.Incidents[tracked.Key] = model.Incident{Change: tracked, ScanID: "scan-2"}
		}
		// Left behind by an earlier acceptance of port 25 on its own.
		state.ServiceDecisionRequired = map[string]bool{"service|192.0.2.15|tcp|25": true}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	accept := func(key string) model.JobState {
		t.Helper()
		if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, key, AuditEntry{Action: "incident.accepted", Detail: record.ID + ":" + key}); err != nil {
			t.Fatalf("accept %s: %v", key, err)
		}
		state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	serviceKey := "service|192.0.2.15|tcp|8080"
	if state := accept(newPort.Key); !state.ServiceDecisionRequired[serviceKey] || len(state.ServiceDecisionRequired) != 2 {
		t.Fatalf("port accepted alone did not keep its service for a decision: %#v", state.ServiceDecisionRequired)
	}
	if state := accept(stateChange.Key); state.ServiceDecisionRequired["service|192.0.2.15|tcp|443"] {
		t.Fatalf("state change of an expected port required a service decision: %#v", state.ServiceDecisionRequired)
	}
	if state := accept(removal.Key); state.ServiceDecisionRequired["service|192.0.2.15|tcp|25"] {
		t.Fatalf("accepted port removal kept its service decision: %#v", state.ServiceDecisionRequired)
	}
	state := accept(newService.Key)
	if len(state.ServiceDecisionRequired) != 0 {
		t.Fatalf("accepted service kept its decision: %#v", state.ServiceDecisionRequired)
	}
	if ports := state.Baseline.Units[0].Ports; len(ports) != 2 || ports[0].Port != 443 || ports[0].State != "open" || ports[1].Port != 8080 || ports[1].Service != "http" {
		t.Fatalf("accepted baseline ports = %#v", ports)
	}

	// A baseline reset starts over, so no earlier decision survives it.
	if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.ServiceDecisionRequired = map[string]bool{serviceKey: true}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).ResetRuntime(ctx, record.ID, record.Job.Name); err != nil {
		t.Fatal(err)
	}
	if state, err := defaultTenant(s).RuntimeState(ctx, record.ID); err != nil || len(state.ServiceDecisionRequired) != 0 {
		t.Fatalf("reset kept service decisions: %#v, %v", state.ServiceDecisionRequired, err)
	}
}

func TestAcceptServiceOnMissingPortWithoutPortIncidentIsRejected(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-service-missing-port"))
	if err != nil {
		t.Fatal(err)
	}
	serviceKey := "service|192.0.2.15|tcp|8080"
	portKey := "port|192.0.2.15|tcp|8080"
	_, err = s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &model.Snapshot{Units: []model.Unit{{Target: "192.0.2.15", Protocol: "tcp", Ports: []model.PortState{{Port: 22, State: "open"}}}}}
		state.Incidents[serviceKey] = model.Incident{Change: model.Change{Key: serviceKey, Kind: "service", Target: "192.0.2.15", Protocol: "tcp", Port: 8080, Old: "not-open", New: "http"}, ScanID: "scan-1"}
		// A removal of the same port is not evidence that the port is open, so
		// it must never be folded into a service appearance.
		state.Incidents[portKey] = model.Incident{Change: model.Change{Key: portKey, Kind: "port", Target: "192.0.2.15", Protocol: "tcp", Port: 8080, Old: "open", New: "not-open"}, ScanID: "scan-1"}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, serviceKey, AuditEntry{}); !errors.Is(err, ErrUnsupportedIncidentChange) {
		t.Fatalf("service acceptance without an open port = %v, want unsupported change", err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Incidents) != 2 || len(state.Baseline.Units[0].Ports) != 1 {
		t.Fatalf("rejected acceptance changed runtime state = %#v", state)
	}
}

// Accepting that a host is down takes its ports out of the baseline, so the
// same decision ends the findings for the services of those ports.
func TestAcceptHostDownIncidentResolvesServicesOfRemovedPorts(t *testing.T) {
	t.Parallel()
	const down, live, name = "192.0.2.44", "192.0.2.45", "www.example"
	service := func(target string, port int) model.Change {
		change := model.Change{Kind: "service", Severity: "warning", Target: target, Protocol: "tcp", Port: port, Old: "nginx", New: "caddy"}
		change.Key = fingerprintCandidateKey(change)
		return change
	}
	host := model.Change{Key: "host|" + down, Kind: "host", Target: down, Old: "up", New: "down", Severity: "warning"}
	opened := model.Change{Key: "port|" + down + "|tcp|8080", Kind: "port", Severity: "critical", Target: down, Protocol: "tcp", Port: 8080, Old: "not-open", New: "open"}
	removed22, removed443, onDown := service(down, 22), service(down, 443), service(name, 8443)
	pending, suppressed := service(down, 25), service(down, 80)
	onBoth, other := service(name, 443), service(live, 443)

	ctx := context.Background()
	s := openTestStore(t)
	record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-host-down-services"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
		ports := func(addresses []string, ports ...int) (states []model.PortState) {
			for _, port := range ports {
				states = append(states, model.PortState{Port: port, State: "open", Service: "nginx", Evidence: addresses})
			}
			return states
		}
		state.Baseline = &model.Snapshot{
			DNS: map[string][]string{name: {down, live}},
			Units: []model.Unit{
				{Target: down, Protocol: "tcp", Addresses: []string{down}, Ports: ports([]string{down}, 22, 25, 80, 443)},
				{Target: live, Protocol: "tcp", Addresses: []string{live}, Ports: ports([]string{live}, 443)},
				{Target: name, Protocol: "tcp", Addresses: []string{down, live}, Ports: append(ports([]string{down, live}, 443), ports([]string{down}, 8443)...)},
			},
			HostStates: []model.HostState{{Address: down, State: "up"}, {Address: live, State: "up"}},
		}
		for _, change := range []model.Change{removed443, removed22, onDown, onBoth, other, opened, host} {
			state.Incidents[change.Key] = model.Incident{Change: change, ScanID: "scan-2"}
		}
		state.Pending[pending.Key] = model.Pending{Change: pending, Count: 1}
		state.Suppressed[suppressed.Key], state.SuppressedChanges[suppressed.Key] = 1, suppressed
		state.SetSuppressedAddresses(suppressed.Key, []string{down}, nil)
		state.FingerprintCandidates[removed22.Key] = model.ValueCount{Value: "caddy", Count: 1}
		state.ServiceDecisionRequired = map[string]bool{pending.Key: true, removed443.Key: true, onBoth.Key: true}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	events, err := defaultTenant(s).AcceptIncidentWithExpectedOutboxAndAudit(ctx, record.ID, record.Job.Name, host.Key, &IncidentExpectation{Change: host}, nil, AuditEntry{Action: "incident.accepted", Detail: host.Key})
	if err != nil {
		t.Fatal(err)
	}
	if want := []model.Change{host, removed22, removed443, onDown}; len(events) != 1 || !slices.Equal(events[0].Changes, want) || events[0].Message != "4 related incidents accepted into baseline" {
		t.Fatalf("accept events = %#v, want changes %#v", events, want)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The port of a service that another address still exposes stays in the
	// baseline, and an incident for an unexpected port can still be accepted.
	if got, want := slices.Sorted(maps.Keys(state.Incidents)), []string{opened.Key, other.Key, onBoth.Key}; !slices.Equal(got, want) {
		t.Fatalf("open incidents = %q, want %q", got, want)
	}
	if len(state.Pending) != 0 || len(state.Suppressed) != 0 || len(state.SuppressedChanges) != 0 || len(state.SuppressedAddresses) != 0 || len(state.FingerprintCandidates) != 0 {
		t.Fatalf("findings of removed ports are left in %#v", state)
	}
	if len(state.ServiceDecisionRequired) != 1 || !state.ServiceDecisionRequired[onBoth.Key] {
		t.Fatalf("service decisions = %v", state.ServiceDecisionRequired)
	}
	if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, onBoth.Key, AuditEntry{Action: "incident.accepted", Detail: onBoth.Key}); err != nil {
		t.Fatalf("accept the service that is still exposed: %v", err)
	}
}

// An address that an accepted DNS change removed can come back. While the job
// tracks that change, the port is expected there, so accepting that the other
// address is down does not end the findings for its service.
func TestAcceptedDownHostKeepsServicesOfAReturnedAddress(t *testing.T) {
	t.Parallel()
	const down, live, name = "192.0.2.44", "192.0.2.45", "www.example"
	ctx := context.Background()
	host := model.Change{Key: "host|" + down, Kind: "host", Target: down, Old: "up", New: "down"}
	back := model.Change{Key: "dns|" + name + "|" + live, Kind: "dns-added", Target: name, New: live}
	service := model.Change{Kind: "service", Target: name, Protocol: "tcp", Port: 443, Old: "nginx", New: "caddy"}
	service.Key = fingerprintCandidateKey(service)
	s := openTestStore(t)
	for index, test := range []struct {
		name  string
		track func(*model.JobState)
		ports int
	}{
		{"an open incident", func(state *model.JobState) { state.Incidents[back.Key] = model.Incident{Change: back} }, 1},
		{"a pending change", func(state *model.JobState) { state.Pending[back.Key] = model.Pending{Change: back, Count: 1} }, 1},
		{"a suppressed incident", func(state *model.JobState) {
			state.Suppressed[back.Key], state.SuppressedChanges[back.Key] = 1, back
		}, 1},
		{"no such change", func(*model.JobState) {}, 0},
	} {
		record, err := defaultTenant(s).CreateJob(ctx, testJob(fmt.Sprintf("returned-address-%d", index)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
			state.Baseline = &model.Snapshot{
				DNS:        map[string][]string{name: {down}},
				Units:      []model.Unit{{Target: name, Protocol: "tcp", Addresses: []string{down, live}, Ports: []model.PortState{{Port: 443, State: "open", Service: "nginx", Evidence: []string{down, live}}}}},
				HostStates: []model.HostState{{Address: down, State: "up"}},
			}
			state.Incidents[host.Key], state.Incidents[service.Key] = model.Incident{Change: host}, model.Incident{Change: service}
			test.track(state)
			return nil, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, host.Key, AuditEntry{Action: "incident.accepted", Detail: host.Key}); err != nil {
			t.Fatal(err)
		}
		state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, open := state.Incidents[service.Key]; open != (test.ports == 1) || len(state.Baseline.Units[0].Ports) != test.ports {
			t.Errorf("%s: the service incident is open: %t, and the baseline has %#v", test.name, open, state.Baseline.Units[0].Ports)
		}
	}
}

// Accepting that a host is down keeps the ports of a DNS name that the last
// compared scans saw on another address, also when no finding told it. A scan of
// a job that compares DNS answers reports every address of a port, so there only
// the answers count.
func TestAcceptedDownHostKeepsPortsOfTheLastScans(t *testing.T) {
	t.Parallel()
	const down, back, other, name = "192.0.2.44", "192.0.2.45", "192.0.2.46", "www.example"
	ctx := context.Background()
	host := model.Change{Key: "host|" + down, Kind: "host", Target: down, Old: "up", New: "down"}
	seen := func(answer, on []string) model.Snapshot {
		return model.Snapshot{
			DNS: map[string][]string{name: answer},
			Units: []model.Unit{
				{Target: name, Protocol: "tcp", Addresses: answer, Ports: []model.PortState{{Port: 443, State: "open", Evidence: on}, {Port: 8443, State: "open", Evidence: on}}},
				{Target: "new.example", Protocol: "tcp", Addresses: answer, Ports: []model.PortState{{Port: 443, State: "open", Evidence: on}}},
			},
		}
	}
	both, one := []string{down, back}, []string{down}
	s := openTestStore(t)
	for index, test := range []struct {
		name, mode string
		target     string
		evidence   []string
		scans      []model.Scan
		want       []string
	}{
		{"an aggregate job without scans", config.DNSComparisonAggregate, name, one, nil, nil},
		{"an aggregate job", config.DNSComparisonAggregate, name, one, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonBaselineEstablished, Snapshot: seen(both, []string{other})},
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
		}, []string{back}},
		{"an aggregate job after an incomplete scan", config.DNSComparisonAggregate, name, one, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
			{Status: "incomplete", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, []string{other})},
		}, []string{back, other}},
		{"scans that were not compared", config.DNSComparisonAggregate, name, one, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonNotCompared, Snapshot: seen(both, both)},
			{Status: "failed", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
		}, nil},
		{"a job that compares DNS answers", config.DNSComparisonAddressSensitive, name, one, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
		}, nil},
		{"an address that came back", config.DNSComparisonAddressSensitive, name, both, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(one, one)},
			{Status: "incomplete", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, []string{back})},
		}, []string{back}},
		{"an address that did not come back", config.DNSComparisonAddressSensitive, name, both, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(one, one)},
		}, nil},
		{"an address that left in an incomplete scan", config.DNSComparisonAddressSensitive, name, both, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
			{Status: "incomplete", Comparison: model.ScanComparisonCompared, Snapshot: seen(one, one)},
		}, nil},
		{"a job without a DNS name", config.DNSComparisonAggregate, down, one, []model.Scan{
			{Status: "success", Comparison: model.ScanComparisonCompared, Snapshot: seen(both, both)},
		}, nil},
	} {
		job := testJob(fmt.Sprintf("last-scans-%d", index))
		job.DNSComparisonMode = test.mode
		record, err := defaultTenant(s).CreateJob(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		for sequence, scan := range test.scans {
			scan.ID, scan.JobID, scan.JobRevision, scan.Job = fmt.Sprintf("%s-%d", record.ID, sequence), record.ID, record.Revision, record.Job.Name
			scan.StartedAt = time.Date(2026, 1, 2, 3, sequence, 0, 0, time.UTC)
			scan.FinishedAt = scan.StartedAt
			if err := s.System().SaveScan(ctx, scan); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
			state.Baseline = &model.Snapshot{
				Units: []model.Unit{{Target: test.target, Protocol: "tcp", Addresses: both, Ports: []model.PortState{{Port: 443, State: "open", Evidence: test.evidence}, {Port: 8443, State: "closed"}}}},
			}
			if test.target == name {
				state.Baseline.DNS = map[string][]string{name: one}
			}
			state.Incidents[host.Key] = model.Incident{Change: host}
			return nil, nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, host.Key, AuditEntry{Action: "incident.accepted", Detail: host.Key}); err != nil {
			t.Fatal(err)
		}
		state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(state.Baseline.Units) != 1 {
			t.Fatalf("%s: the baseline has %#v", test.name, state.Baseline.Units)
		}
		var got []string
		for _, port := range state.Baseline.Units[0].Ports {
			got = append(got, port.Evidence...)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: the baseline has the port on %q, want %q", test.name, got, test.want)
		}
	}
}
