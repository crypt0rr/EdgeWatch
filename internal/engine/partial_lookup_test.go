package engine

import (
	"slices"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// onlyFamilyOf is the snapshot of a scan whose lookup of dualStackTarget failed
// for the other address family.
func onlyFamilyOf(address string, exposed ...int) model.Snapshot {
	exposure := map[int][]string{}
	for _, port := range exposed {
		exposure[port] = []string{address}
	}
	snapshot := dualStackSnapshot(exposure)
	snapshot.DNS[dualStackTarget] = []string{address}
	snapshot.Units[0].Addresses = []string{address}
	snapshot.Hosts = slices.DeleteFunc(snapshot.Hosts, func(host model.HostObservation) bool { return host.Address != address })
	snapshot.TargetFailures = []model.TargetCoverageFailure{{Target: dualStackTarget, Reason: model.TargetFailurePartialLookup}}
	return snapshot
}

// finalizeSnapshot processes a scan as FinalizeManagedScanWithOptions does.
func finalizeSnapshot(t *testing.T, state *model.JobState, job config.Job, id string, snapshot model.Snapshot) (model.Scan, []string) {
	t.Helper()
	result := dualStackScan(id, job, snapshot)
	confirmPartialLookups(state, &result.Snapshot)
	MarkIncompleteScan(&result)
	events, _, err := processSuccessWithChanges(state, job, result)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, event := range events {
		types = append(types, event.Type)
	}
	return result, types
}

func TestPartialLookupOfAKnownFamilyIsIncomplete(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.DNSComparisonAddressSensitive, config.DNSComparisonAggregate} {
		for _, test := range []struct {
			name     string
			answered string
			missing  string
		}{
			{"AAAA fails", dualStackV4, dualStackV6},
			{"A fails", dualStackV6, dualStackV4},
		} {
			t.Run(mode+" "+test.name, func(t *testing.T) {
				t.Parallel()
				job := dualStackJob(mode)
				state := dualStackState(dualStackSnapshot(exposure{22: bothAddresses}), job)
				// 443 opened on the address whose lookup then fails.
				if _, types := finalizeSnapshot(t, &state, job, "opened", dualStackSnapshot(exposure{22: bothAddresses, 443: {test.missing}})); !slices.Equal(types, []string{"changes-detected"}) {
					t.Fatalf("443 opens: events = %v", types)
				}
				open := incidentKeys(state)
				if len(open) != 1 {
					t.Fatalf("443 opens: incidents = %v", open)
				}
				result, types := finalizeSnapshot(t, &state, job, "partial", onlyFamilyOf(test.answered, 22))
				if result.Status != "incomplete" || !strings.Contains(result.Error, dualStackTarget) {
					t.Fatalf("partial lookup: status %q, error %q; want an incomplete scan that names the target", result.Status, result.Error)
				}
				if slices.Contains(types, "changes-recovered") || slices.Contains(types, "changes-detected") || !slices.Equal(incidentKeys(state), open) {
					t.Fatalf("partial lookup: events = %v, incidents = %v; want the open incident only", types, incidentKeys(state))
				}
				// The next lookup answers both families, and 443 is closed.
				if result, types := finalizeSnapshot(t, &state, job, "closed", dualStackSnapshot(exposure{22: bothAddresses})); result.Status != "success" || !slices.Contains(types, "changes-recovered") || len(state.Incidents) != 0 {
					t.Fatalf("443 closes: status %q, events = %v, incidents = %v", result.Status, types, incidentKeys(state))
				}
			})
		}
	}
}

// A name whose AAAA lookup always fails and that never had an IPv6 address must
// get a baseline, report its changes, and recover them.
func TestPartialLookupOfAnUnknownFamilyIsComplete(t *testing.T) {
	t.Parallel()
	job := dualStackJob("")
	state := model.JobState{
		Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{},
		Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{},
		FingerprintCandidates: map[string]model.ValueCount{},
	}
	for _, step := range []struct {
		name    string
		exposed []int
		event   string
	}{
		{"baseline", []int{22}, "baseline-complete"},
		{"opened", []int{22, 443}, "changes-detected"},
		{"closed", []int{22}, "changes-recovered"},
	} {
		result, types := finalizeSnapshot(t, &state, job, step.name, onlyFamilyOf(dualStackV4, step.exposed...))
		if result.Status != "success" || !slices.Contains(types, step.event) {
			t.Fatalf("%s: status %q (%s), events = %v; want %s", step.name, result.Status, result.Error, types, step.event)
		}
	}
	if state.Baseline == nil || !slices.Equal(state.Baseline.DNS[dualStackTarget], []string{dualStackV4}) {
		t.Fatalf("baseline = %#v, want the IPv4 address", state.Baseline)
	}
}

// An address that appeared after the baseline is known from its findings, so a
// failed lookup of its family does not recover them.
func TestPartialLookupKeepsFindingsOnAnAddressOutsideTheBaseline(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		confirmations int
		exposed       exposure
	}{
		"open port":                 {1, exposure{22: {dualStackV4}, 443: {dualStackV6}}},
		"unconfirmed port":          {2, exposure{22: {dualStackV4}, 443: {dualStackV6}}},
		"address without open port": {1, exposure{22: {dualStackV4}}},
	} {
		job := dualStackJob(config.DNSComparisonAddressSensitive)
		job.Change.Confirmations = test.confirmations
		baseline := onlyFamilyOf(dualStackV4, 22)
		baseline.TargetFailures = nil
		state := dualStackState(baseline, job)
		finalizeSnapshot(t, &state, job, "appeared", dualStackSnapshot(test.exposed))
		tracked := len(state.Incidents) + len(state.Pending)
		if tracked == 0 {
			t.Fatalf("%s: the new address was not reported", name)
		}
		result, types := finalizeSnapshot(t, &state, job, "partial", onlyFamilyOf(dualStackV4, 22))
		if result.Status != "incomplete" || slices.Contains(types, "changes-recovered") || len(state.Incidents)+len(state.Pending) != tracked {
			t.Fatalf("%s: status %q, events = %v, incidents = %v, pending = %v", name, result.Status, types, incidentKeys(state), state.Pending)
		}
	}
}

// Another target can make the scan incomplete. The name whose IPv6 lookup
// failed is still covered, so its closed port is reported and only the other
// target is named.
func TestPartialLookupOfAnUnknownFamilyInAnIncompleteScan(t *testing.T) {
	t.Parallel()
	const other = "192.0.2.77"
	job := dualStackJob("")
	withOther := func(snapshot model.Snapshot, status, reason string) model.Snapshot {
		snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: other, Protocol: "tcp", Ports: "22,443"})
		snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{Address: other, Status: status, StatusReason: reason, Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: status, StatusReason: reason}}})
		if status == "up" {
			snapshot.Units = append(snapshot.Units, model.Unit{Target: other, Protocol: "tcp", Addresses: []string{other}, Ports: []model.PortState{{Port: 22, State: "open"}}})
		}
		return snapshot
	}
	state := dualStackState(withOther(onlyFamilyOf(dualStackV4, 22, 443), "up", "user-set"), job)
	result, _ := finalizeSnapshot(t, &state, job, "timeout", withOther(onlyFamilyOf(dualStackV4, 22), "unreachable", "nmap-host-timeout"))
	if want := "Scan incomplete: scan coverage did not complete for " + other; result.Status != "incomplete" || result.Error != want {
		t.Fatalf("status %q, error %q; want %q", result.Status, result.Error, want)
	}
	if got := incidentKeys(state); !slices.Equal(got, []string{portKey(443)}) {
		t.Fatalf("incidents = %v, want the closed port of the name only", got)
	}
}

// Nothing can be open on an address of the scanner's own network that does not
// answer the request for its link address, so such a scan is complete, and a
// host that is switched off closes its ports.
func TestAddressWithoutALinkResponseIsComplete(t *testing.T) {
	t.Parallel()
	const live, silent = "192.0.2.20", "192.0.2.21"
	job := config.NormalizeJob(config.Job{
		Name: "local", Targets: []string{live, silent}, MaxExpandedHosts: 4,
		UDP:      &config.Protocol{Ports: "53"},
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	})
	observe := func(answering ...string) model.Snapshot {
		var snapshot model.Snapshot
		for _, address := range []string{live, silent} {
			unit := model.Unit{Target: address, Protocol: "udp", Addresses: []string{address}}
			status, reason := "unknown", model.StatusReasonNoLinkResponse
			if slices.Contains(answering, address) {
				status, reason = "up", "user-set"
				unit.Ports = []model.PortState{{Port: 53, State: "open"}}
			}
			snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: address, Protocol: "udp", Ports: "53"})
			snapshot.Units = append(snapshot.Units, unit)
			snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{Address: address, Status: status, StatusReason: reason, Protocols: []model.ProtocolObservation{{Protocol: "udp", Status: status, StatusReason: reason}}})
		}
		return snapshot
	}
	state := model.JobState{
		Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{},
		Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{},
		FingerprintCandidates: map[string]model.ValueCount{},
	}
	if result, types := finalizeSnapshot(t, &state, job, "baseline", observe(live)); result.Status != "success" || !slices.Equal(types, []string{"baseline-complete"}) {
		t.Fatalf("baseline: status %q (%s), events = %v", result.Status, result.Error, types)
	}
	if result, types := finalizeSnapshot(t, &state, job, "answers", observe(live, silent)); result.Status != "success" || !slices.Contains(types, "changes-detected") {
		t.Fatalf("a host appears: status %q (%s), events = %v", result.Status, result.Error, types)
	}
	if result, types := finalizeSnapshot(t, &state, job, "gone", observe(live)); result.Status != "success" || !slices.Contains(types, "changes-recovered") || len(state.Incidents) != 0 {
		t.Fatalf("the host leaves: status %q (%s), events = %v, incidents = %v", result.Status, result.Error, types, incidentKeys(state))
	}
}
