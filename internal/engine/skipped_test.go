package engine

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
)

// withoutRoute returns the snapshot that the scanner records when the host
// has no route to the addresses.
func withoutRoute(snapshot model.Snapshot, addresses ...string) model.Snapshot {
	snapshot = cloneSnapshot(snapshot)
	for index := range snapshot.Units {
		var ports []model.PortState
		for _, port := range snapshot.Units[index].Ports {
			port.Evidence = slices.DeleteFunc(slices.Clone(port.Evidence), func(address string) bool { return slices.Contains(addresses, address) })
			if len(port.Evidence) > 0 {
				ports = append(ports, port)
			}
		}
		snapshot.Units[index].Ports = ports
	}
	for index := range snapshot.Hosts {
		host := &snapshot.Hosts[index]
		if !slices.Contains(addresses, host.Address) {
			continue
		}
		host.Status, host.StatusReason = "unreachable", model.StatusReasonNoRoute
		for index := range host.Protocols {
			protocol := host.Protocols[index]
			host.Protocols[index] = model.ProtocolObservation{Protocol: protocol.Protocol, Status: "unreachable", StatusReason: model.StatusReasonNoRoute, ScannedPorts: protocol.ScannedPorts, ScannedPortCount: protocol.ScannedPortCount}
		}
	}
	snapshot.Normalize()
	return snapshot
}

type exposure = map[int][]string

var bothAddresses = []string{dualStackV4, dualStackV6}

// finish processes a scan as FinalizeManagedScan does.
func finish(t *testing.T, state *model.JobState, job config.Job, id string, snapshot model.Snapshot) (model.Scan, []model.Event, []model.Change) {
	t.Helper()
	result := dualStackScan(id, job, snapshot)
	MarkIncompleteScan(&result)
	events, changes, err := processSuccessWithChanges(state, job, result)
	if err != nil {
		t.Fatal(err)
	}
	return result, events, changes
}

func incidentKeys(state model.JobState) []string {
	return slices.Sorted(maps.Keys(state.Incidents))
}

func portKey(port int) string { return fmt.Sprintf("port|%s|tcp|%d", dualStackTarget, port) }

// Each step is a scan of a name with an IPv4 and an IPv6 address. While the
// host has no route to the IPv6 address, the scan is complete for the rest of
// the name, and nothing the IPv6 address showed before may change.
func TestScanSkipsAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	type step struct {
		exposed  exposure
		routed   bool
		reported []string
		recovers []string
		open     []string
	}
	v4, v6 := []string{dualStackV4}, []string{dualStackV6}
	tests := []struct {
		name     string
		baseline exposure
		steps    []step
	}{
		{
			name:     "ports of the skipped address do not close",
			baseline: exposure{22: bothAddresses, 443: v6},
			steps: []step{
				{exposed: exposure{22: bothAddresses, 443: v6}},
				{exposed: exposure{22: bothAddresses, 443: v6}, routed: true},
			},
		},
		{
			name:     "every baseline port is on the skipped address",
			baseline: exposure{443: v6},
			steps: []step{
				{exposed: exposure{443: v6}},
				{exposed: exposure{443: v6}},
				{exposed: exposure{443: v6}, routed: true},
			},
		},
		{
			name:     "a port closes on the address that was scanned",
			baseline: exposure{22: v4, 443: bothAddresses},
			steps: []step{
				{exposed: exposure{22: v4, 443: v6}, reported: []string{portAddressChangeKey(443, dualStackV4)}, open: []string{portAddressChangeKey(443, dualStackV4)}},
				{exposed: exposure{22: v4, 443: v6}, routed: true, reported: []string{portAddressChangeKey(443, dualStackV4)}, open: []string{portAddressChangeKey(443, dualStackV4)}},
				{exposed: exposure{22: v4, 443: bothAddresses}, recovers: []string{portAddressChangeKey(443, dualStackV4)}},
			},
		},
		{
			name:     "a port that only the scanned address had closes",
			baseline: exposure{22: v4, 443: bothAddresses},
			steps: []step{
				{exposed: exposure{443: bothAddresses}, reported: []string{portKey(22)}, open: []string{portKey(22)}},
				{exposed: exposure{22: v4, 443: bothAddresses}, recovers: []string{portKey(22)}},
			},
		},
		{
			name:     "a port opens and closes on the scanned address",
			baseline: exposure{22: v4},
			steps: []step{
				{exposed: exposure{22: v4, 443: v4}, reported: []string{portKey(443)}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, recovers: []string{portKey(443)}},
			},
		},
		{
			name:     "a finding on the skipped address stays open",
			baseline: exposure{22: v4},
			steps: []step{
				{exposed: exposure{22: bothAddresses, 443: v6}, routed: true, reported: []string{portAddressChangeKey(22, dualStackV6), portKey(443)}, open: []string{portAddressChangeKey(22, dualStackV6), portKey(443)}},
				{exposed: exposure{22: bothAddresses, 443: v6}, open: []string{portAddressChangeKey(22, dualStackV6), portKey(443)}},
				{exposed: exposure{22: v4}, open: []string{portAddressChangeKey(22, dualStackV6), portKey(443)}},
				{exposed: exposure{22: v4}, routed: true, recovers: []string{portAddressChangeKey(22, dualStackV6), portKey(443)}},
			},
		},
		{
			name:     "a finding on both addresses stays open when the scanned one recovers",
			baseline: exposure{22: v4},
			steps: []step{
				{exposed: exposure{22: v4, 443: bothAddresses}, routed: true, reported: []string{portKey(443)}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, routed: true, recovers: []string{portKey(443)}},
			},
		},
		{
			name:     "a finding moved to the skipped address before the route was lost",
			baseline: exposure{22: v4},
			steps: []step{
				{exposed: exposure{22: v4, 443: v4}, routed: true, reported: []string{portKey(443)}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4, 443: v6}, routed: true, reported: []string{portKey(443)}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, routed: true, recovers: []string{portKey(443)}},
			},
		},
		{
			name:     "a baseline port also opens on the scanned address",
			baseline: exposure{443: v6},
			steps: []step{
				{exposed: exposure{443: bothAddresses}, reported: []string{portAddressChangeKey(443, dualStackV4)}, open: []string{portAddressChangeKey(443, dualStackV4)}},
			},
		},
		{
			name:     "a closed port reopens on the scanned address",
			baseline: exposure{22: v4, 443: bothAddresses},
			steps: []step{
				{exposed: exposure{22: v4}, routed: true, reported: []string{portKey(443)}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4}, open: []string{portKey(443)}},
				{exposed: exposure{22: v4, 443: v4}, recovers: []string{portKey(443)}},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := dualStackJob(config.DNSComparisonAddressSensitive)
			state := dualStackState(dualStackSnapshot(test.baseline), job)
			before := cloneSnapshot(*state.Baseline)
			for index, step := range test.steps {
				snapshot := dualStackSnapshot(step.exposed)
				if !step.routed {
					snapshot = withoutRoute(snapshot, dualStackV6)
				}
				result, events, changes := finish(t, &state, job, fmt.Sprintf("scan-%d", index), snapshot)
				if result.Status != "success" || result.Error != "" {
					t.Fatalf("step %d: status %q error %q, want success", index, result.Status, result.Error)
				}
				reported := changeKeys(changes)
				slices.Sort(reported)
				if !slices.Equal(reported, sorted(step.reported)) {
					t.Fatalf("step %d: changes = %q, want %q", index, reported, step.reported)
				}
				if got := sorted(recoveredChangeKeys(events)); !slices.Equal(got, sorted(step.recovers)) {
					t.Fatalf("step %d: recovered %q, want %q", index, got, step.recovers)
				}
				for _, event := range events {
					if !strings.HasPrefix(event.Type, "changes-") {
						t.Fatalf("step %d: event %#v", index, event)
					}
				}
				if got := incidentKeys(state); !slices.Equal(got, sorted(step.open)) {
					t.Fatalf("step %d: open incidents = %q, want %q", index, got, step.open)
				}
			}
			if !reflect.DeepEqual(state.Baseline.Units, before.Units) || !reflect.DeepEqual(state.Baseline.DNS, before.DNS) {
				t.Fatalf("baseline changed from %#v to %#v", before.Units, state.Baseline.Units)
			}
		})
	}
}

func sorted(values []string) []string {
	values = slices.Clone(values)
	slices.Sort(values)
	return values
}

// The scanner's own snapshots must behave the same, on the direct path and in
// a resumable cycle.
func TestScannedNameSkipsAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	n, observe := fakeDualStackScanner(t)
	job := dualStackJob("")
	routed := true
	n.SetRouteCheck(func(address string) bool { return routed || address != dualStackV6 })
	direct := func() model.Snapshot {
		snapshot, err := n.Scan(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	resumable := func() model.Snapshot {
		plan, err := n.Plan(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		var fragments []model.Snapshot
		for _, unit := range plan.Units {
			fragment, err := n.ScanWorkUnit(ctx, job, unit, nil)
			if err != nil {
				t.Fatal(err)
			}
			fragments = append(fragments, fragment)
		}
		return scanner.MergeWorkSnapshots(plan, fragments)
	}
	for name, run := range map[string]func() model.Snapshot{"direct": direct, "resumable": resumable} {
		routed = true
		observe("v4", "22", "")
		observe("v6", "22 443", "")
		state := model.JobState{Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{}, Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{}, FingerprintCandidates: map[string]model.ValueCount{}}
		if _, events, _ := finish(t, &state, job, "baseline", run()); len(events) != 1 || events[0].Type != "baseline-complete" {
			t.Fatalf("%s: baseline events = %#v", name, events)
		}
		routed = false
		if result, events, changes := finish(t, &state, job, "no-route", run()); result.Status != "success" || len(events) != 0 || len(changes) != 0 || len(state.Incidents) != 0 {
			t.Fatalf("%s: without a route: status %q (%s) events %#v changes %#v", name, result.Status, result.Error, events, changes)
		}
		observe("v4", "22 443", "")
		if _, _, changes := finish(t, &state, job, "opened", run()); !slices.Equal(changeKeys(changes), []string{portAddressChangeKey(443, dualStackV4)}) {
			t.Fatalf("%s: opened on IPv4: changes %#v", name, changes)
		}
		routed = true
		if _, _, changes := finish(t, &state, job, "routed", run()); !slices.Equal(changeKeys(changes), []string{portAddressChangeKey(443, dualStackV4)}) {
			t.Fatalf("%s: route returned: changes %#v", name, changes)
		}
	}
}

// literalSnapshot is the result for a job that lists both addresses itself.
func literalSnapshot(exposed exposure, scopes ...string) model.Snapshot {
	snapshot := model.Snapshot{}
	for _, scope := range scopes {
		snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: scope, Protocol: "tcp", Ports: "22,443"})
	}
	for _, address := range bothAddresses {
		unit := model.Unit{Target: address, Protocol: "tcp", Addresses: []string{address}}
		for port, on := range exposed {
			if slices.Contains(on, address) {
				unit.Ports = append(unit.Ports, model.PortState{Port: port, State: "open", Evidence: []string{address}})
			}
		}
		snapshot.Units = append(snapshot.Units, unit)
		snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{Address: address, SourceTargets: []string{address}, Status: "up", Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "up", DiscoveryState: "up", ScannedPorts: "22,443", ScannedPortCount: 2}}})
	}
	snapshot.Normalize()
	return snapshot
}

// An address that a job lists itself, and a name without any address that has
// a route, cannot be left out: the scan is incomplete and says why.
func TestScanWithoutRouteToARequiredAddressIsIncomplete(t *testing.T) {
	t.Parallel()
	const both = dualStackV4 + ", " + dualStackV6
	name := dualStackSnapshot(exposure{22: bothAddresses})
	alsoListed := cloneSnapshot(name)
	alsoListed.Scopes = append(alsoListed.Scopes, model.Scope{Target: dualStackV6, Protocol: "tcp", Ports: "22,443"})
	failedName := cloneSnapshot(name)
	failedName.TargetFailures = []model.TargetCoverageFailure{{Target: "missing.example", Reason: "lookup-failed"}}
	for _, test := range []struct {
		name     string
		snapshot model.Snapshot
		want     string
	}{
		{"listed IPv6 address", withoutRoute(literalSnapshot(exposure{22: bothAddresses}, dualStackV4, dualStackV6), dualStackV6), "Scan incomplete: no network route to " + dualStackV6},
		{"listed IPv4 address", withoutRoute(literalSnapshot(exposure{22: bothAddresses}, dualStackV4, dualStackV6), dualStackV4), "Scan incomplete: no network route to " + dualStackV4},
		{"listed networks", withoutRoute(literalSnapshot(exposure{22: bothAddresses}, "192.0.2.0/28", "2001:db8::/120"), dualStackV4, dualStackV6), "Scan incomplete: no network route to " + both},
		{"name without any route", withoutRoute(name, dualStackV4, dualStackV6), "Scan incomplete: no network route to " + both},
		{"address of a name that is also listed", withoutRoute(alsoListed, dualStackV6), "Scan incomplete: no network route to " + dualStackV6},
		{"another target failed", withoutRoute(failedName, dualStackV4, dualStackV6), "Scan incomplete: no network route to " + both + "; scan coverage did not complete for missing.example"},
		{"skipped address of a name, another target failed", withoutRoute(failedName, dualStackV6), "Scan incomplete: scan coverage did not complete for missing.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := dualStackJob(config.DNSComparisonAddressSensitive)
			state := model.JobState{Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{}, Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{}, FingerprintCandidates: map[string]model.ValueCount{}}
			result, events, changes := finish(t, &state, job, "incomplete", test.snapshot)
			if result.Status != "incomplete" || result.Error != test.want {
				t.Fatalf("status %q error %q, want incomplete %q", result.Status, result.Error, test.want)
			}
			if state.Baseline != nil || state.Candidate != nil || len(changes) != 0 {
				t.Fatalf("an incomplete scan became a baseline sample: %#v changes %#v", state, changes)
			}
			if len(events) != 1 || events[0].Type != "scan-incomplete" || events[0].Message != test.want {
				t.Fatalf("events = %#v", events)
			}
		})
	}
}

func TestIncompleteScanKeepsFindingsOnAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	scopes := bothAddresses
	state := dualStackState(literalSnapshot(exposure{22: bothAddresses}, scopes...), job)
	key := "port|" + dualStackV6 + "|tcp|443"
	opened := literalSnapshot(exposure{22: bothAddresses, 443: []string{dualStackV6}}, scopes...)
	if _, _, changes := finish(t, &state, job, "opened", opened); !slices.Equal(changeKeys(changes), []string{key}) {
		t.Fatalf("changes = %#v", changes)
	}
	// 443 also opens on the address that still has a route.
	lost := withoutRoute(literalSnapshot(exposure{22: bothAddresses, 443: []string{dualStackV4}}, scopes...), dualStackV6)
	onV4 := "port|" + dualStackV4 + "|tcp|443"
	result, events, changes := finish(t, &state, job, "lost", lost)
	if result.Status != "incomplete" || !slices.Equal(changeKeys(changes), []string{onV4}) || len(recoveredChangeKeys(events)) != 0 {
		t.Fatalf("status %q events %#v changes %#v", result.Status, events, changes)
	}
	if got := incidentKeys(state); !slices.Equal(got, sorted([]string{key, onV4})) || state.Incidents[key].RecoveryCount != 0 {
		t.Fatalf("incidents = %#v", state.Incidents)
	}
}

func TestBaselineLeavesOutAddressWithoutRoute(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	exposed := dualStackSnapshot(exposure{22: bothAddresses})
	state := model.JobState{Pending: map[string]model.Pending{}, Incidents: map[string]model.Incident{}, Suppressed: map[string]int{}, SuppressedChanges: map[string]model.Change{}, FingerprintCandidates: map[string]model.ValueCount{}}
	result, events, _ := finish(t, &state, job, "baseline", withoutRoute(exposed, dualStackV6))
	if result.Status != "success" || len(events) != 1 || events[0].Type != "baseline-complete" {
		t.Fatalf("status %q error %q events %#v", result.Status, result.Error, events)
	}
	if _, events, changes := finish(t, &state, job, "same", withoutRoute(exposed, dualStackV6)); len(events) != 0 || len(changes) != 0 {
		t.Fatalf("unchanged scan: events %#v changes %#v", events, changes)
	}
	// The baseline never saw the address, so its ports are news once it has
	// a route.
	if _, _, changes := finish(t, &state, job, "routed", exposed); !slices.Equal(changeKeys(changes), []string{portAddressChangeKey(22, dualStackV6)}) {
		t.Fatalf("first scan with a route: changes %#v", changes)
	}
}

// Pending and suppressed findings, and a host state, survive a scan that
// skipped their address.
func TestSkippedAddressKeepsTrackedFindings(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	job.Change.Confirmations = 2
	baseline := dualStackSnapshot(exposure{22: []string{dualStackV4}})
	exposed := dualStackSnapshot(exposure{22: bothAddresses, 443: []string{dualStackV6}})
	onV6, port443 := portAddressChangeKey(22, dualStackV6), portKey(443)

	state := dualStackState(baseline, job)
	finish(t, &state, job, "first", exposed)
	if state.Pending[onV6].Count != 1 || state.Pending[port443].Count != 1 || !slices.Equal(state.Pending[port443].Addresses, []string{dualStackV6}) {
		t.Fatalf("pending = %#v", state.Pending)
	}
	if _, events, changes := finish(t, &state, job, "skipped", withoutRoute(exposed, dualStackV6)); len(events) != 0 || len(changes) != 0 || state.Pending[onV6].Count != 1 || state.Pending[port443].Count != 1 {
		t.Fatalf("skipped address: events %#v changes %#v pending %#v", events, changes, state.Pending)
	}
	if _, _, changes := finish(t, &state, job, "second", exposed); len(changes) != 2 || !slices.Equal(incidentKeys(state), sorted([]string{onV6, port443})) || !slices.Equal(state.Incidents[port443].Addresses, []string{dualStackV6}) {
		t.Fatalf("second observation: changes %#v incidents %#v", changes, state.Incidents)
	}

	state = dualStackState(baseline, job)
	hostKey := "host|" + dualStackV6
	host := model.Change{Key: hostKey, Kind: "host", Target: dualStackV6, Address: dualStackV6, Old: "up", New: "down"}
	state.Incidents[hostKey] = model.Incident{Change: host}
	for key, change := range map[string]model.Change{
		onV6:    {Key: onV6, Kind: "port-address", Target: dualStackTarget, Protocol: "tcp", Port: 22, Address: dualStackV6, Old: "not-open", New: "open"},
		port443: {Key: port443, Kind: "port", Target: dualStackTarget, Protocol: "tcp", Port: 443, Old: "open", New: "not-open"},
	} {
		state.Suppressed[key], state.SuppressedChanges[key] = 1, change
	}
	// Without its change, only the key tells what is suppressed.
	delete(state.SuppressedChanges, port443)
	state.Baseline.Units[0].Ports = append(state.Baseline.Units[0].Ports, model.PortState{Port: 443, State: "open", Evidence: []string{dualStackV6}})
	for _, id := range []string{"skipped-1", "skipped-2"} {
		if _, events, changes := finish(t, &state, job, id, withoutRoute(exposed, dualStackV6)); len(events) != 0 || len(changes) != 0 {
			t.Fatalf("%s: events %#v changes %#v", id, events, changes)
		}
	}
	if state.Suppressed[onV6] != 1 || state.Suppressed[port443] != 1 || state.Incidents[hostKey].RecoveryCount != 0 || len(state.Incidents) != 1 {
		t.Fatalf("suppressed %#v incidents %#v", state.Suppressed, state.Incidents)
	}
}

// A name's service value joins the fingerprints of its addresses, and its
// port state is the strongest one, so both can change only because an address
// was skipped.
func TestSkippedAddressExplainsWeakerPortAndMissingFingerprint(t *testing.T) {
	t.Parallel()
	const nginx, caddy, other = "http | nginx | 1.27 |", "http | Caddy | 2 |", "http | Apache | 2.4 |"
	baseline := dualStackSnapshot(exposure{443: bothAddresses})
	baseline.Units[0].Ports[0].Service = caddy + model.ServiceFingerprintSeparator + nginx
	for index := range baseline.Scopes {
		baseline.Scopes[index].ServiceDetection = true
	}
	for _, test := range []struct {
		name, state, service string
		skip                 bool
		want                 []string
	}{
		{"fingerprint of the skipped address", "open", nginx, true, nil},
		{"new fingerprint", "open", other, true, []string{"service|edge.example|tcp|443"}},
		{"weaker state", "open|filtered", nginx, true, nil},
		{"address was scanned", "open|filtered", nginx, false, []string{portKey(443), "service|edge.example|tcp|443"}},
	} {
		current := cloneSnapshot(baseline)
		if test.skip {
			current = withoutRoute(current, dualStackV6)
		}
		current.Units[0].Ports[0].State, current.Units[0].Ports[0].Service = test.state, test.service
		if got := sorted(changeKeys(Diff(baseline, current, false))); !slices.Equal(got, sorted(test.want)) {
			t.Errorf("%s: changes = %q, want %q", test.name, got, test.want)
		}
	}
}

// Aggregate mode follows names whose addresses rotate: the skipped address of
// a later answer is not the one that the baseline saw.
func TestSkippedAddressOfARotatingName(t *testing.T) {
	t.Parallel()
	const rotated = "2001:db8::99"
	job := dualStackJob(config.DNSComparisonAggregate)
	state := dualStackState(dualStackSnapshot(exposure{22: bothAddresses, 443: []string{dualStackV6}}), job)
	current := dualStackSnapshot(exposure{22: bothAddresses})
	current.DNS[dualStackTarget] = []string{dualStackV4, rotated}
	current.Units[0].Addresses = []string{dualStackV4, rotated}
	for index := range current.Hosts {
		if current.Hosts[index].Address == dualStackV6 {
			current.Hosts[index].Address = rotated
		}
	}
	current = withoutRoute(current, rotated, dualStackV6)
	if result, events, changes := finish(t, &state, job, "rotated", current); result.Status != "success" || len(events) != 0 || len(changes) != 0 {
		t.Fatalf("status %q events %#v changes %#v", result.Status, events, changes)
	}
	// An IPv4 address that left the answer has no such explanation.
	onV4 := dualStackState(dualStackSnapshot(exposure{22: bothAddresses, 443: []string{dualStackV4}}), job)
	if _, _, changes := finish(t, &onV4, job, "closed", current); !slices.Equal(changeKeys(changes), []string{portKey(443)}) {
		t.Fatalf("closed on IPv4: changes %#v", changes)
	}
}

// A port without address evidence learns its addresses from a complete scan.
// A scan that skipped an address, which the baseline did reach, cannot supply
// them all.
func TestPortEvidenceIsNotLearnedWithoutASkippedAddress(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	exposed := dualStackSnapshot(exposure{22: bothAddresses, 443: bothAddresses})
	state := dualStackState(exposed, job)
	port := func() *model.PortState { return &state.Baseline.Units[0].Ports[1] }
	port().Evidence = nil
	finish(t, &state, job, "skipped", withoutRoute(exposed, dualStackV6))
	if got := port().Evidence; got != nil {
		t.Fatalf("learned %q without the skipped address", got)
	}
	if _, _, changes := finish(t, &state, job, "routed", exposed); len(changes) != 0 || !slices.Equal(port().Evidence, bothAddresses) {
		t.Fatalf("changes %#v evidence %q", changes, port().Evidence)
	}
	// A host without IPv6 never reached the address, so it learns the rest.
	for index := range state.Baseline.Units[0].Ports {
		state.Baseline.Units[0].Ports[index].Evidence = nil
	}
	finish(t, &state, job, "without-ipv6", withoutRoute(exposed, dualStackV6))
	if got := port().Evidence; !slices.Equal(got, []string{dualStackV4}) {
		t.Fatalf("learned %q, want the scanned address", got)
	}
}

// Coverage is judged per protocol: another reason for missing coverage keeps
// the scan incomplete, and a skipped protocol does not hide one.
func TestSkippedAddressDoesNotHideOtherMissingCoverage(t *testing.T) {
	t.Parallel()
	protocol := func(name, status, reason string) model.ProtocolObservation {
		return model.ProtocolObservation{Protocol: name, Status: status, StatusReason: reason, DiscoveryState: map[bool]string{true: "up"}[status == "up"]}
	}
	noRoute := func(name string) model.ProtocolObservation {
		return protocol(name, "unreachable", model.StatusReasonNoRoute)
	}
	for _, test := range []struct {
		name      string
		status    string
		protocols []model.ProtocolObservation
		want      string
	}{
		{"both skipped", model.StatusReasonNoRoute, []model.ProtocolObservation{noRoute("tcp"), noRoute("udp")}, ""},
		{"route lost before UDP", model.StatusReasonNoRoute, []model.ProtocolObservation{protocol("tcp", "up", "user-set"), noRoute("udp")}, ""},
		{"UDP timed out", "nmap-host-timeout", []model.ProtocolObservation{noRoute("tcp"), protocol("udp", "unreachable", "nmap-host-timeout")}, "Scan incomplete: no network route to " + dualStackV6},
		{"UDP was not reported", model.StatusReasonNoRoute, []model.ProtocolObservation{noRoute("tcp")}, "Scan incomplete: no network route to " + dualStackV6},
		{"a router on the way has no route", "no-route", []model.ProtocolObservation{protocol("tcp", "unreachable", "no-route"), protocol("udp", "up", "user-set")}, "Scan incomplete: scan coverage did not complete for " + dualStackV6},
	} {
		snapshot := dualStackSnapshot(exposure{22: []string{dualStackV4}})
		snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: dualStackTarget, Protocol: "udp", Ports: "53"})
		snapshot.Units = append(snapshot.Units, model.Unit{Target: dualStackTarget, Protocol: "udp", Addresses: bothAddresses})
		for index := range snapshot.Hosts {
			host := &snapshot.Hosts[index]
			if host.Address == dualStackV4 {
				host.Protocols = append(host.Protocols, protocol("udp", "up", "user-set"))
				continue
			}
			host.Status, host.StatusReason, host.Protocols = "unreachable", test.status, test.protocols
		}
		result := dualStackScan("coverage", dualStackJob(""), snapshot)
		MarkIncompleteScan(&result)
		if (result.Status == "success") != (test.want == "") || result.Error != test.want {
			t.Errorf("%s: status %q error %q, want %q", test.name, result.Status, result.Error, test.want)
		}
	}
}

func TestIncompleteScanErrorLimitsEachAddressList(t *testing.T) {
	t.Parallel()
	var snapshot model.Snapshot
	for index := range 20 {
		address, reason := fmt.Sprintf("192.0.2.%d", 100+index), "nmap-host-timeout"
		if index < 10 {
			reason = model.StatusReasonNoRoute
		}
		snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: address, Protocol: "tcp", Ports: "22"})
		snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{Address: address, Status: "unreachable", StatusReason: reason, Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "unreachable", StatusReason: reason}}})
	}
	want := "Scan incomplete: no network route to 192.0.2.100, 192.0.2.101, 192.0.2.102, 192.0.2.103, 192.0.2.104, 192.0.2.105, 192.0.2.106, 192.0.2.107 (+2 more); scan coverage did not complete for 192.0.2.110, 192.0.2.111, 192.0.2.112, 192.0.2.113, 192.0.2.114, 192.0.2.115, 192.0.2.116, 192.0.2.117 (+2 more)"
	if got := incompleteScanError(snapshot); got != want {
		t.Fatalf("error = %q\nwant    %q", got, want)
	}
}
