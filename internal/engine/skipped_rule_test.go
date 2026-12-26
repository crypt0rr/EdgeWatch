package engine

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

const dualStackSecondV4 = "192.0.2.11"

// shown is what each address of a name shows on one port: "closed", or a
// positive state with an optional service, such as "open nginx".
type shown map[string]string

// shownSnapshot is the complete result of a scan of one port of a name.
func shownSnapshot(protocol string, now shown) model.Snapshot {
	const port = 161
	addresses := slices.Sorted(func(yield func(string) bool) {
		for address := range now {
			if !yield(address) {
				return
			}
		}
	})
	unit := model.Unit{Target: dualStackTarget, Protocol: protocol, Addresses: addresses}
	merged := model.PortState{Port: port}
	var services []string
	snapshot := model.Snapshot{
		Scopes: []model.Scope{{Target: dualStackTarget, Protocol: protocol, Ports: "161", ServiceDetection: true}},
		DNS:    map[string][]string{dualStackTarget: addresses},
	}
	for _, address := range addresses {
		observed := model.ProtocolObservation{Protocol: protocol, Status: "up", DiscoveryState: "up", ScannedPorts: "161", ScannedPortCount: 1}
		if state, service, _ := strings.Cut(now[address], " "); state != "closed" {
			observed.Ports = []model.PortObservation{{Port: port, State: state}}
			merged.Evidence = append(merged.Evidence, address)
			if merged.State != "open" {
				merged.State = state
			}
			if service != "" && !slices.Contains(services, service) {
				services = append(services, service)
			}
		}
		snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{
			Address: address, SourceTargets: []string{dualStackTarget}, DNSNames: []string{dualStackTarget}, Status: "up", Protocols: []model.ProtocolObservation{observed},
		})
	}
	if len(merged.Evidence) > 0 {
		slices.Sort(services)
		merged.Service = strings.Join(services, model.ServiceFingerprintSeparator)
		unit.Ports = []model.PortState{merged}
	}
	snapshot.Units = []model.Unit{unit}
	snapshot.Normalize()
	return snapshot
}

// shownWithoutRoute is the result of the same scan when the host has no route
// to the skipped address.
func shownWithoutRoute(protocol string, now shown, skipped string) model.Snapshot {
	reached := shown{}
	for address, state := range now {
		reached[address] = state
	}
	reached[skipped] = "closed"
	return withoutRoute(shownSnapshot(protocol, reached), skipped)
}

// everyShown calls fn with each combination of states on the addresses.
func everyShown(states []string, addresses []string, fn func(shown)) {
	total := 1
	for range addresses {
		total *= len(states)
	}
	for index := range total {
		now := shown{}
		for _, address := range addresses {
			now[address] = states[index%len(states)]
			index /= len(states)
		}
		fn(now)
	}
}

// trackedValues lists the open incidents with the value that they report.
func trackedValues(state model.JobState) []string {
	var values []string
	for key, incident := range state.Incidents {
		values = append(values, key+"="+incident.Change.New)
	}
	slices.Sort(values)
	return values
}

// Whatever a name shows, losing and regaining the route to one of its
// addresses is no change: it gives no event, and every incident stays open
// with the same value.
func TestOnlyARouteChangeIsNoChange(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, protocol string
		states         []string
		addresses      []string
	}{
		{"TCP", "tcp", []string{"closed", "open"}, []string{dualStackV4, dualStackSecondV4, dualStackV6}},
		{"UDP", "udp", []string{"closed", "open|filtered", "open"}, bothAddresses},
		{"services", "tcp", []string{"closed", "open", "open nginx", "open caddy"}, bothAddresses},
	} {
		for _, mode := range []string{config.DNSComparisonAddressSensitive, config.DNSComparisonAggregate} {
			t.Run(test.name+" "+mode, func(t *testing.T) {
				t.Parallel()
				job := dualStackJob(mode)
				everyShown(test.states, test.addresses, func(expected shown) {
					everyShown(test.states, test.addresses, func(now shown) {
						if mode == config.DNSComparisonAggregate && expected[dualStackV6] != now[dualStackV6] && now[dualStackV6] != "closed" {
							// An aggregate job reports no change on one address, so
							// only the baseline tells what the address showed.
							return
						}
						onlyRouteChanges(t, job, test.protocol, expected, now)
					})
				})
			})
		}
	}
}

func onlyRouteChanges(t *testing.T, job config.Job, protocol string, expected, now shown) {
	t.Helper()
	state := dualStackState(shownSnapshot(protocol, expected), job)
	settled := shownSnapshot(protocol, now)
	// The guard against a total loss of ports can take a scan of its own.
	finish(t, &state, job, "settle-1", settled)
	finish(t, &state, job, "settle-2", settled)
	open := trackedValues(state)
	for index, routed := range []bool{false, false, true, false, true} {
		snapshot := settled
		if !routed {
			snapshot = shownWithoutRoute(protocol, now, dualStackV6)
		}
		result, events, _ := finish(t, &state, job, fmt.Sprintf("route-%d", index), snapshot)
		if got := trackedValues(state); result.Status != "success" || len(events) != 0 || !slices.Equal(got, open) {
			t.Errorf("baseline %v, now %v, scan %d with a route %t: status %q events %v incidents %q, want %q", expected, now, index, routed, result.Status, events, got, open)
			return
		}
	}
}

// withListedAddress adds an address that the job lists itself and that always
// has an open port, so that no scan is without any open port.
func withListedAddress(snapshot model.Snapshot) model.Snapshot {
	const listed = "198.51.100.7"
	snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: listed, Protocol: "tcp", Ports: "22"})
	snapshot.Units = append(snapshot.Units, model.Unit{Target: listed, Protocol: "tcp", Addresses: []string{listed}, Ports: []model.PortState{{Port: 22, State: "open", Evidence: []string{listed}}}})
	snapshot.Hosts = append(snapshot.Hosts, model.HostObservation{
		Address: listed, SourceTargets: []string{listed}, Status: "up",
		Protocols: []model.ProtocolObservation{{Protocol: "tcp", Status: "up", DiscoveryState: "up", Ports: []model.PortObservation{{Port: 22, State: "open"}}}},
	})
	snapshot.Normalize()
	return snapshot
}

// Each step is a scan of a name with an IPv4 and an IPv6 address, and in some
// cases a second IPv4 address. Without a route to the IPv6 address, that
// address counts as a scan last saw it: in the baseline or in a finding that is
// still open.
func TestSkippedAddressCountsAsLastSeen(t *testing.T) {
	t.Parallel()
	// A step gives what each address shows. A question mark before the IPv6
	// state means that the host has no route to that address.
	type step struct {
		v4, v6    string
		second    string
		detected  []string
		recovered []string
		open      []string
	}
	const (
		port    = "port|edge.example|%s|161"
		service = "service|edge.example|%s|161"
		onV4    = "port-address|edge.example|%s|161|" + dualStackV4
		onOther = "port-address|edge.example|%s|161|" + dualStackSecondV4
		onV6    = "port-address|edge.example|%s|161|" + dualStackV6
	)
	for _, test := range []struct {
		name, protocol string
		confirmations  int
		v4, v6         string
		second         string
		steps          []step
	}{
		{
			name: "a new port closes on the scanned address", protocol: "tcp", confirmations: 1, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open", v6: "?open", open: []string{port + "=open"}},
				{v4: "closed", v6: "?open", open: []string{port + "=open"}},
				{v4: "closed", v6: "open", open: []string{port + "=open"}},
				{v4: "closed", v6: "closed", recovered: []string{port}},
			},
		},
		{
			name: "a pending port closes on the scanned address", protocol: "tcp", confirmations: 2, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open"},
				{v4: "open", v6: "?open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "closed", v6: "?open", open: []string{port + "=open"}},
				{v4: "closed", v6: "?open", open: []string{port + "=open"}},
				{v4: "closed", v6: "closed", open: []string{port + "=open"}},
				{v4: "closed", v6: "closed", recovered: []string{port}},
			},
		},
		{
			name: "a silent UDP port answers on the skipped address", protocol: "udp", confirmations: 1, v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open|filtered", v6: "open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?open", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?open", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "open", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "open|filtered", recovered: []string{port}},
			},
		},
		{
			// The skipped address was silent, so it cannot be the one that answers.
			name: "a silent UDP port answered on the scanned address", protocol: "udp", confirmations: 1, v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "open|filtered", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?open|filtered", recovered: []string{port}},
				{v4: "open|filtered", v6: "open|filtered"},
			},
		},
		{
			// Only the scanned address showed the finding, so it alone decides.
			name: "a silent UDP port answers without a route and is silent again", protocol: "udp", confirmations: 1, v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open|filtered", v6: "?open|filtered"},
				{v4: "open", v6: "?open|filtered", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?open|filtered", recovered: []string{port}},
				{v4: "open|filtered", v6: "open|filtered"},
			},
		},
		{
			name: "a silent UDP port answers without a route and closes", protocol: "udp", confirmations: 1, v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "?open|filtered", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "closed", v6: "?open|filtered", detected: []string{onV4}, recovered: []string{port}, open: []string{onV4 + "=not-open"}},
				{v4: "closed", v6: "open|filtered", open: []string{onV4 + "=not-open"}},
			},
		},
		{
			// The port stays exposed on IPv4, so its incident goes on there.
			name: "a UDP port opens on the scanned address and is silent on it later", protocol: "udp", confirmations: 1, v4: "closed", v6: "open|filtered",
			steps: []step{
				{v4: "open", v6: "?open|filtered", detected: []string{port, onV4}, open: []string{port + "=open", onV4 + "=open"}},
				{v4: "open|filtered", v6: "?open|filtered", recovered: []string{port}, open: []string{onV4 + "=open"}},
				{v4: "open|filtered", v6: "open|filtered", open: []string{onV4 + "=open"}},
			},
		},
		{
			// The change on the second address has the state of that address.
			name: "a UDP port answers on the skipped address and is silent on two others", protocol: "udp", confirmations: 1, v4: "open|filtered", second: "closed", v6: "closed",
			steps: []step{
				{v4: "open|filtered", second: "open|filtered", v6: "open", detected: []string{port, onOther, onV6}, open: []string{port + "=open", onOther + "=open|filtered", onV6 + "=open"}},
				{v4: "open|filtered", second: "open|filtered", v6: "?open", open: []string{port + "=open", onOther + "=open|filtered", onV6 + "=open"}},
				{v4: "open|filtered", second: "open|filtered", v6: "open", open: []string{port + "=open", onOther + "=open|filtered", onV6 + "=open"}},
			},
		},
		{
			name: "a pending UDP port answered on the scanned address only", protocol: "udp", confirmations: 2, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open|filtered"},
				{v4: "open|filtered", v6: "?open|filtered"},
				{v4: "open|filtered", v6: "?open|filtered", detected: []string{port}, open: []string{port + "=open|filtered"}},
				{v4: "open|filtered", v6: "open|filtered", open: []string{port + "=open|filtered"}},
			},
		},
		{
			name: "a pending service has a fingerprint on the skipped address", protocol: "tcp", confirmations: 2, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open caddy", v6: "open nginx"},
				{v4: "open caddy", v6: "?open nginx", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open caddy", v6: "?open nginx", detected: []string{service}, open: []string{port + "=open", service + "=caddy"}},
				{v4: "open caddy", v6: "open nginx", open: []string{port + "=open", service + "=caddy"}},
				{v4: "open caddy", v6: "open nginx", detected: []string{service}, open: []string{port + "=open", service + "=caddy || nginx"}},
			},
		},
		{
			name: "a service changes without a route and changes back", protocol: "tcp", confirmations: 1, v4: "open nginx", v6: "open nginx",
			steps: []step{
				{v4: "open caddy", v6: "?open nginx", detected: []string{service}, open: []string{service + "=caddy"}},
				{v4: "open nginx", v6: "?open nginx", recovered: []string{service}},
				{v4: "open nginx", v6: "open nginx"},
			},
		},
		{
			// A fingerprint is missing in each scan without the route. Nothing
			// tells whether it is the one of the skipped address.
			name: "a service changes without a route and loses its fingerprint", protocol: "tcp", confirmations: 1, v4: "open nginx", v6: "open caddy",
			steps: []step{
				{v4: "open apache", v6: "?open caddy", detected: []string{service}, open: []string{service + "=apache"}},
				{v4: "open", v6: "?open caddy", open: []string{service + "=apache"}},
				{v4: "open nginx", v6: "?open caddy", open: []string{service + "=apache"}},
				{v4: "open nginx", v6: "open caddy", recovered: []string{service}},
			},
		},
		{
			name: "a service changes on the skipped address", protocol: "tcp", confirmations: 1, v4: "open nginx", v6: "open nginx",
			steps: []step{
				{v4: "open nginx", v6: "open caddy", detected: []string{service}, open: []string{service + "=caddy || nginx"}},
				{v4: "open nginx", v6: "?open caddy", open: []string{service + "=caddy || nginx"}},
				{v4: "open nginx", v6: "open nginx", recovered: []string{service}},
			},
		},
		{
			name: "a missing fingerprint is back on the scanned addresses", protocol: "tcp", confirmations: 1, v4: "open nginx", second: "open caddy", v6: "open nginx",
			steps: []step{
				{v4: "open nginx", second: "open nginx", v6: "open nginx", detected: []string{service}, open: []string{service + "=nginx"}},
				{v4: "open nginx", second: "open nginx", v6: "?open nginx", open: []string{service + "=nginx"}},
				{v4: "open nginx", second: "open caddy", v6: "?open nginx", recovered: []string{service}},
			},
		},
		{
			name: "a closed UDP port is silent again on the scanned address", protocol: "udp", confirmations: 1, v4: "open|filtered", v6: "open|filtered",
			steps: []step{
				{v4: "closed", v6: "closed", detected: []string{port}, open: []string{port + "=not-open"}},
				{v4: "closed", v6: "?closed", open: []string{port + "=not-open"}},
				{v4: "open|filtered", v6: "?closed", recovered: []string{port}},
			},
		},
		{
			name: "a new UDP port answers on the skipped address and is silent on the other", protocol: "udp", confirmations: 1, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open|filtered", v6: "open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?open", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "open", open: []string{port + "=open"}},
			},
		},
		{
			name: "a port moved to the skipped address", protocol: "tcp", confirmations: 1, v4: "open", v6: "closed",
			steps: []step{
				{v4: "closed", v6: "open", detected: []string{onV4, onV6}, open: []string{onV4 + "=not-open", onV6 + "=open"}},
				{v4: "closed", v6: "?open", open: []string{onV4 + "=not-open", onV6 + "=open"}},
				{v4: "closed", v6: "?open", open: []string{onV4 + "=not-open", onV6 + "=open"}},
				{v4: "closed", v6: "open", open: []string{onV4 + "=not-open", onV6 + "=open"}},
				{v4: "open", v6: "closed", recovered: []string{onV4, onV6}},
			},
		},
		{
			name: "a port opened on the skipped address and closes on the other", protocol: "tcp", confirmations: 1, v4: "open", v6: "closed",
			steps: []step{
				{v4: "open", v6: "open", detected: []string{onV6}, open: []string{onV6 + "=open"}},
				{v4: "closed", v6: "?open", detected: []string{onV4}, open: []string{onV4 + "=not-open", onV6 + "=open"}},
				{v4: "closed", v6: "open", open: []string{onV4 + "=not-open", onV6 + "=open"}},
			},
		},
		{
			name: "a port closed on the skipped address and closes on the other", protocol: "tcp", confirmations: 1, v4: "open", v6: "open",
			steps: []step{
				{v4: "open", v6: "closed", detected: []string{onV6}, open: []string{onV6 + "=not-open"}},
				{v4: "closed", v6: "?closed", detected: []string{port}, open: []string{port + "=not-open", onV6 + "=not-open"}},
			},
		},
		{
			name: "a closed port opens again on the scanned address", protocol: "tcp", confirmations: 1, v4: "open", v6: "open",
			steps: []step{
				{v4: "closed", v6: "closed", detected: []string{port}, open: []string{port + "=not-open"}},
				{v4: "closed", v6: "?closed", open: []string{port + "=not-open"}},
				{v4: "open", v6: "?closed", recovered: []string{port}},
				{v4: "open", v6: "closed", detected: []string{onV6}, open: []string{onV6 + "=not-open"}},
			},
		},
		{
			// The scan before the loss saw the port open on IPv6 again, so its
			// closure there is not what a scan saw last.
			name: "a closure on the skipped address was about to recover", protocol: "tcp", confirmations: 2, v4: "open", v6: "open",
			steps: []step{
				{v4: "open", v6: "closed"},
				{v4: "open", v6: "closed", detected: []string{onV6}, open: []string{onV6 + "=not-open"}},
				{v4: "open", v6: "open", open: []string{onV6 + "=not-open"}},
				{v4: "closed", v6: "?open", open: []string{onV6 + "=not-open"}},
				{v4: "closed", v6: "?open", detected: []string{onV4}, open: []string{onV4 + "=not-open", onV6 + "=not-open"}},
				{v4: "closed", v6: "open", recovered: []string{onV6}, open: []string{onV4 + "=not-open"}},
			},
		},
		{
			name: "a closure of the name was about to recover", protocol: "tcp", confirmations: 2, v4: "open", v6: "open",
			steps: []step{
				{v4: "closed", v6: "closed"},
				{v4: "closed", v6: "closed", detected: []string{port}, open: []string{port + "=not-open"}},
				{v4: "open", v6: "open", open: []string{port + "=not-open"}},
				{v4: "closed", v6: "?open", open: []string{port + "=not-open"}},
				{v4: "closed", v6: "?open", detected: []string{onV4}, open: []string{port + "=not-open", onV4 + "=not-open"}},
				{v4: "closed", v6: "open", recovered: []string{port}, open: []string{onV4 + "=not-open"}},
			},
		},
		{
			name: "an answering UDP port was about to recover and is silent now", protocol: "udp", confirmations: 2, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open|filtered", v6: "open"},
				{v4: "open|filtered", v6: "open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "closed", v6: "closed", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?closed", open: []string{port + "=open"}},
				{v4: "open|filtered", v6: "?closed", detected: []string{port}, open: []string{port + "=open|filtered"}},
			},
		},
		{
			name: "an open port was about to recover and opens on the scanned address", protocol: "tcp", confirmations: 2, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "closed", v6: "open"},
				{v4: "closed", v6: "open", detected: []string{port}, open: []string{port + "=open"}},
				{v4: "closed", v6: "closed", open: []string{port + "=open"}},
				{v4: "open", v6: "?closed", open: []string{port + "=open"}},
				{v4: "closed", v6: "?closed", open: []string{port + "=open"}},
				{v4: "closed", v6: "?closed", recovered: []string{port}},
			},
		},
		{
			name: "a closed port opens again on one of two scanned addresses", protocol: "tcp", confirmations: 1, v4: "open", second: "open", v6: "open",
			steps: []step{
				{v4: "closed", second: "closed", v6: "closed", detected: []string{port}, open: []string{port + "=not-open"}},
				{v4: "closed", second: "closed", v6: "?closed", open: []string{port + "=not-open"}},
				{v4: "open", second: "closed", v6: "?closed", detected: []string{onOther}, recovered: []string{port}, open: []string{onOther + "=not-open"}},
				{v4: "open", second: "closed", v6: "closed", detected: []string{onV6}, open: []string{onOther + "=not-open", onV6 + "=not-open"}},
			},
		},
		{
			name: "a new port has a service on each address", protocol: "tcp", confirmations: 1, v4: "closed", v6: "closed",
			steps: []step{
				{v4: "open nginx", v6: "open caddy", detected: []string{port, service}, open: []string{port + "=open", service + "=caddy || nginx"}},
				{v4: "open nginx", v6: "?open caddy", open: []string{port + "=open", service + "=caddy || nginx"}},
				{v4: "open nginx", v6: "open caddy", open: []string{port + "=open", service + "=caddy || nginx"}},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := dualStackJob(config.DNSComparisonAddressSensitive)
			job.Change.Confirmations = test.confirmations
			show := func(v4, second, v6 string) shown {
				now := shown{dualStackV4: v4, dualStackV6: v6}
				if second != "" {
					now[dualStackSecondV4] = second
				}
				return now
			}
			state := dualStackState(withListedAddress(shownSnapshot(test.protocol, show(test.v4, test.second, test.v6))), job)
			before := cloneSnapshot(*state.Baseline)
			keys := func(formats []string) []string {
				var keys []string
				for _, format := range formats {
					keys = append(keys, fmt.Sprintf(format, test.protocol))
				}
				return sorted(keys)
			}
			for index, step := range test.steps {
				v6, lost := strings.CutPrefix(step.v6, "?")
				now := show(step.v4, step.second, v6)
				snapshot := shownSnapshot(test.protocol, now)
				if lost {
					snapshot = shownWithoutRoute(test.protocol, now, dualStackV6)
				}
				result, events, _ := finish(t, &state, job, fmt.Sprintf("scan-%d", index+1), withListedAddress(snapshot))
				if result.Status != "success" {
					t.Fatalf("step %d: status %q (%s)", index+1, result.Status, result.Error)
				}
				if got := sorted(detectedChangeKeys(events)); !slices.Equal(got, keys(step.detected)) {
					t.Fatalf("step %d: detected %q, want %q", index+1, got, keys(step.detected))
				}
				if got := sorted(recoveredChangeKeys(events)); !slices.Equal(got, keys(step.recovered)) {
					t.Fatalf("step %d: recovered %q, want %q", index+1, got, keys(step.recovered))
				}
				for _, event := range events {
					if !strings.HasPrefix(event.Type, "changes-") {
						t.Fatalf("step %d: event %#v", index+1, event)
					}
				}
				if got := trackedValues(state); !slices.Equal(got, keys(step.open)) {
					t.Fatalf("step %d: open incidents %q, want %q", index+1, got, keys(step.open))
				}
			}
			if !reflect.DeepEqual(state.Baseline.Units, before.Units) {
				t.Fatalf("baseline changed from %#v to %#v", before.Units, state.Baseline.Units)
			}
		})
	}
}

// The only port of the baseline is on the skipped address, so a scan without
// any open port is no total loss of ports.
func TestPortOfASkippedAddressIsNoTotalLoss(t *testing.T) {
	t.Parallel()
	const port, onV4 = "port|edge.example|tcp|161", "port-address|edge.example|tcp|161|" + dualStackV4
	type step struct{ v4, v6, event, key string }
	for _, test := range []struct {
		name          string
		confirmations int
		steps         []step
	}{
		{"a port opens and closes on the scanned address", 1, []step{
			{v4: "closed", v6: "?open"},
			{v4: "open", v6: "?open", event: "changes-detected", key: onV4},
			{v4: "closed", v6: "?open", event: "changes-recovered", key: onV4},
			{v4: "closed", v6: "?open"},
		}},
		{"a closure was about to recover", 2, []step{
			{v4: "closed", v6: "closed", event: "scan-anomaly"},
			{v4: "closed", v6: "closed"},
			{v4: "closed", v6: "closed", event: "changes-detected", key: port},
			{v4: "closed", v6: "open"},
			{v4: "closed", v6: "?open"},
			{v4: "closed", v6: "?open"},
			{v4: "closed", v6: "open", event: "changes-recovered", key: port},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := dualStackJob(config.DNSComparisonAddressSensitive)
			job.Change.Confirmations = test.confirmations
			state := dualStackState(shownSnapshot("tcp", shown{dualStackV4: "closed", dualStackV6: "open"}), job)
			for index, step := range test.steps {
				v6, lost := strings.CutPrefix(step.v6, "?")
				now := shown{dualStackV4: step.v4, dualStackV6: v6}
				snapshot := shownSnapshot("tcp", now)
				if lost {
					snapshot = shownWithoutRoute("tcp", now, dualStackV6)
				}
				_, events, _ := finish(t, &state, job, fmt.Sprintf("scan-%d", index+1), snapshot)
				if step.event == "" {
					if len(events) != 0 {
						t.Fatalf("scan %d: events %#v", index+1, events)
					}
					continue
				}
				var keys []string
				if step.key != "" {
					keys = []string{step.key}
				}
				if len(events) != 1 || events[0].Type != step.event || !slices.Equal(changeKeys(events[0].Changes), keys) {
					t.Fatalf("scan %d: events %#v, want %q for %q", index+1, events, step.event, step.key)
				}
			}
		})
	}
}

// When nothing tells that the skipped address had an open port, an aggregate
// job confirms a total loss of ports with a second scan, as every job does.
func TestAggregateTotalLossWithoutPortAddresses(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAggregate)
	baseline := shownSnapshot("tcp", shown{dualStackV4: "open", dualStackV6: "closed"})
	baseline.Units[0].Ports[0].Evidence = nil
	state := dualStackState(baseline, job)
	closed := shownWithoutRoute("tcp", shown{dualStackV4: "closed", dualStackV6: "closed"}, dualStackV6)
	if _, events, _ := finish(t, &state, job, "scan-1", closed); len(events) != 1 || events[0].Type != "scan-anomaly" || len(state.Incidents) != 0 {
		t.Fatalf("first scan: events %#v incidents %v", events, trackedValues(state))
	}
	_, events, _ := finish(t, &state, job, "scan-2", closed)
	if want := []string{"port|edge.example|tcp|161"}; !slices.Equal(detectedChangeKeys(events), want) {
		t.Fatalf("second scan: events %#v, want a change of %q", events, want)
	}
}

// A finding that goes on as it was stays due for a reminder, with the value of
// the finding.
func TestSkippedAddressKeepsReminders(t *testing.T) {
	t.Parallel()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	now := shown{dualStackV4: "open|filtered", dualStackV6: "open"}
	state := dualStackState(withListedAddress(shownSnapshot("udp", shown{dualStackV4: "closed", dualStackV6: "closed"})), job)
	settings := store.IncidentReminderSettings{Enabled: true, Cadence: store.IncidentReminderCadenceEveryScan}
	for index, test := range []struct {
		snapshot model.Snapshot
		want     string
	}{
		{shownSnapshot("udp", now), "changes-detected"},
		{shownWithoutRoute("udp", now, dualStackV6), "changes-reminder"},
	} {
		result := dualStackScan(fmt.Sprintf("scan-%d", index+1), job, withListedAddress(test.snapshot))
		result.FinishedAt = time.Date(2026, time.January, 1, index, 0, 0, 0, time.UTC)
		events, _, err := processSuccessWithReminderSettings(&state, job, result, settings)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Type != test.want || len(events[0].Changes) != 1 || events[0].Changes[0].New != "open" {
			t.Fatalf("scan %d: events %#v, want %s of an open port", index+1, events, test.want)
		}
	}
}

// routedJob is a stored job of a name, whose scans are given.
type routedJob struct {
	t      *testing.T
	db     *store.Store
	engine *Engine
	record store.JobRecord
	scans  int
}

func newRoutedJob(t *testing.T) *routedJob {
	t.Helper()
	return newRoutedJobIn(t, newRoutedStore(t), "dual-stack")
}

func newRoutedStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newRoutedJobIn(t *testing.T, db *store.Store, name string) *routedJob {
	t.Helper()
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	job.Name = name
	return newStoredJob(t, db, job)
}

func newStoredJob(t *testing.T, db *store.Store, job config.Job) *routedJob {
	t.Helper()
	job.Schedule, job.Timezone = "0 * * * *", "UTC"
	record, err := defaultTenant(db).CreateJob(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	return &routedJob{t: t, db: db, engine: &Engine{Store: db}, record: record}
}

// scan finalizes a successful scan and returns its events, without reminders.
func (j *routedJob) scan(snapshot model.Snapshot) []model.Event {
	j.t.Helper()
	j.scans++
	result := model.Scan{ID: fmt.Sprintf("%s-scan-%d", j.record.ID, j.scans), JobID: j.record.ID, JobRevision: j.record.Revision, Job: j.record.Job.Name, Status: "success", ConfigHash: j.record.Job.SecurityHash(), Snapshot: snapshot, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}
	events, err := j.engine.FinalizeManagedScan(context.Background(), j.record.ID, j.record.Job, &result, nil)
	if err != nil {
		j.t.Fatal(err)
	}
	return slices.DeleteFunc(events, func(event model.Event) bool { return event.Type == "changes-reminder" })
}

// expect scans and requires exactly the detected and recovered findings.
func (j *routedJob) expect(step string, snapshot model.Snapshot, detected, recovered []string) {
	j.t.Helper()
	events := j.scan(snapshot)
	if !slices.Equal(sorted(detectedChangeKeys(events)), sorted(detected)) || !slices.Equal(sorted(recoveredChangeKeys(events)), sorted(recovered)) {
		j.t.Fatalf("%s: events %#v, want detected %q and recovered %q", step, events, detected, recovered)
	}
}

func (j *routedJob) state() model.JobState {
	j.t.Helper()
	state, err := defaultTenant(j.db).RuntimeState(context.Background(), j.record.ID)
	if err != nil {
		j.t.Fatal(err)
	}
	return state
}

func (j *routedJob) accept(key string) {
	j.t.Helper()
	if _, err := defaultTenant(j.db).AcceptIncidentWithAudit(context.Background(), j.record.ID, j.record.Job.Name, key, store.AuditEntry{Action: "incident.accepted", Detail: key}); err != nil {
		j.t.Fatal(err)
	}
}

func (j *routedJob) suppress(key string) {
	j.t.Helper()
	if _, err := defaultTenant(j.db).SuppressIncidentWithAudit(context.Background(), j.record.ID, j.record.Job.Name, key, store.AuditEntry{Action: "incident.suppressed", Detail: key}); err != nil {
		j.t.Fatal(err)
	}
}

// baselineAddresses returns the addresses that the baseline has for a port.
func (j *routedJob) baselineAddresses(port int) []string {
	j.t.Helper()
	for _, unit := range j.state().Baseline.Units {
		for _, state := range unit.Ports {
			if state.Port == port {
				return state.Evidence
			}
		}
	}
	return nil
}

// with443 has port 22 on its addresses, and port 443 on its own if any.
func with443(on22, on443 []string) exposure {
	if len(on443) == 0 {
		return exposure{22: on22}
	}
	return exposure{22: on22, 443: on443}
}

// A port that is accepted while the host has no route to an address of the
// name is compared on each address from then on.
func TestAcceptedPortIsComparedWhileAnAddressIsSkipped(t *testing.T) {
	t.Parallel()
	v4, second, v6 := []string{dualStackV4}, []string{dualStackSecondV4}, []string{dualStackV6}
	onAddress := func(address string) []string { return []string{portAddressChangeKey(443, address)} }
	open443 := []string{portKey(443)}

	t.Run("two IPv4 addresses and one IPv6 address", func(t *testing.T) {
		t.Parallel()
		addresses := []string{dualStackV4, dualStackSecondV4, dualStackV6}
		routed := func(on []string) model.Snapshot {
			return nameSnapshot(addresses, with443(bothAddresses, on))
		}
		lost := func(on []string) model.Snapshot { return withoutRoute(routed(on), dualStackV6) }
		job := newRoutedJob(t)
		job.scan(routed(nil))
		job.expect("443 opens", lost(v4), open443, nil)
		job.accept(portKey(443))
		if got := job.baselineAddresses(443); !slices.Equal(got, v4) {
			t.Fatalf("accepted port has the addresses %q", got)
		}
		job.expect("nothing changes", lost(v4), nil, nil)
		job.expect("443 opens on the second address", lost(slices.Concat(v4, second)), onAddress(dualStackSecondV4), nil)
		job.expect("443 closes on the accepted address", lost(second), onAddress(dualStackV4), nil)
		job.expect("the route is back", routed(slices.Concat(second, v6)), onAddress(dualStackV6), nil)
		if got := job.baselineAddresses(443); !slices.Equal(got, v4) {
			t.Fatalf("a scan changed the addresses of the accepted port to %q", got)
		}
	})

	routed := func(on []string) model.Snapshot { return dualStackSnapshot(with443(bothAddresses, on)) }
	lost := func(on []string) model.Snapshot { return withoutRoute(routed(on), dualStackV6) }

	t.Run("one IPv4 and one IPv6 address", func(t *testing.T) {
		t.Parallel()
		job := newRoutedJob(t)
		job.scan(routed(nil))
		job.expect("443 opens", lost(v4), open443, nil)
		job.accept(portKey(443))
		if got := job.baselineAddresses(443); !slices.Equal(got, v4) {
			t.Fatalf("accepted port has the addresses %q", got)
		}
		job.expect("443 closes", lost(nil), open443, nil)
		job.expect("443 opens again", lost(v4), nil, open443)
		job.expect("the route is back", routed(bothAddresses), onAddress(dualStackV6), nil)
	})

	t.Run("the skipped address exposed the port too", func(t *testing.T) {
		t.Parallel()
		job := newRoutedJob(t)
		job.scan(routed(nil))
		job.expect("443 opens", routed(bothAddresses), open443, nil)
		job.expect("the route is lost", lost(bothAddresses), nil, nil)
		job.accept(portKey(443))
		if got := job.baselineAddresses(443); !slices.Equal(got, bothAddresses) {
			t.Fatalf("accepted port has the addresses %q", got)
		}
		job.expect("443 closes on IPv4", lost(v6), onAddress(dualStackV4), nil)
		job.expect("the route is back", routed(v6), nil, nil)
	})

	// 192.0.2.11 joins the name, and 443 opens on both of its addresses.
	const joined = "dns|" + dualStackTarget + "|" + dualStackSecondV4
	for _, test := range []struct {
		name  string
		order []string
	}{
		{"a port on an address that joined the name is accepted first", []string{portKey(443), joined}},
		{"an address that joined the name is accepted first", []string{joined, portKey(443)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			job := newRoutedJob(t)
			job.scan(nameSnapshot(v4, exposure{22: v4}))
			both := slices.Concat(v4, second)
			now := nameSnapshot(both, exposure{22: v4, 443: both})
			job.expect("an address joins and 443 opens", now, []string{joined, portKey(443)}, nil)
			for _, key := range test.order {
				job.accept(key)
			}
			if got := job.baselineAddresses(443); !slices.Equal(got, both) {
				t.Fatalf("accepted port has the addresses %q", got)
			}
			job.expect("nothing changes", now, nil, nil)
			job.expect("443 closes on the address that joined", nameSnapshot(both, exposure{22: v4, 443: v4}), onAddress(dualStackSecondV4), nil)
		})
	}

	t.Run("a port that moved is accepted per address", func(t *testing.T) {
		t.Parallel()
		job := newRoutedJob(t)
		job.scan(routed(v4))
		job.expect("443 moves to IPv6", routed(v6), slices.Concat(onAddress(dualStackV4), onAddress(dualStackV6)), nil)
		job.accept(portAddressChangeKey(443, dualStackV4))
		job.accept(portAddressChangeKey(443, dualStackV6))
		if got := job.baselineAddresses(443); !slices.Equal(got, v6) {
			t.Fatalf("accepted port has the addresses %q", got)
		}
		job.expect("the route is lost", lost(v6), nil, nil)
		job.expect("the route is back", routed(v6), nil, nil)
	})
}

// A suppressed finding keeps its addresses, so that a scan that skips one of
// them does not use up or end the suppression.
func TestSuppressedFindingKeepsItsSkippedAddress(t *testing.T) {
	t.Parallel()
	routed := func(on ...string) model.Snapshot { return dualStackSnapshot(with443([]string{dualStackV4}, on)) }
	key := portKey(443)
	job := newRoutedJob(t)
	job.scan(routed())
	job.expect("443 opens", routed(bothAddresses...), []string{key}, nil)
	job.expect("the route is lost", withoutRoute(routed(bothAddresses...), dualStackV6), nil, nil)
	job.suppress(key)
	for step := range 3 {
		// 443 is closed on IPv4 and may still be open on IPv6.
		job.expect(fmt.Sprintf("443 closes on IPv4, scan %d", step+1), withoutRoute(routed(dualStackV6), dualStackV6), nil, nil)
		state := job.state()
		if state.Suppressed[key] != 1 || !slices.Equal(state.SuppressedAddresses[key], bothAddresses) || len(state.Incidents) != 0 {
			t.Fatalf("scan %d: suppressed %v on %v, incidents %v", step+1, state.Suppressed, state.SuppressedAddresses, state.Incidents)
		}
	}
	job.expect("443 is open on IPv4 again", withoutRoute(routed(bothAddresses...), dualStackV6), nil, nil)
	if got := job.state().SuppressedAddresses[key]; !slices.Equal(got, bothAddresses) {
		t.Fatalf("the suppressed finding has the addresses %q", got)
	}
	job.expect("the suppression ends", withoutRoute(routed(bothAddresses...), dualStackV6), []string{key}, nil)
	state := job.state()
	if !slices.Equal(state.Incidents[key].Addresses, bothAddresses) || len(state.SuppressedAddresses) != 0 {
		t.Fatalf("incident %#v, suppressed addresses %v", state.Incidents[key], state.SuppressedAddresses)
	}
	job.expect("443 closes on IPv4 only", withoutRoute(routed(dualStackV6), dualStackV6), nil, nil)
	job.expect("443 is closed", routed(), nil, []string{key})
}

// A suppressed closure of a port on every address also covers its closure on
// the addresses that a scan reached.
func TestSuppressedClosureIsNotRepeatedPerAddress(t *testing.T) {
	t.Parallel()
	routed := func(on ...string) model.Snapshot { return dualStackSnapshot(with443(bothAddresses, on)) }
	key := portKey(443)
	job := newRoutedJob(t)
	job.scan(routed(bothAddresses...))
	job.expect("443 closes", routed(), []string{key}, nil)
	job.suppress(key)
	for step := range 3 {
		job.expect(fmt.Sprintf("the route is lost, scan %d", step+1), withoutRoute(routed(), dualStackV6), nil, nil)
	}
	job.expect("443 opens again on IPv4", withoutRoute(routed(dualStackV4), dualStackV6), nil, nil)
	if state := job.state(); len(state.Incidents) != 0 {
		t.Fatalf("incidents %v", trackedValues(state))
	}
}
