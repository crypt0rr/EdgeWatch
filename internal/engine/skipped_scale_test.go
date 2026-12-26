package engine

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// changedTargets returns the baseline and the current snapshot of a job with
// one dual-stack name and the given number of IP targets. The first changed of
// them lost a port, a service, and the answer of a UDP port.
func changedTargets(targets, changed int) (model.Snapshot, model.Snapshot) {
	name := dualStackSnapshot(exposure{22: bothAddresses})
	baseline, current := cloneSnapshot(name), cloneSnapshot(name)
	for index := range targets {
		target := fmt.Sprintf("10.%d.%d.%d", index>>16, index>>8&0xff, index&0xff)
		tcp := func(ports ...model.PortState) model.Unit {
			return model.Unit{Target: target, Protocol: "tcp", Addresses: []string{target}, Ports: ports}
		}
		udp := func(state string) model.Unit {
			return model.Unit{Target: target, Protocol: "udp", Addresses: []string{target}, Ports: []model.PortState{{Port: 161, State: state, Evidence: []string{target}}}}
		}
		web := model.PortState{Port: 443, State: "open", Service: "nginx", Evidence: []string{target}}
		silent := web
		silent.Service = ""
		baseline.Units = append(baseline.Units, tcp(model.PortState{Port: 22, State: "open", Evidence: []string{target}}, web), udp("open"))
		if index < changed {
			current.Units = append(current.Units, tcp(silent), udp("open|filtered"))
		} else {
			current.Units = append(current.Units, tcp(model.PortState{Port: 22, State: "open", Evidence: []string{target}}, web), udp("open"))
		}
	}
	return baseline, current
}

// A skipped address of a name says nothing about the other targets of a job.
func TestSkippedAddressLeavesOtherTargetsAlone(t *testing.T) {
	t.Parallel()
	const changed = 200
	baseline, current := changedTargets(500, changed)
	routed, skipped := Diff(baseline, current, false), Diff(baseline, withoutRoute(current, dualStackV6), false)
	if len(routed) != 3*changed || !reflect.DeepEqual(skipped, routed) {
		t.Fatalf("%d changes with a skipped address, %d without, want %d", len(skipped), len(routed), 3*changed)
	}
}

// BenchmarkDiffWithSkippedAddress compares 2,000 changed targets out of 65,000
// while the host has, or has not, a route to an address of the one name in the
// job. Both must cost about the same.
func BenchmarkDiffWithSkippedAddress(b *testing.B) {
	baseline, current := changedTargets(65_000, 2_000)
	for _, test := range []struct {
		name    string
		current model.Snapshot
	}{
		{"routed", current},
		{"skipped", withoutRoute(current, dualStackV6)},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if changes := Diff(baseline, test.current, false); len(changes) != 3*2_000 {
					b.Fatalf("%d changes", len(changes))
				}
			}
		})
	}
}

// BenchmarkNameWithSkippedAddress compares a name whose 10,000 silent UDP ports
// closed on its IPv4 address, while the host has, or has not, a route to the
// IPv6 address. That address never had an open port. Both must cost about the
// same, also when the closures are open incidents already.
func BenchmarkNameWithSkippedAddress(b *testing.B) {
	const ports = 10_000
	job := dualStackJob(config.DNSComparisonAddressSensitive)
	withPorts := func(ports []model.PortState) model.Snapshot {
		snapshot := dualStackSnapshot(exposure{22: {dualStackV4}})
		snapshot.Scopes = append(snapshot.Scopes, model.Scope{Target: dualStackTarget, Protocol: "udp", Ports: "1-10000"})
		snapshot.Units = append(snapshot.Units, model.Unit{Target: dualStackTarget, Protocol: "udp", Addresses: bothAddresses, Ports: ports})
		for index := range snapshot.Hosts {
			snapshot.Hosts[index].Protocols = append(snapshot.Hosts[index].Protocols, model.ProtocolObservation{Protocol: "udp", Status: "up", DiscoveryState: "up"})
		}
		return snapshot
	}
	silent := make([]model.PortState, ports)
	for index := range silent {
		silent[index] = model.PortState{Port: index + 1, State: "open|filtered", Evidence: []string{dualStackV4}}
	}
	baseline, closed := withPorts(silent), withPorts(nil)
	for _, test := range []struct {
		name    string
		current model.Snapshot
	}{
		{"routed", closed},
		{"skipped", withoutRoute(closed, dualStackV6)},
	} {
		b.Run(test.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				state := dualStackState(baseline, job)
				b.StartTimer()
				for scan := range 2 {
					if _, changes, err := processSuccessWithChanges(&state, job, dualStackScan(fmt.Sprintf("scan-%d", scan), job, test.current)); err != nil || len(changes) != ports || len(state.Incidents) != ports {
						b.Fatalf("scan %d: %d changes, %d incidents, %v", scan, len(changes), len(state.Incidents), err)
					}
				}
			}
		})
	}
}
