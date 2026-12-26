package engine

import (
	"slices"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// withHost replaces what the scan tells about an address of nameSnapshot.
func withHost(snapshot model.Snapshot, address string, protocol model.ProtocolObservation) model.Snapshot {
	for index, host := range snapshot.Hosts {
		if host.Address == address {
			protocol.Protocol = "tcp"
			snapshot.Hosts[index].Status, snapshot.Hosts[index].StatusReason = protocol.Status, protocol.StatusReason
			snapshot.Hosts[index].Protocols = []model.ProtocolObservation{protocol}
		}
	}
	return snapshot
}

// withHostDown is a scan in which discovery found that an address is down.
func withHostDown(snapshot model.Snapshot, address string) model.Snapshot {
	return withHost(snapshot, address, model.ProtocolObservation{Status: "unreachable", StatusReason: "no-response", DiscoveryState: "down"})
}

// withHostTimeout is a scan that is incomplete, because an address timed out.
func withHostTimeout(snapshot model.Snapshot, address string) model.Snapshot {
	return withHost(snapshot, address, model.ProtocolObservation{Status: "timedout", StatusReason: "nmap-host-timeout"})
}

// withServices sets the service that the scan found on each port of the name.
func withServices(snapshot model.Snapshot, service string) model.Snapshot {
	for unit := range snapshot.Units {
		for port := range snapshot.Units[unit].Ports {
			snapshot.Units[unit].Ports[port].Service = service
		}
	}
	return snapshot
}

// withTarget adds an IP target that shows port 22.
func withTarget(t *testing.T, snapshot model.Snapshot, address string) model.Snapshot {
	t.Helper()
	target := renamed(t, nameSnapshot([]string{address}, exposure{22: {address}}), dualStackTarget, address)
	target.DNS = nil
	return joined(snapshot, target)
}

// newDiscoveredJob is a stored job that looks for live hosts first.
func newDiscoveredJob(t *testing.T, targets ...string) *routedJob {
	t.Helper()
	alive := false
	settings := dualStackJob(config.DNSComparisonAddressSensitive)
	settings.AssumeAlive, settings.Targets = &alive, targets
	return newStoredJob(t, newRoutedStore(t), config.NormalizeJob(settings))
}

// requireIncidents requires exactly the given open incidents.
func (j *routedJob) requireIncidents(keys ...string) {
	j.t.Helper()
	if got := incidentKeys(j.state()); !slices.Equal(sorted(got), sorted(keys)) {
		j.t.Fatalf("incidents %q, want %q", got, keys)
	}
}

// A host change reports an outage only when the baseline expects the host to be
// up. In every other case nothing else tells that a port is gone, so the port is
// reported, and its incident stays as long as the outage.
func TestOutageOfAHostThatIsNotExpectedUpIsReported(t *testing.T) {
	t.Parallel()
	const first, second, other = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	const dnsFirst, dnsSecond = "dns|edge.example|" + first, "dns|edge.example|" + second
	stays := func(t *testing.T, job *scannedName, shows ...string) {
		t.Helper()
		for range 3 {
			job.expect("it stays down", nil, shows...)
		}
	}

	t.Run("a name right after it moved", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, "443")
		job.expect("the name moves", []string{"detected " + dnsFirst + " " + dnsSecond}, second, "443")
		job.acceptAll()
		job.expect("the only port is gone", []string{"scan-anomaly"}, second, "down")
		job.expect("it is still gone", []string{"detected " + portKey(443)}, second, "down")
		stays(t, job, second, "down")
		job.expect("it is back", []string{"detected " + portAddressChangeKey(443, second), "recovered " + portKey(443)}, second, "443")
	})
	t.Run("a name right after it moved, next to a live target", func(t *testing.T) {
		t.Parallel()
		alive := false
		settings := dualStackJob(config.DNSComparisonAddressSensitive)
		settings.AssumeAlive = &alive
		settings.Targets = append(settings.Targets, first)
		job := newScannedJob(t, config.NormalizeJob(settings))
		job.scan(first, "443")
		job.expect("the name moves", []string{"detected " + dnsFirst + " " + dnsSecond}, second, "443")
		job.acceptAll()
		job.expect("it goes down", []string{"detected " + portKey(443)}, second, "down")
		stays(t, job, second, "down")
	})
	t.Run("a name that moved while the scans are incomplete", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget, other)
		// Another target times out in every scan, so the baseline learns no host
		// state.
		scan := func(address string, on exposure) model.Snapshot {
			return withHostTimeout(withTarget(t, nameSnapshot([]string{address}, on), other), other)
		}
		open, down := scan(second, exposure{443: {second}}), withHostDown(scan(second, nil), second)
		job.scan(withTarget(t, nameSnapshot([]string{first}, exposure{443: {first}}), other))
		job.expect("the name moves", open, []string{dnsFirst, dnsSecond}, nil)
		job.accept(dnsFirst)
		job.accept(dnsSecond)
		job.expect("its port is reported", open, []string{portAddressChangeKey(443, second)}, nil)
		job.expect("it goes down", down, []string{portKey(443)}, nil)
		job.expect("it stays down", down, nil, nil)
		job.requireIncidents(portKey(443), portAddressChangeKey(443, second))
	})
	t.Run("a name that moved, with an address without a route", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget)
		scan := func(on exposure) model.Snapshot {
			return withoutRoute(nameSnapshot([]string{second, dualStackV6}, on), dualStackV6)
		}
		down := withHostDown(scan(nil), second)
		job.scan(nameSnapshot([]string{first}, exposure{443: {first}}))
		job.expect("the name moves", scan(exposure{443: {second}}), []string{dnsFirst, dnsSecond, "dns|edge.example|" + dualStackV6}, nil)
		for _, key := range incidentKeys(job.state()) {
			job.accept(key)
		}
		// The port was never on the address without a route, so that address does
		// not explain a total loss either. The next scan confirms it.
		if events := job.scan(down); len(events) != 1 || events[0].Type != "scan-anomaly" {
			t.Fatalf("events %#v", events)
		}
		job.expect("the port is gone", down, []string{portKey(443)}, nil)
	})
	t.Run("a closed port that was suppressed for one scan", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget, other)
		scan := func(address string, on exposure) model.Snapshot {
			return withHostTimeout(withTarget(t, nameSnapshot([]string{address}, on), other), other)
		}
		down := withHostDown(scan(second, nil), second)
		job.scan(withTarget(t, nameSnapshot([]string{first}, exposure{443: {first}}), other))
		job.expect("the name moves, and the port closes", scan(second, nil), []string{dnsFirst, dnsSecond, portKey(443)}, nil)
		job.accept(dnsFirst)
		job.accept(dnsSecond)
		job.suppress(portKey(443))
		job.expect("it is suppressed", down, nil, nil)
		job.expect("it is still closed", down, []string{portKey(443)}, nil)
	})
	t.Run("an address whose return was not accepted", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, first, other)
		ports, host := "port|"+first+"|tcp|443", "host|"+first
		up := joined(renamed(t, nameSnapshot([]string{first}, exposure{443: {first}}), dualStackTarget, first))
		down := withHostDown(renamed(t, nameSnapshot([]string{first}, nil), dualStackTarget, first), first)
		up, down = withTarget(t, up, other), withTarget(t, down, other)
		job.scan(down)
		job.expect("it is up with a port", up, []string{host, ports}, nil)
		job.accept(ports)
		job.expect("it is down again", down, []string{ports}, []string{host})
		job.expect("it stays down", down, nil, nil)
		job.requireIncidents(ports)
	})
}

// The baseline expects the second address to be down, while the port on it was
// accepted. The first address still shows the port.
func TestClosedPortOnAnAddressThatIsExpectedDown(t *testing.T) {
	t.Parallel()
	const first, second = "192.0.2.10", "192.0.2.11"
	const host = "host|" + second
	onSecond := portAddressChangeKey(443, second)
	job := newDiscoveredJob(t, dualStackTarget)
	down := withHostDown(nameSnapshot([]string{first, second}, exposure{443: {first}}), second)
	job.scan(down)
	job.expect("the address is up with a port", nameSnapshot([]string{first, second}, exposure{443: {first, second}}), []string{host, onSecond}, nil)
	job.accept(onSecond)
	job.expect("it is down again", down, []string{onSecond}, []string{host})
	job.expect("it stays down", down, nil, nil)
	job.requireIncidents(onSecond)
}

// These outages are explained: a host change reports them, or the scan could not
// see the port. A finding for the port then goes on as it was.
func TestExplainedOutageIsNoClosedPort(t *testing.T) {
	t.Parallel()
	const first, second, third, other = "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"
	const dnsFirst, dnsSecond, dnsThird = "dns|edge.example|" + first, "dns|edge.example|" + second, "dns|edge.example|" + third
	t.Run("a name that moved, with an address that never was up", func(t *testing.T) {
		t.Parallel()
		job := newScannedName(t, false)
		job.scan(first, "443")
		job.expect("the name moves", []string{"detected " + dnsFirst + " " + dnsSecond + " " + dnsThird}, second, "443", third, "down")
		job.acceptAll()
		job.expect("its port is reported", []string{"detected " + portAddressChangeKey(443, second)}, second, "443", third, "down")
		job.expect("it goes down", []string{"detected host|" + second}, second, "down", third, "down")
		job.expect("it stays down", nil, second, "down", third, "down")
	})
	t.Run("a port that is not accepted, on a host that no complete scan saw up", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget, other)
		scan := func(on exposure) model.Snapshot {
			return withHostTimeout(withTarget(t, nameSnapshot([]string{first, second}, on), other), other)
		}
		open, down := scan(exposure{443: {first, second}}), withHostDown(scan(exposure{443: {first}}), second)
		job.scan(withTarget(t, nameSnapshot([]string{first}, exposure{443: {first}}), other))
		job.expect("the address joins", open, []string{dnsSecond}, nil)
		job.accept(dnsSecond)
		job.expect("its port is reported", open, []string{portAddressChangeKey(443, second)}, nil)
		job.expect("it goes down", down, nil, nil)
		job.expect("it stays down", down, nil, nil)
		job.requireIncidents(portAddressChangeKey(443, second))
	})
	t.Run("a port on an address without a route", func(t *testing.T) {
		t.Parallel()
		job := newDiscoveredJob(t, dualStackTarget)
		both := []string{first, dualStackV6}
		job.scan(withHostDown(nameSnapshot(both, nil), dualStackV6))
		job.expect("the address is up with a port", nameSnapshot(both, exposure{443: {dualStackV6}}), []string{"host|" + dualStackV6, portKey(443)}, nil)
		job.accept(portKey(443))
		if events := job.scan(withoutRoute(nameSnapshot(both, nil), dualStackV6)); len(events) != 0 {
			t.Fatalf("events %#v", events)
		}
	})
}

// The expected service was on a host that is down, and the port is open without
// a service on another address. That is no return to the expected service, also
// when the host change is what reports the outage.
func TestServiceIncidentStaysWhileTheHostOfTheServiceIsDown(t *testing.T) {
	t.Parallel()
	const first, second, third = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	const dnsFirst, dnsSecond, dnsThird = "dns|edge.example|" + first, "dns|edge.example|" + second, "dns|edge.example|" + third
	const service = "service|edge.example|tcp|443"
	for _, known := range []bool{true, false} {
		t.Run(map[bool]string{true: "a known host", false: "an unknown host"}[known], func(t *testing.T) {
			t.Parallel()
			job := newDiscoveredJob(t, dualStackTarget)
			job.scan(withServices(nameSnapshot([]string{first}, exposure{443: {first}}), "nginx"))
			moved := withServices(nameSnapshot([]string{second}, exposure{443: {second}}), "caddy")
			job.expect("the name moves to another service", moved, []string{dnsFirst, dnsSecond, service}, nil)
			job.accept(dnsFirst)
			job.accept(dnsSecond)
			if known {
				job.expect("the host is learned", moved, []string{portAddressChangeKey(443, second)}, nil)
			}
			down := withHostDown(nameSnapshot([]string{second, third}, exposure{443: {third}}), second)
			if known {
				job.expect("the host is down", down, []string{dnsThird, "host|" + second}, nil)
			} else {
				// Nothing else tells that the service is gone.
				job.expect("the service is gone", down, []string{dnsThird, service}, nil)
			}
			job.expect("nothing changes", down, nil, nil)
			if !slices.Contains(incidentKeys(job.state()), service) {
				t.Fatalf("incidents %q", incidentKeys(job.state()))
			}
			expected := withHostDown(withServices(nameSnapshot([]string{second, third}, exposure{443: {third}}), "nginx"), second)
			job.expect("the expected service is back", expected, nil, []string{service})
		})
	}
}

// The baseline knows that a host is up because it has a port there. The outage
// of that host is no recovery when the port gets another address, or leaves the
// baseline.
func TestHostIncidentStaysWhileTheHostIsDown(t *testing.T) {
	t.Parallel()
	const first, second, other = "192.0.2.10", "192.0.2.11", "192.0.2.12"
	const dnsSecond, host = "dns|edge.example|" + second, "host|" + second
	// Another target times out in every scan after the first, so the baseline
	// learns no host state.
	scan := func(t *testing.T, on exposure, down bool) model.Snapshot {
		snapshot := withHostTimeout(withTarget(t, nameSnapshot([]string{first, second}, on), other), other)
		if down {
			snapshot = withHostDown(snapshot, second)
		}
		return snapshot
	}
	// accepted returns a job whose only port was accepted on the second address.
	accepted := func(t *testing.T) *routedJob {
		job := newDiscoveredJob(t, dualStackTarget, other)
		job.scan(withTarget(t, nameSnapshot([]string{first}, nil), other))
		job.expect("an address joins with a port", scan(t, exposure{443: {second}}, false), []string{dnsSecond, portKey(443)}, nil)
		job.accept(dnsSecond)
		job.accept(portKey(443))
		return job
	}
	t.Run("the port gets another address", func(t *testing.T) {
		t.Parallel()
		job, down := accepted(t), scan(t, exposure{443: {first}}, true)
		job.expect("the host goes down", scan(t, nil, true), []string{host}, nil)
		job.expect("the port opens on the first address", down, []string{portAddressChangeKey(443, first)}, nil)
		job.accept(portAddressChangeKey(443, first))
		job.expect("the host is still down", down, nil, nil)
		job.requireIncidents(host)
		job.expect("the host is back", scan(t, exposure{443: {first, second}}, false), nil, []string{host})
	})
	t.Run("the port is accepted as closed", func(t *testing.T) {
		t.Parallel()
		job, down := accepted(t), scan(t, nil, true)
		job.expect("the port closes", scan(t, nil, false), []string{portKey(443)}, nil)
		job.expect("the host goes down", down, []string{host}, nil)
		job.accept(portKey(443))
		job.expect("the host is still down", down, nil, nil)
		job.requireIncidents(host)
		job.expect("the host is back", scan(t, nil, false), nil, []string{host})
	})
}

// A scan that still sees what a host finding reports keeps the finding only when
// the baseline has no state of the host. Otherwise the comparison decides.
func TestHostFindingIsKeptWithoutABaselineState(t *testing.T) {
	t.Parallel()
	const first, second = "192.0.2.10", "192.0.2.11"
	key, change := "host|"+second, model.Change{Key: "host|" + second, Kind: "host", Target: second, Old: "up", New: "down"}
	down := withHostDown(nameSnapshot([]string{first, second}, nil), second)
	completeHostDiscoveryStates(&down)
	for _, test := range []struct {
		name  string
		hosts []model.HostState
		want  bool
	}{
		{"a known state", []model.HostState{{Address: second, State: "up"}}, false},
		{"no state", nil, true},
	} {
		state := model.JobState{Baseline: &model.Snapshot{HostStates: test.hosts}, Incidents: map[string]model.Incident{key: {Change: change}}}
		if kept, gone := unobservedHostChangeKeys(&state, down); kept[key] != test.want || gone[key] {
			t.Errorf("%s: kept %v and gone %v", test.name, kept, gone)
		}
	}
}
