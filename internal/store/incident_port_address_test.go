package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/crypt0rr/edgewatch/internal/model"
)

const (
	portAddressV4 = "192.0.2.10"
	portAddressV6 = "2001:db8::10"
)

// portAddressBaseline exposes 22 on the IPv4 address and 443 on both
// addresses of a dual-stack DNS target, with a different fingerprint on each.
func portAddressBaseline() model.Snapshot {
	nginx := &model.ServiceObservation{Name: "https", Product: "nginx", Version: "1.25", Method: "probed"}
	caddy := &model.ServiceObservation{Name: "https", Product: "Caddy", Version: "2.8", Method: "probed"}
	snapshot := model.Snapshot{
		Scopes: []model.Scope{{Target: "edge.example", Protocol: "tcp", Ports: "22,443", ServiceDetection: true}},
		DNS:    map[string][]string{"edge.example": {portAddressV4, portAddressV6}},
		Units: []model.Unit{{Target: "edge.example", Protocol: "tcp", Addresses: []string{portAddressV4, portAddressV6}, Ports: []model.PortState{
			{Port: 22, State: "open", Evidence: []string{portAddressV4}},
			{Port: 443, State: "open", Service: portAddressFingerprint(caddy) + " || " + portAddressFingerprint(nginx), Evidence: []string{portAddressV4, portAddressV6}},
		}}},
		Hosts: []model.HostObservation{
			{Address: portAddressV4, SourceTargets: []string{"edge.example"}, DNSNames: []string{"edge.example"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", Ports: []model.PortObservation{{Port: 22, State: "open"}, {Port: 443, State: "open", Service: nginx}}}}},
			{Address: portAddressV6, SourceTargets: []string{"edge.example"}, DNSNames: []string{"edge.example"}, Protocols: []model.ProtocolObservation{{Protocol: "tcp", Ports: []model.PortObservation{{Port: 443, State: "open", Service: caddy}}}}},
		},
		HostStates: []model.HostState{{Address: portAddressV4, State: "up"}, {Address: portAddressV6, State: "up"}},
	}
	snapshot.Normalize()
	return snapshot
}

func portAddressFingerprint(service *model.ServiceObservation) string {
	fingerprint, _ := acceptedServiceForEvidence(&model.Snapshot{Hosts: []model.HostObservation{{Address: "198.51.100.1", Protocols: []model.ProtocolObservation{{Protocol: "tcp", Ports: []model.PortObservation{{Port: 1, Service: service}}}}}}}, "tcp", 1, []string{"198.51.100.1"})
	return fingerprint
}

func portAddressChange(port int, address, oldValue, newValue string) model.Change {
	return model.Change{Key: fmt.Sprintf("port-address|edge.example|tcp|%d|%s", port, address), Kind: "port-address", Target: "edge.example", Protocol: "tcp", Port: port, Address: address, Old: oldValue, New: newValue}
}

func hostPorts(snapshot model.Snapshot, address string) []int {
	var ports []int
	for _, host := range snapshot.Hosts {
		if host.Address != address {
			continue
		}
		for _, protocol := range host.Protocols {
			for _, port := range protocol.Ports {
				ports = append(ports, port.Port)
			}
		}
	}
	return ports
}

func TestAcceptPortAddressChangeUpdatesEvidenceServiceAndHostView(t *testing.T) {
	t.Parallel()
	snapshot := portAddressBaseline()
	nginx := portAddressFingerprint(&model.ServiceObservation{Name: "https", Product: "nginx", Version: "1.25", Method: "probed"})

	opened := portAddressChange(22, "2001:DB8::10", "not-open", "open")
	for range 2 {
		if err := applyAcceptedChange(&snapshot, opened); err != nil {
			t.Fatalf("accept opened port address: %v", err)
		}
	}
	if got := snapshot.Units[0].Ports[0]; !slices.Equal(got.Evidence, []string{portAddressV4, portAddressV6}) || got.Service != "" {
		t.Fatalf("opened port address baseline = %#v", got)
	}
	if got := hostPorts(snapshot, portAddressV6); !slices.Equal(got, []int{22, 443}) {
		t.Fatalf("expected IPv6 host ports = %v", got)
	}

	closed := portAddressChange(443, portAddressV6, "open", "not-open")
	if err := applyAcceptedChange(&snapshot, closed); err != nil {
		t.Fatalf("accept closed port address: %v", err)
	}
	if got := snapshot.Units[0].Ports[1]; !slices.Equal(got.Evidence, []string{portAddressV4}) || got.Service != nginx {
		t.Fatalf("closed port address baseline = %#v, want service %q", got, nginx)
	}
	if got := hostPorts(snapshot, portAddressV6); !slices.Equal(got, []int{22}) {
		t.Fatalf("expected IPv6 host ports after closure = %v", got)
	}
	if got := hostPorts(snapshot, portAddressV4); !slices.Equal(got, []int{22, 443}) {
		t.Fatalf("closure on IPv6 changed the IPv4 host view: %v", got)
	}

	// An address on a host the baseline has no evidence for gets one.
	bare := portAddressBaseline()
	bare.Hosts = nil
	if err := applyAcceptedChange(&bare, opened); err != nil || !slices.Equal(hostPorts(bare, portAddressV6), []int{22}) {
		t.Fatalf("opened port address without host evidence = %#v, %v", bare.Hosts, err)
	}

	// A closure changes nothing for a port without address evidence. An opening
	// gives the port that address. A port that has left the baseline is not
	// exposed anywhere.
	unknown := portAddressBaseline()
	unknown.Units[0].Ports[0].Evidence = nil
	if err := applyAcceptedChange(&unknown, portAddressChange(22, portAddressV6, "open", "not-open")); err != nil || len(unknown.Units[0].Ports[0].Evidence) != 0 {
		t.Fatalf("closure of a port without evidence = %#v, %v", unknown.Units[0].Ports[0], err)
	}
	if err := applyAcceptedChange(&unknown, opened); err != nil || !slices.Equal(unknown.Units[0].Ports[0].Evidence, []string{portAddressV6}) {
		t.Fatalf("opening of a port without evidence = %#v, %v", unknown.Units[0].Ports[0], err)
	}
	gone := portAddressChange(80, portAddressV6, "open", "not-open")
	if err := applyAcceptedChange(&snapshot, gone); err != nil {
		t.Fatalf("closure of a port outside the baseline = %v", err)
	}

	for _, invalid := range []model.Change{
		portAddressChange(80, portAddressV6, "not-open", "open"),
		portAddressChange(22, "", "not-open", "open"),
		portAddressChange(22, "edge.example", "not-open", "open"),
		portAddressChange(22, portAddressV6, "not-open", "closed"),
		{Kind: "port-address", Target: "edge.example", Protocol: "tcp", Address: portAddressV6, New: "open"},
	} {
		if err := applyAcceptedChange(&snapshot, invalid); !errors.Is(err, ErrUnsupportedIncidentChange) {
			t.Fatalf("invalid change %#v error = %v", invalid, err)
		}
	}
}

func TestAcceptPortAddressClosureResolvesMatchingServiceIncident(t *testing.T) {
	t.Parallel()
	nginx := portAddressFingerprint(&model.ServiceObservation{Name: "https", Product: "nginx", Version: "1.25", Method: "probed"})
	for _, test := range []struct {
		name       string
		reported   string
		wantPaired bool
	}{
		{name: "matching service", reported: nginx, wantPaired: true},
		{name: "different service", reported: "https | other | 1 |", wantPaired: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := openTestStore(t)
			record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-port-address"))
			if err != nil {
				t.Fatal(err)
			}
			closed := portAddressChange(443, portAddressV6, "open", "not-open")
			closed.Severity = "info"
			baseline := portAddressBaseline()
			serviceKey := "service|edge.example|tcp|443"
			service := model.Change{Key: serviceKey, Kind: "service", Severity: "warning", Target: "edge.example", Protocol: "tcp", Port: 443, Old: baseline.Units[0].Ports[1].Service, New: test.reported}
			if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
				state.Baseline = &baseline
				state.Incidents[closed.Key] = model.Incident{Change: closed, ScanID: "scan-2"}
				state.Incidents[serviceKey] = model.Incident{Change: service, ScanID: "scan-2"}
				return nil, nil
			}); err != nil {
				t.Fatal(err)
			}
			events, err := defaultTenant(s).AcceptIncidentWithExpectedOutboxAndAudit(ctx, record.ID, record.Job.Name, closed.Key, &IncidentExpectation{Change: closed}, nil, AuditEntry{Action: "incident.accepted", Detail: closed.Key})
			if err != nil {
				t.Fatal(err)
			}
			wantChanges := []model.Change{closed}
			if test.wantPaired {
				wantChanges = append(wantChanges, service)
			}
			if len(events) != 1 || !slices.Equal(events[0].Changes, wantChanges) {
				t.Fatalf("accept events = %#v, want changes %#v", events, wantChanges)
			}
			state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, open := state.Incidents[serviceKey]; open == test.wantPaired {
				t.Fatalf("service incident open = %t after accepting the closure, want %t", open, !test.wantPaired)
			}
			if got := state.Baseline.Units[0].Ports[1]; got.Service != nginx || !slices.Equal(got.Evidence, []string{portAddressV4}) || !state.BaselineModified {
				t.Fatalf("accepted baseline port = %#v modified=%t", got, state.BaselineModified)
			}
		})
	}
}

// An accepted port gets the addresses of its incident, unless the baseline
// already has addresses for it.
func TestAcceptedPortKeepsItsIncidentAddresses(t *testing.T) {
	t.Parallel()
	const joined = "192.0.2.99"
	opened := model.Change{Key: "port|edge.example|tcp|8443", Kind: "port", Target: "edge.example", Protocol: "tcp", Port: 8443, Old: "not-open", New: "open", Severity: "critical"}
	answered := opened
	answered.Key, answered.Port, answered.Old = "port|edge.example|tcp|22", 22, "open|filtered"
	service := opened
	service.Key, service.Kind, service.Old, service.New = "service|edge.example|tcp|8443", "service", "not-open", "https | nginx"
	for _, test := range []struct {
		name      string
		incidents []model.Incident
		accept    string
		want      []string
	}{
		{name: "an address of the DNS answer", incidents: []model.Incident{{Change: opened, Addresses: []string{portAddressV4}}}, accept: opened.Key, want: []string{portAddressV4}},
		{name: "another spelling and order", incidents: []model.Incident{{Change: opened, Addresses: []string{"2001:DB8::10", portAddressV4}}}, accept: opened.Key, want: []string{portAddressV4, portAddressV6}},
		{name: "an address that is not in the DNS answer of the baseline", incidents: []model.Incident{{Change: opened, Addresses: []string{portAddressV6, joined}}}, accept: opened.Key, want: []string{joined, portAddressV6}},
		{name: "an incident without addresses", incidents: []model.Incident{{Change: opened}}, accept: opened.Key},
		{name: "a port that the baseline has addresses for", incidents: []model.Incident{{Change: answered, Addresses: []string{portAddressV4, portAddressV6}}}, accept: answered.Key, want: []string{portAddressV4}},
		{name: "the service of a new port", incidents: []model.Incident{{Change: opened, Addresses: []string{portAddressV4}}, {Change: service, Addresses: []string{portAddressV4}}}, accept: service.Key, want: []string{portAddressV4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			s := openTestStore(t)
			record, err := defaultTenant(s).CreateJob(ctx, testJob("accept-port"))
			if err != nil {
				t.Fatal(err)
			}
			baseline := portAddressBaseline()
			if _, err := s.System().UpdateRuntime(ctx, record.ID, func(state *model.JobState) ([]model.Event, error) {
				state.Baseline = &baseline
				for _, incident := range test.incidents {
					incident.ScanID = "scan-2"
					state.Incidents[incident.Change.Key] = incident
				}
				return nil, nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := defaultTenant(s).AcceptIncidentWithAudit(ctx, record.ID, record.Job.Name, test.accept, AuditEntry{Action: "incident.accepted", Detail: test.accept}); err != nil {
				t.Fatal(err)
			}
			state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
			if err != nil {
				t.Fatal(err)
			}
			port := test.incidents[0].Change.Port
			index := slices.IndexFunc(state.Baseline.Units[0].Ports, func(state model.PortState) bool { return state.Port == port })
			if index < 0 {
				t.Fatalf("accepted port is missing from %#v", state.Baseline.Units[0].Ports)
			}
			if got := state.Baseline.Units[0].Ports[index]; !slices.Equal(got.Evidence, test.want) || got.State != "open" {
				t.Fatalf("accepted port = %#v, want the addresses %q", got, test.want)
			}
		})
	}
}

// udpAddressBaseline has a UDP port that answers on the IPv4 address of a name
// and is silent on the IPv6 address.
func udpAddressBaseline() model.Snapshot {
	silent, answers := "open|filtered", "open"
	host := func(address, state string) model.HostObservation {
		return model.HostObservation{Address: address, SourceTargets: []string{"edge.example"}, DNSNames: []string{"edge.example"}, Protocols: []model.ProtocolObservation{{Protocol: "udp", Ports: []model.PortObservation{{Port: 161, State: state}}}}}
	}
	snapshot := model.Snapshot{
		Scopes: []model.Scope{{Target: "edge.example", Protocol: "udp", Ports: "161"}},
		DNS:    map[string][]string{"edge.example": {portAddressV4, portAddressV6}},
		Units: []model.Unit{{Target: "edge.example", Protocol: "udp", Addresses: []string{portAddressV4, portAddressV6}, Ports: []model.PortState{
			{Port: 161, State: answers, Evidence: []string{portAddressV4, portAddressV6}},
		}}},
		Hosts: []model.HostObservation{host(portAddressV4, answers), host(portAddressV6, silent)},
	}
	snapshot.Normalize()
	return snapshot
}

// An accepted UDP change gives each address the state in which a scan last saw
// it, in the comparison and in the expected host view.
func TestAcceptedUDPChangeKeepsTheStateOfEachAddress(t *testing.T) {
	t.Parallel()
	port := model.Change{Key: "port|edge.example|udp|161", Kind: "port", Target: "edge.example", Protocol: "udp", Port: 161, Old: "not-open", New: "open"}
	onV6 := model.Change{Key: "port-address|edge.example|udp|161|" + portAddressV6, Kind: "port-address", Target: "edge.example", Protocol: "udp", Port: 161, Address: portAddressV6, Old: "not-open", New: "open"}
	silent, silentPort := onV6, port
	silent.New, silentPort.New = "open|filtered", "open|filtered"
	closedOn := func(address string) model.Change {
		return model.Change{Kind: "port-address", Target: "edge.example", Protocol: "udp", Port: 161, Address: address, Old: "open", New: "not-open"}
	}
	silentV6 := map[string]string{portAddressV4: "open", portAddressV6: "open|filtered"}
	both := []string{portAddressV4, portAddressV6}
	for _, test := range []struct {
		name     string
		first    []model.Change
		incident model.Incident
		state    string
		want     map[string]string
	}{
		{name: "a new port", first: []model.Change{{Kind: "port", Target: "edge.example", Protocol: "udp", Port: 161, New: "not-open"}}, incident: model.Incident{Change: port, Addresses: both, AddressStates: silentV6}, state: "open", want: silentV6},
		{name: "a port that answers on both addresses", incident: model.Incident{Change: port, Addresses: both}, state: "open", want: map[string]string{portAddressV4: "open", portAddressV6: "open"}},
		{name: "a port that is silent on both addresses", incident: model.Incident{Change: silentPort, Addresses: both}, state: "open|filtered", want: map[string]string{portAddressV4: "open|filtered", portAddressV6: "open|filtered"}},
		{name: "an address on which no scan saw the answer", first: []model.Change{silentPort}, incident: model.Incident{Change: port, Addresses: []string{portAddressV4}}, state: "open", want: silentV6},
		{name: "an answer without known addresses", first: []model.Change{silentPort}, incident: model.Incident{Change: port}, state: "open", want: map[string]string{portAddressV4: "open", portAddressV6: "open"}},
		{name: "silence on an address that no scan saw", incident: model.Incident{Change: silentPort, Addresses: []string{portAddressV6}}, state: "open|filtered", want: map[string]string{portAddressV4: "open|filtered", portAddressV6: "open|filtered"}},
		{name: "an address that answers", incident: model.Incident{Change: onV6}, state: "open", want: map[string]string{portAddressV4: "open", portAddressV6: "open"}},
		{name: "a new silent address", first: []model.Change{closedOn(portAddressV6)}, incident: model.Incident{Change: silent}, state: "open", want: silentV6},
		{name: "an incident with the state of the name", first: []model.Change{closedOn(portAddressV6)}, incident: model.Incident{Change: onV6, AddressStates: map[string]string{portAddressV6: "open|filtered"}}, state: "open", want: silentV6},
		{name: "the other address closes", incident: model.Incident{Change: closedOn(portAddressV4)}, state: "open", want: map[string]string{portAddressV6: "open|filtered"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			snapshot := udpAddressBaseline()
			for _, change := range test.first {
				if err := applyAcceptedChange(&snapshot, change); err != nil {
					t.Fatal(err)
				}
			}
			if err := applyAcceptedIncidentWithHostIndex(&snapshot, test.incident, buildAcceptedHostAddressIndex(&snapshot), nil); err != nil {
				t.Fatal(err)
			}
			got := snapshot.Units[0].Ports[0]
			if got.State != test.state || len(got.Evidence) != len(test.want) {
				t.Fatalf("accepted port = %#v, want %s on %v", got, test.state, test.want)
			}
			index := snapshot.AddressStateIndex()
			for address, want := range test.want {
				if state := index.State("udp", got, address); state != want {
					t.Errorf("%s has the state %q, want %q", address, state, want)
				}
			}
			for _, host := range snapshot.Hosts {
				var shown string
				if ports := host.Protocols[0].Ports; len(ports) > 0 {
					shown = ports[0].State
				}
				if shown != test.want[host.Address] {
					t.Errorf("host %s shows %q, want %q", host.Address, shown, test.want[host.Address])
				}
			}
		})
	}
}

// A host that is accepted as down leaves no state behind, so that its port is
// reported in full when the address is back.
func TestAcceptedDownHostForgetsTheStateOfItsAddress(t *testing.T) {
	t.Parallel()
	snapshot := udpAddressBaseline()
	snapshot.Units[0].Ports[0].AddressStates = map[string]string{portAddressV4: "open", portAddressV6: "open|filtered"}
	if err := applyAcceptedChange(&snapshot, model.Change{Kind: "host", Target: portAddressV6, Old: "up", New: "down"}); err != nil {
		t.Fatal(err)
	}
	if got := snapshot.Units[0].Ports[0]; !slices.Equal(got.Evidence, []string{portAddressV4}) || len(got.AddressStates) != 1 || got.AddressStates[portAddressV4] != "open" {
		t.Fatalf("port of the down address = %#v", got)
	}
}

// An accepted DNS change edits only the DNS answer of the baseline. An accepted
// host that is down uses that answer to find the ports that are gone. A port on
// an address that no accepted change removed is not gone.
func TestAcceptedDownHostFollowsTheDNSAnswer(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name                              string
		answer, scanned, evidence, joined []string
		want                              []string
	}{
		{name: "an added address", answer: []string{portAddressV4, portAddressV6}, scanned: []string{portAddressV4}, evidence: []string{portAddressV4, portAddressV6}, want: []string{portAddressV4}},
		{name: "the only address of a name that moved", answer: []string{portAddressV6}, scanned: []string{portAddressV4}, evidence: []string{portAddressV4, portAddressV6}},
		{name: "a port on another address that is in the answer", answer: []string{portAddressV4, portAddressV6}, scanned: []string{portAddressV4, portAddressV6}, evidence: []string{"192.0.2.99", portAddressV4, portAddressV6}, want: []string{portAddressV4, "192.0.2.99"}},
		{name: "a removed address that came back", answer: []string{portAddressV6}, scanned: []string{portAddressV4, portAddressV6}, evidence: []string{portAddressV4, portAddressV6}, joined: []string{portAddressV4}, want: []string{portAddressV4}},
		{name: "an address that no scan of the baseline had", answer: []string{portAddressV6}, scanned: []string{portAddressV6}, evidence: []string{portAddressV4, portAddressV6}, want: []string{portAddressV4}},
		{name: "a removed address and one that no scan of the baseline had", answer: []string{portAddressV6}, scanned: []string{portAddressV4, portAddressV6}, evidence: []string{"192.0.2.99", portAddressV4, portAddressV6}, want: []string{portAddressV4, "192.0.2.99"}},
		{name: "a port on addresses outside the answer", answer: []string{portAddressV4}, scanned: []string{portAddressV6, "192.0.2.99"}, evidence: []string{"192.0.2.99", portAddressV6}, want: []string{"192.0.2.99"}},
	} {
		snapshot := model.Snapshot{
			DNS:   map[string][]string{"edge.example": test.answer},
			Units: []model.Unit{{Target: "edge.example", Protocol: "tcp", Addresses: test.scanned, Ports: []model.PortState{{Port: 443, State: "open", Evidence: test.evidence}}}},
		}
		down := model.Incident{Change: model.Change{Kind: "host", Target: portAddressV6, Old: "up", New: "down"}}
		if err := applyAcceptedIncidentWithHostIndex(&snapshot, down, buildAcceptedHostAddressIndex(&snapshot), map[string][]string{"edge.example": test.joined}); err != nil {
			t.Fatal(err)
		}
		var got []string
		if ports := snapshot.Units[0].Ports; len(ports) > 0 {
			got = ports[0].Evidence
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: the port is on %q, want %q", test.name, got, test.want)
		}
	}
}
