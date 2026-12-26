package model

import (
	"maps"
	"testing"
)

func TestAddressStateIndexFindsTheStateOnEachAddress(t *testing.T) {
	const name, v4, v6, unknown = "edge.example", "192.0.2.10", "2001:db8::10", "192.0.2.99"
	port := PortState{Port: 53, State: "open", Evidence: []string{v4, "2001:DB8::10", unknown}}
	snapshot := Snapshot{
		DNS: map[string][]string{name: {v4, v6, unknown}},
		Units: []Unit{
			{Target: name, Protocol: "udp", Ports: []PortState{port, {Port: 123, State: "open|filtered", Evidence: []string{v4}}}},
			{Target: v4, Protocol: "udp", Ports: []PortState{{Port: 161, State: "open", Evidence: []string{"192.0.2.55"}}}},
		},
		Hosts: []HostObservation{
			// Two scans of one address can have different answers.
			{Address: v4, Protocols: []ProtocolObservation{{Protocol: "UDP", Ports: []PortObservation{{Port: 53, State: "open"}, {Port: 53, State: "open|filtered"}}}}},
			{Address: v6, Protocols: []ProtocolObservation{{Protocol: "udp", Ports: []PortObservation{{Port: 53, State: "open|filtered"}, {Port: 123, State: "closed"}}}, {Protocol: "tcp", Ports: []PortObservation{{Port: 53, State: "open"}}}}},
			{Address: "192.0.2.55", Protocols: []ProtocolObservation{{Protocol: "udp", Ports: []PortObservation{{Port: 161, State: "open|filtered"}}}}},
		},
	}
	index := snapshot.AddressStateIndex()
	for _, test := range []struct {
		name     string
		protocol string
		port     PortState
		address  string
		want     string
	}{
		{"an address that answers", "udp", port, v4, "open"},
		{"a silent address", "udp", port, v6, "open|filtered"},
		{"another spelling of the address", "UDP", port, " 2001:DB8::10 ", "open|filtered"},
		{"an address without a row", "udp", port, unknown, "open"},
		{"another protocol", "tcp", port, v6, "open"},
		{"a port that is silent on every address", "udp", snapshot.Units[0].Ports[1], v4, "open|filtered"},
		{"a target that is not a name", "udp", snapshot.Units[1].Ports[0], "192.0.2.55", "open"},
		{"a state that was accepted", "udp", PortState{Port: 53, State: "open", AddressStates: map[string]string{v4: "open|filtered"}}, v4, "open|filtered"},
	} {
		if got := index.State(test.protocol, test.port, test.address); got != test.want {
			t.Errorf("%s: state %q, want %q", test.name, got, test.want)
		}
	}
	if got, want := index.States("udp", port), map[string]string{v4: "open", v6: "open|filtered", unknown: "open"}; !maps.Equal(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
	if got := index.States("tcp", port); got != nil {
		t.Errorf("a port that is open on every address has the states %v", got)
	}
	if got := (Snapshot{}).AddressStateIndex().State("udp", port, v6); got != "open" {
		t.Errorf("state %q without any host", got)
	}
}

func TestSnapshotHashExcludesAddressStates(t *testing.T) {
	snapshot := func(states map[string]string) Snapshot {
		return Snapshot{Units: []Unit{{Target: "edge.example", Protocol: "udp", Ports: []PortState{{Port: 53, State: "open", AddressStates: states}}}}}
	}
	if snapshot(nil).Hash() != snapshot(map[string]string{"192.0.2.10": "open|filtered"}).Hash() {
		t.Fatal("the state on one address changes the hash of the snapshot")
	}
}
