package model

import (
	"net"
	"strings"
)

// A port of a DNS name can be in another state on each of the name's
// addresses. A UDP port is open on an address that answers and open|filtered on
// an address that stays silent, and the name's port is open as soon as one
// address answers. AddressStateIndex finds the state on one address.

// AddressStateIndex holds what the hosts of a snapshot say about the open ports
// of its DNS names.
type AddressStateIndex struct {
	hosts map[addressPort]string
}

type addressPort struct {
	address, protocol string
	port              int
}

// AddressStateIndex returns the index of the snapshot. It reads only the hosts
// on which a DNS name has an open port, because a job can have tens of
// thousands of other hosts.
func (s Snapshot) AddressStateIndex() AddressStateIndex {
	named := map[string]struct{}{}
	for _, unit := range s.Units {
		if _, ok := s.DNS[unit.Target]; !ok {
			continue
		}
		for _, port := range unit.Ports {
			if port.State != "open" {
				continue
			}
			for _, address := range port.Evidence {
				named[canonicalAddress(address)] = struct{}{}
			}
		}
	}
	if len(named) == 0 {
		return AddressStateIndex{}
	}
	index := AddressStateIndex{hosts: map[addressPort]string{}}
	for _, host := range s.Hosts {
		address := canonicalAddress(host.Address)
		if _, ok := named[address]; !ok {
			continue
		}
		for _, protocol := range host.Protocols {
			for _, port := range protocol.Ports {
				key := addressPort{address: address, protocol: strings.ToLower(protocol.Protocol), port: port.Port}
				if port.State == "open" || port.State == "open|filtered" && index.hosts[key] == "" {
					index.hosts[key] = port.State
				}
			}
		}
	}
	return index
}

// State returns the state of a port on one of the addresses that expose it. An
// open port of an older or an edited snapshot can lack the state of an address.
// It then counts as open there.
func (i AddressStateIndex) State(protocol string, port PortState, address string) string {
	if port.State != "open" {
		return port.State
	}
	address = canonicalAddress(address)
	if state := port.AddressStates[address]; state != "" {
		return state
	}
	if state := i.hosts[addressPort{address: address, protocol: strings.ToLower(protocol), port: port.Port}]; state != "" {
		return state
	}
	return port.State
}

// States returns the state of a port on each address that exposes it, or nil
// when the port is in the same state on all of them.
func (i AddressStateIndex) States(protocol string, port PortState) map[string]string {
	states := make(map[string]string, len(port.Evidence))
	for _, address := range port.Evidence {
		states[canonicalAddress(address)] = i.State(protocol, port, address)
	}
	return DifferingStates(states, port.State)
}

// DifferingStates returns the states, or nil when every address has the state
// that a port or a finding has as a whole.
func DifferingStates(states map[string]string, whole string) map[string]string {
	for _, state := range states {
		if state != whole {
			return states
		}
	}
	return nil
}

func canonicalAddress(address string) string {
	address = strings.TrimSpace(address)
	if ip := net.ParseIP(address); ip != nil {
		return ip.String()
	}
	return address
}
