package engine

import (
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/crypt0rr/edgewatch/internal/model"
)

// skippedAddresses are the addresses that a scan left out because the host
// has no network route to them, while every target that holds them is a DNS
// name with another address that has one. This is common: a host without IPv6
// scans names that also have IPv6 addresses. Such a scan is complete for the
// rest of the name, so it succeeds, and the comparison leaves these addresses
// out: what they exposed before is neither closed nor recovered.
//
// An address without a route that a job lists itself, and a name without any
// address that has a route, are incomplete coverage instead.
type skippedAddresses struct {
	// byProtocol holds the skipped addresses of each protocol.
	byProtocol map[string]map[string]struct{}
	dns        map[string][]string
}

func skippedInSnapshot(snapshot model.Snapshot) skippedAddresses {
	missing := map[string]map[string]struct{}{}
	for _, host := range snapshot.Hosts {
		for _, protocol := range host.Protocols {
			if !hasNoRoute(protocol.StatusReason) {
				continue
			}
			name := normalizedProtocol(protocol.Protocol)
			if missing[name] == nil {
				missing[name] = map[string]struct{}{}
			}
			missing[name][canonicalAddress(host.Address)] = struct{}{}
		}
	}
	for protocol, addresses := range missing {
		for address := range requiredAddresses(snapshot, protocol, addresses) {
			delete(addresses, address)
		}
		if len(addresses) == 0 {
			delete(missing, protocol)
		}
	}
	if len(missing) == 0 {
		return skippedAddresses{}
	}
	return skippedAddresses{byProtocol: missing, dns: snapshot.DNS}
}

// requiredAddresses returns the addresses, out of those without a route, that
// a scan cannot leave out: a target lists the address itself, or is a name
// without any address that has a route.
func requiredAddresses(snapshot model.Snapshot, protocol string, missing map[string]struct{}) map[string]struct{} {
	required := map[string]struct{}{}
	parsed := map[string]net.IP{}
	for _, scope := range snapshot.Scopes {
		if normalizedProtocol(scope.Protocol) != protocol {
			continue
		}
		target := strings.TrimSpace(scope.Target)
		if isDNSComparisonTarget(target) {
			answer := canonicalAddressSet(snapshot.DNS[target])
			routed := false
			for address := range answer {
				if _, ok := missing[address]; !ok {
					routed = true
					break
				}
			}
			if !routed {
				maps.Copy(required, answer)
			}
			continue
		}
		_, network, err := net.ParseCIDR(target)
		if err != nil {
			required[canonicalAddress(target)] = struct{}{}
			continue
		}
		if len(parsed) == 0 {
			for address := range missing {
				parsed[address] = net.ParseIP(address)
			}
		}
		for address, ip := range parsed {
			if network.Contains(ip) {
				required[address] = struct{}{}
			}
		}
	}
	return required
}

func hasNoRoute(reason string) bool {
	return strings.EqualFold(strings.TrimSpace(reason), model.StatusReasonNoRoute)
}

func normalizedProtocol(protocol string) string {
	return strings.ToLower(strings.TrimSpace(protocol))
}

func (s skippedAddresses) any() bool { return len(s.byProtocol) > 0 }

func (s skippedAddresses) has(protocol, address string) bool {
	_, ok := s.byProtocol[normalizedProtocol(protocol)][canonicalAddress(address)]
	return ok
}

// hasAny reports whether the scan skipped the address for any protocol.
func (s skippedAddresses) hasAny(address string) bool {
	for protocol := range s.byProtocol {
		if s.has(protocol, address) {
			return true
		}
	}
	return false
}

// hides reports whether the scan could not see what an address of target
// exposes. That is so for an address that it skipped, and for one that has
// left the DNS answer when the scan skipped an address of the same family
// that is in the answer: the answer may have changed only from one IPv6
// address to another.
func (s skippedAddresses) hides(target, protocol, address string) bool {
	if !s.any() {
		return false
	}
	address = canonicalAddress(address)
	replaced := false
	for _, resolved := range s.dns[target] {
		if canonicalAddress(resolved) == address {
			return s.has(protocol, address)
		}
		replaced = replaced || sameAddressFamily(resolved, address) && s.has(protocol, resolved)
	}
	return replaced
}

func (s skippedAddresses) hidesAny(target, protocol string, addresses []string) bool {
	return slices.ContainsFunc(addresses, func(address string) bool { return s.hides(target, protocol, address) })
}

func sameAddressFamily(a, b string) bool {
	left, right := net.ParseIP(strings.TrimSpace(a)), net.ParseIP(strings.TrimSpace(b))
	return left != nil && right != nil && (left.To4() == nil) == (right.To4() == nil)
}

// hidesPort reports whether a port that baseline expects, or that known lists
// the addresses of, can be on an address that the scan skipped. When neither
// names an address, any port that baseline knows to be on such an address
// tells that the baseline saw the address, so the port may be there too.
func (s skippedAddresses) hidesPort(baseline model.Snapshot, target, protocol string, port int, known []string) bool {
	// Only a name with a DNS answer has skipped addresses. A job can have tens
	// of thousands of other targets, so leave those out before the search.
	if len(s.dns[target]) == 0 || len(s.byProtocol[normalizedProtocol(protocol)]) == 0 {
		return false
	}
	addresses := slices.Clone(known)
	others := false
	for _, unit := range baseline.Units {
		if unit.Target != target {
			continue
		}
		for _, value := range unit.Ports {
			if value.Port == port && strings.EqualFold(unit.Protocol, protocol) {
				addresses = append(addresses, value.Evidence...)
			} else if !others {
				others = s.hidesAny(target, protocol, value.Evidence)
			}
		}
	}
	if len(addresses) == 0 {
		return others
	}
	return s.hidesAny(target, protocol, addresses)
}

// explains reports whether a difference between a baseline port or service
// and the scan can come only from the addresses that the scan skipped: the
// port is missing or in a weaker state, or fingerprints are missing.
func (s skippedAddresses) explains(baseline model.Snapshot, before item, now string) bool {
	switch before.Kind {
	case "port":
		weaker := before.Value == "open" && now == "open|filtered"
		if isPositivePortState(now) && !weaker {
			return false
		}
	case "service":
		expected := strings.Split(before.Value, model.ServiceFingerprintSeparator)
		for _, fingerprint := range strings.Split(now, model.ServiceFingerprintSeparator) {
			if fingerprint != "" && !slices.Contains(expected, fingerprint) {
				return false
			}
		}
	default:
		return false
	}
	return s.hidesPort(baseline, before.Target, before.Protocol, before.Port, nil)
}

// withoutRepeatedClosures leaves out the closure of a port on the addresses
// that the scan reached while an incident already reports that the port closed
// on every address. The scan only cannot confirm that incident, because it
// skipped the other addresses.
func withoutRepeatedClosures(state *model.JobState, current model.Snapshot, changes []model.Change) []model.Change {
	if !skippedInSnapshot(current).any() {
		return changes
	}
	return slices.DeleteFunc(changes, func(change model.Change) bool {
		if change.Kind != "port-address" || isPositivePortState(change.New) {
			return false
		}
		incident, ok := state.Incidents[portChangeKey(change.Target, change.Protocol, change.Port)]
		return ok && !isPositivePortState(incident.Change.New)
	})
}

// skippedChangeKeys returns the tracked findings that the scan could not
// observe because it skipped an address that may still show them.
func skippedChangeKeys(state *model.JobState, current model.Snapshot) map[string]bool {
	hidden := map[string]bool{}
	skipped := skippedInSnapshot(current)
	if !skipped.any() || state.Baseline == nil {
		return hidden
	}
	expected, observed := items(*state.Baseline), items(current)
	mark := func(key string, change model.Change, addresses []string) {
		switch change.Kind {
		case "port-address":
			if skipped.hides(change.Target, change.Protocol, change.Address) {
				hidden[key] = true
			}
			return
		case "port":
			// The port is back in its expected state on an address that the
			// scan did reach.
			before, wasExpected := expected[key]
			now, isObserved := observed[key]
			if wasExpected && isObserved && before.Value == now.Value {
				return
			}
		case "service":
		default:
			return
		}
		if skipped.hidesPort(*state.Baseline, change.Target, change.Protocol, change.Port, addresses) {
			hidden[key] = true
		}
	}
	for key, pending := range state.Pending {
		mark(key, pending.Change, pending.Addresses)
	}
	for key, incident := range state.Incidents {
		mark(key, incident.Change, incident.Addresses)
	}
	for key, change := range state.SuppressedChanges {
		mark(key, change, nil)
	}
	eachKeyOnlySuppression(state, func(key string) {
		if change, ok := portChangeFromKey(key); ok {
			mark(key, change, nil)
		}
	})
	return hidden
}

// changeAddresses returns, for each port and service change of a DNS target,
// the addresses that expose its port in the scan.
func changeAddresses(changes []model.Change, current model.Snapshot) map[string][]string {
	var addresses map[string][]string
	var units map[string]model.Unit
	for _, change := range changes {
		if (change.Kind != "port" && change.Kind != "service") || !isDNSComparisonTarget(change.Target) {
			continue
		}
		if units == nil {
			units, addresses = unitMap(current), map[string][]string{}
		}
		for _, port := range units[change.Target+"\x00"+change.Protocol].Ports {
			if port.Port == change.Port && isPositivePortState(port.State) && len(port.Evidence) > 0 {
				addresses[change.Key] = slices.Clone(port.Evidence)
				break
			}
		}
	}
	return addresses
}
