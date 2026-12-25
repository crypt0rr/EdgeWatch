package engine

import (
	"cmp"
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
// One rule holds for every kind of finding: a skipped address counts as it was
// when a scan last reached it. The baseline knows what it exposed then, and so
// do the findings that a job still tracks. It follows that
//
//   - a port or service that only the skipped address may still show is not
//     reported as closed, weaker or gone (explains). A port that closed on the
//     addresses that the scan did reach is reported for those addresses;
//   - a finding that the skipped address may still show does not recover
//     (skippedChangeKeys, mayStillShow);
//   - an open finding that the scan still sees on another address goes on as it
//     was, and keeps the skipped address (continuedFindings,
//     changeAddresses). Only a scan that saw a finding confirms it, and
//     only one that saw it gone ends it;
//   - an accepted port keeps the addresses of its finding, so that the baseline
//     knows them too. The store does that.
//
// An address without a route that a job lists itself, and a name without any
// address that has a route, are incomplete coverage instead.
type skippedAddresses struct {
	// byProtocol holds the skipped addresses of each protocol.
	byProtocol map[string]map[string]struct{}
	dns        map[string][]string
	// expected holds the baseline's ports and services of the targets that have
	// a DNS answer, by their key. Only such a target has skipped addresses.
	expected map[string]item
	// recorded holds the addresses that the baseline records for those ports,
	// and answered the ones of them on which the port is open.
	recorded, answered map[baselinePortIndexKey][]string
	// reached holds the targets and protocols, as a key without a port, for
	// which the baseline records any port on an address that the scan skipped.
	reached map[baselinePortIndexKey]bool
	// reported tells for each port in which state it is on single addresses
	// according to the tracked findings, whatever the baseline says.
	reported map[baselinePortIndexKey]map[string]string
}

// skippedInScan returns the addresses that the scan skipped, with what the
// baseline and the tracked findings of state know about them.
func skippedInScan(state *model.JobState, snapshot model.Snapshot) skippedAddresses {
	skipped := skippedInSnapshot(snapshot)
	if !skipped.any() || state.Baseline == nil {
		return skipped
	}
	skipped = skipped.expecting(*state.Baseline)
	skipped.reported = map[baselinePortIndexKey]map[string]string{}
	eachTrackedChange(state, func(finding string, change model.Change) {
		if change.Kind != "port-address" || recovering(state, finding) {
			return
		}
		key, address := skippedPortKey(change.Target, change.Protocol, change.Port), canonicalAddress(change.Address)
		if skipped.reported[key] == nil {
			skipped.reported[key] = map[string]string{}
		}
		skipped.reported[key][address] = lastSeenOnAddress(state, finding, change)
	})
	return skipped
}

// lastSeenOnAddress returns the state of a port when a scan last reached the
// address of a port-address finding. A pending change is newer than an incident
// with the same key.
func lastSeenOnAddress(state *model.JobState, key string, change model.Change) string {
	if pending, waits := state.Pending[key]; waits {
		if pending.Answered > 0 {
			return "open"
		}
		return pending.Change.New
	}
	address := canonicalAddress(change.Address)
	return cmp.Or(state.Incidents[key].AddressStates[address], state.SuppressedAddressStates[key][address], change.New)
}

// expecting adds what the baseline knows about the skipped addresses.
func (s skippedAddresses) expecting(baseline model.Snapshot) skippedAddresses {
	if !s.any() {
		return s
	}
	s.recorded, s.answered = map[baselinePortIndexKey][]string{}, map[baselinePortIndexKey][]string{}
	states := baseline.AddressStateIndex()
	s.reached = map[baselinePortIndexKey]bool{}
	var units []model.Unit
	for _, unit := range baseline.Units {
		if len(s.dns[unit.Target]) == 0 {
			continue
		}
		units = append(units, unit)
		name := skippedPortKey(unit.Target, unit.Protocol, 0)
		for _, port := range unit.Ports {
			key := skippedPortKey(unit.Target, unit.Protocol, port.Port)
			s.recorded[key] = append(s.recorded[key], port.Evidence...)
			for _, address := range port.Evidence {
				if states.State(unit.Protocol, port, address) == "open" {
					s.answered[key] = append(s.answered[key], address)
				}
			}
			s.reached[name] = s.reached[name] || s.hidesAny(unit.Target, unit.Protocol, port.Evidence)
		}
	}
	s.expected = items(model.Snapshot{Units: units})
	return s
}

// recovering reports whether the last scan that observed an open incident saw
// the expected state again, while the incident waits for more such scans. What
// it reports is then no longer what a scan saw last.
func recovering(state *model.JobState, key string) bool {
	_, waits := state.Pending[key]
	return !waits && state.Incidents[key].RecoveryCount > 0
}

func skippedPortKey(target, protocol string, port int) baselinePortIndexKey {
	return baselinePortIndexKey{target: target, protocol: normalizedProtocol(protocol), port: port}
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

// hidesPort reports whether a port that the baseline expects, that a tracked
// finding reports, or that known lists the addresses of, can be on an address
// that the scan skipped. When nothing names an address, any port that the
// baseline knows to be on such an address tells that a scan reached the
// address, so the port may be there too.
func (s skippedAddresses) hidesPort(target, protocol string, port int, known []string) bool {
	return s.hidesPortInState(target, protocol, port, slices.Concat(known, s.recorded[skippedPortKey(target, protocol, port)]), isPositivePortState)
}

// hidesAnswer is hidesPort for a port that the baseline expects to be open. An
// address that was silent does not make a UDP port of a name open.
func (s skippedAddresses) hidesAnswer(target, protocol string, port int) bool {
	return s.hidesPortInState(target, protocol, port, s.answered[skippedPortKey(target, protocol, port)], func(state string) bool { return state == "open" })
}

func (s skippedAddresses) hidesPortInState(target, protocol string, port int, named []string, wanted func(state string) bool) bool {
	// Only a name with a DNS answer has skipped addresses. A job can have tens
	// of thousands of other targets, so leave those out before any search.
	if len(s.dns[target]) == 0 || len(s.byProtocol[normalizedProtocol(protocol)]) == 0 {
		return false
	}
	key := skippedPortKey(target, protocol, port)
	if len(named) == 0 && len(s.recorded[key]) == 0 && len(s.reported[key]) == 0 {
		return s.reached[skippedPortKey(target, protocol, 0)]
	}
	return s.hidesAny(target, protocol, s.lastSeen(target, protocol, port, named, wanted))
}

// lastExposed returns the addresses that are expected to expose a port: the
// named ones, unless a tracked finding reports that the port closed there, and
// the skipped ones on which a tracked finding reports it open. A finding is no
// reason to expect a port on an address that the scan reached.
func (s skippedAddresses) lastExposed(target, protocol string, port int, named []string) []string {
	return s.lastSeen(target, protocol, port, named, isPositivePortState)
}

// lastSeen is lastExposed for the addresses on which the port is expected in a
// wanted state.
func (s skippedAddresses) lastSeen(target, protocol string, port int, named []string, wanted func(state string) bool) []string {
	reported := s.reported[skippedPortKey(target, protocol, port)]
	addresses := slices.DeleteFunc(slices.Clone(named), func(address string) bool {
		state, ok := reported[canonicalAddress(address)]
		return ok && !wanted(state)
	})
	for address, state := range reported {
		if wanted(state) && s.hides(target, protocol, address) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// explains reports whether a difference between a baseline port or service
// and the scan can come only from the addresses that the scan skipped: the
// port is missing or in a weaker state, or fingerprints are missing.
func (s skippedAddresses) explains(before item, now string) bool {
	if !s.any() || !withinExpected(before, now) {
		return false
	}
	if before.Kind == "port" && isPositivePortState(now) {
		return s.hidesAnswer(before.Target, before.Protocol, before.Port)
	}
	return s.hidesPort(before.Target, before.Protocol, before.Port, nil)
}

// withinExpected reports whether value has nothing that the baseline port or
// service does not have: the port is closed, weaker, or as expected, or the
// service has no other fingerprint.
func withinExpected(before item, value string) bool {
	switch before.Kind {
	case "port":
		return !isPositivePortState(value) || value == before.Value || weakerPortState(value, before.Value)
	case "service":
		return fingerprintsWithin(value, before.Value)
	default:
		return false
	}
}

// mayStillShow reports whether an address that the scan skipped may still show
// a tracked port or service finding.
//
// What a finding reports as new, such as an open port or another fingerprint,
// can only be on the addresses that it recorded. When a silent UDP port started
// to answer, that is on the addresses that answered. When a finding reports that
// something is missing, any address that the baseline records for the port can
// bring that back, so those count too.
func (s skippedAddresses) mayStillShow(key string, finding trackedFinding) bool {
	change, expected := finding.change, s.expected[key]
	switch {
	case len(finding.addresses) == 0 || withinExpected(expected, change.New):
		return s.hidesPort(change.Target, change.Protocol, change.Port, finding.addresses)
	case weakerPortState(expected.Value, change.New):
		return s.hidesAny(change.Target, change.Protocol, finding.answered())
	default:
		return s.hidesAny(change.Target, change.Protocol, finding.addresses)
	}
}

// weakerPortState reports whether a port that was open before still is exposed
// in state, but no longer answers.
func weakerPortState(state, before string) bool {
	return before == "open" && state == "open|filtered"
}

// fingerprintsWithin reports whether a name's service value has no
// fingerprint that the value merged does not have.
func fingerprintsWithin(value, merged string) bool {
	if value == "" || value == "not-open" {
		return true
	}
	expected := strings.Split(merged, model.ServiceFingerprintSeparator)
	return !slices.ContainsFunc(strings.Split(value, model.ServiceFingerprintSeparator), func(fingerprint string) bool {
		return !slices.Contains(expected, fingerprint)
	})
}

// continues reports whether a change that the scan reports is what is left of
// a tracked finding with the same key without the addresses that the scan
// skipped: the port is in a weaker state, or fingerprints are missing.
func (s skippedAddresses) continues(finding trackedFinding, change model.Change) bool {
	if finding.change.Kind != change.Kind {
		return false
	}
	switch change.Kind {
	case "port":
		if !weakerPortState(change.New, finding.change.New) {
			return false
		}
		if len(finding.addresses) > 0 {
			return s.hidesAny(change.Target, change.Protocol, finding.answered())
		}
	case "service":
		if change.New == finding.change.New || !fingerprintsWithin(change.New, finding.change.New) {
			return false
		}
	default:
		return false
	}
	return s.mayStillShow(change.Key, finding)
}

// trackedFinding is a finding that a job tracks, with what scans recorded
// about its addresses.
type trackedFinding struct {
	change    model.Change
	addresses []string
	states    map[string]string
}

func pendingFinding(pending model.Pending) trackedFinding {
	return trackedFinding{pending.Change, pending.Addresses, pending.AddressStates}
}

func incidentFinding(incident model.Incident) trackedFinding {
	return trackedFinding{incident.Change, incident.Addresses, incident.AddressStates}
}

func suppressedFinding(state *model.JobState, key string) trackedFinding {
	return trackedFinding{state.SuppressedChanges[key], state.SuppressedAddresses[key], state.SuppressedAddressStates[key]}
}

// stateOn returns the state of the finding's port on one of its addresses when
// a scan last reached the address.
func (f trackedFinding) stateOn(address string) string {
	return cmp.Or(f.states[canonicalAddress(address)], f.change.New)
}

// answered returns the addresses on which the finding's port was open.
func (f trackedFinding) answered() []string {
	return slices.DeleteFunc(slices.Clone(f.addresses), func(address string) bool { return f.stateOn(address) != "open" })
}

// continuedFindings returns the open and suppressed findings that go on although
// the scan reports them in a lesser form, by their key:
//
//   - the lesser form comes only from an address that the scan skipped;
//   - the finding is for one address, whose UDP port no longer answers. The port
//     is still exposed on the address, so this is no new alert.
//
// A finding that waits for its confirmation is not among them. This scan did
// not see it, so it must not confirm it, and what the scan did see must not
// wait for the skipped address. The confirmation starts over with that.
func continuedFindings(state *model.JobState, changes []model.Change, skipped skippedAddresses) map[string]model.Change {
	continued := map[string]model.Change{}
	for _, change := range changes {
		finding := suppressedFinding(state, change.Key)
		if incident, ok := state.Incidents[change.Key]; ok {
			finding = incidentFinding(incident)
		}
		if change.Kind == "port-address" && weakerPortState(change.New, finding.change.New) {
			continued[change.Key] = finding.change
			continue
		}
		if _, waits := state.Pending[change.Key]; waits || recovering(state, change.Key) {
			continue
		}
		if skipped.continues(finding, change) {
			continued[change.Key] = finding.change
		}
	}
	return continued
}

// withoutRepeatedClosures leaves out the closure of a port on the addresses
// that the scan reached while an incident, or a suppressed one, already
// reports that the port closed on every address. The scan only cannot confirm
// that incident, because it skipped the other addresses. When it sees the port
// open on one of the addresses, that incident is over.
func withoutRepeatedClosures(state *model.JobState, current model.Snapshot, skipped skippedAddresses, changes []model.Change) []model.Change {
	if !skipped.any() {
		return changes
	}
	open := positivePortKeys(current)
	return slices.DeleteFunc(changes, func(change model.Change) bool {
		key := portChangeKey(change.Target, change.Protocol, change.Port)
		if _, ok := open[key]; ok || change.Kind != "port-address" || !reportsClosure(change) {
			return false
		}
		return !recovering(state, key) && (reportsClosure(state.Incidents[key].Change) || reportsClosure(state.SuppressedChanges[key]))
	})
}

func reportsClosure(change model.Change) bool { return change.New == "not-open" }

// closureTracked reports whether a tracked finding with the key says that a
// port closed on every address, and no later scan saw it open.
func closureTracked(state *model.JobState, key string) bool {
	return !recovering(state, key) && (reportsClosure(state.Pending[key].Change) || reportsClosure(state.Incidents[key].Change) || reportsClosure(state.SuppressedChanges[key]))
}

// skippedChangeKeys returns the tracked findings that the scan could not
// observe because it skipped an address that may still show them.
func skippedChangeKeys(state *model.JobState, current model.Snapshot, skipped skippedAddresses) map[string]bool {
	hidden := map[string]bool{}
	if !skipped.any() || state.Baseline == nil {
		return hidden
	}
	observed := items(current)
	mark := func(key string, finding trackedFinding) {
		change := finding.change
		switch change.Kind {
		case "port-address":
			if skipped.hides(change.Target, change.Protocol, change.Address) {
				hidden[key] = true
			}
			return
		case "port", "service":
			// What was missing is back on an address that the scan did reach. A
			// finding of something new is not over by that: a silent UDP port on
			// this address says nothing about an answer on the skipped one.
			before := skipped.expected[key]
			asExpected := before.Value == observed[key].Value
			if asExpected && withinExpected(before, change.New) {
				return
			}
			// A service is compared for the whole name only. When the scan sees
			// less than the baseline has, no change tells so, and the service must
			// not count as recovered.
			partial := change.Kind == "service" && !asExpected && skipped.hidesPort(change.Target, change.Protocol, change.Port, finding.addresses)
			if partial || skipped.mayStillShow(key, finding) {
				hidden[key] = true
			}
		}
	}
	for key, pending := range state.Pending {
		mark(key, pendingFinding(pending))
	}
	for key, incident := range state.Incidents {
		mark(key, incidentFinding(incident))
	}
	for key := range state.SuppressedChanges {
		mark(key, suppressedFinding(state, key))
	}
	eachKeyOnlySuppression(state, func(key string) {
		if change, ok := portChangeFromKey(key); ok {
			mark(key, trackedFinding{change: change})
		}
	})
	return hidden
}

// seenAddresses are the addresses that expose the port of a finding. states has
// the state of a port or port-address finding on each of them, unless that is
// the state of the finding everywhere.
type seenAddresses struct {
	all    []string
	states map[string]string
}

// changeAddresses returns, for each change of a DNS target that the scan
// reports, the addresses that expose its port. An address that the scan skipped
// stays listed when the finding already had it: the scan cannot tell whether it
// still exposes the port, so the finding must not recover without it. A scan that
// saw the finding gone also saw it gone there.
func changeAddresses(state *model.JobState, changes []model.Change, current model.Snapshot, skipped skippedAddresses, continued map[string]model.Change) map[string]seenAddresses {
	addresses := map[string]seenAddresses{}
	var units map[string]model.Unit
	var index model.AddressStateIndex
	for _, change := range changes {
		if !isDNSComparisonTarget(change.Target) {
			continue
		}
		reported := change.New
		if finding, ok := continued[change.Key]; ok {
			reported = finding.New
		}
		if change.Kind == "port-address" {
			states := map[string]string{canonicalAddress(change.Address): change.New}
			addresses[change.Key] = seenAddresses{states: model.DifferingStates(states, reported)}
			continue
		}
		if change.Kind != "port" && change.Kind != "service" {
			continue
		}
		if units == nil {
			units, index = unitMap(current), current.AddressStateIndex()
		}
		var seen seenAddresses
		states := map[string]string{}
		for _, port := range units[change.Target+"\x00"+change.Protocol].Ports {
			if port.Port == change.Port && isPositivePortState(port.State) && len(port.Evidence) > 0 {
				seen.all = slices.Clone(port.Evidence)
				for _, address := range port.Evidence {
					states[canonicalAddress(address)] = index.State(change.Protocol, port, address)
				}
				break
			}
		}
		if skipped.any() && !recovering(state, change.Key) {
			for _, finding := range []trackedFinding{pendingFinding(state.Pending[change.Key]), incidentFinding(state.Incidents[change.Key]), suppressedFinding(state, change.Key)} {
				for _, address := range finding.addresses {
					if skipped.hides(change.Target, change.Protocol, address) && !slices.Contains(seen.all, address) {
						seen.all = append(seen.all, address)
						states[canonicalAddress(address)] = finding.stateOn(address)
					}
				}
			}
		}
		if change.Kind == "port" {
			seen.states = model.DifferingStates(states, reported)
		}
		addresses[change.Key] = seen
	}
	return addresses
}
