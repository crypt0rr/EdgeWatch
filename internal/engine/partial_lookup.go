package engine

import (
	"net"
	"slices"
	"strings"

	"github.com/crypt0rr/edgewatch/internal/model"
)

// leavesTargetIncomplete reports whether the scan did not cover the target of
// failure. A partial lookup leaves out one address family, which
// confirmPartialLookups turns into a failed lookup when the job knows an
// address of that family.
func leavesTargetIncomplete(failure model.TargetCoverageFailure) bool {
	return failure.Reason != model.TargetFailurePartialLookup
}

// confirmPartialLookups turns the partial lookup of a DNS target into a failed
// one when the baseline or an open finding has an address of the family that is
// missing from the answer. The scan is then incomplete for the target, so what
// that address exposed is neither closed nor recovered.
func confirmPartialLookups(state *model.JobState, current *model.Snapshot) {
	for index := range current.TargetFailures {
		failure := &current.TargetFailures[index]
		if leavesTargetIncomplete(*failure) {
			continue
		}
		answer := current.DNS[failure.Target]
		missing := func(address string) bool {
			return net.ParseIP(strings.TrimSpace(address)) != nil &&
				!slices.ContainsFunc(answer, func(resolved string) bool { return sameAddressFamily(resolved, address) })
		}
		if slices.ContainsFunc(knownTargetAddresses(state, failure.Target), missing) {
			failure.Reason = "lookup-failed"
		}
	}
}

// knownTargetAddresses returns the addresses of a DNS target in the baseline
// and in the findings that are open or waiting for confirmation.
func knownTargetAddresses(state *model.JobState, target string) []string {
	var known []string
	if state.Baseline != nil {
		known = append(known, state.Baseline.DNS[target]...)
	}
	add := func(change model.Change, addresses []string) {
		if change.Target == target {
			known = append(append(known, change.Address, change.New), addresses...)
		}
	}
	for _, incident := range state.Incidents {
		add(incident.Change, incident.Addresses)
	}
	for _, pending := range state.Pending {
		add(pending.Change, pending.Addresses)
	}
	return known
}
