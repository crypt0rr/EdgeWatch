package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// IncidentExpectation is the immutable change snapshot an operator reviewed
// before confirming an incident action. Keeping the expectation separate from
// the runtime incident lets the store reject stale dialogs transactionally.
type IncidentExpectation struct {
	Change model.Change
}

// AcceptIncidentWithExpectedOutboxAndAudit folds one active incident of the
// tenant's job into the current baseline and queues the resulting event for
// the supplied job destinations in the same transaction as the state and
// audit mutation. The expected change must match the current incident
// exactly; this prevents a stale browser dialog from approving a different
// observation. A job of another tenant is ErrNotFound, and nothing changes.
func (ts *TenantStore) AcceptIncidentWithExpectedOutboxAndAudit(ctx context.Context, jobID, jobName, key string, expected *IncidentExpectation, destinations []string, audit AuditEntry) ([]model.Event, error) {
	return ts.updateIncidentAction(ctx, jobID, destinations, []AuditEntry{audit}, func(tx *sql.Tx, state *model.JobState) ([]model.Event, error) {
		if state.Baseline == nil {
			return nil, ErrBaselineNotReady
		}
		incident, ok := state.Incidents[key]
		if !ok {
			return nil, ErrIncidentNotFound
		}
		if !incidentMatchesExpectation(key, incident, expected) {
			return nil, ErrIncidentConflict
		}
		change := incident.Change
		if change.Key == "" {
			change.Key = key
		}

		// A single scan can remove both a positive port and its service
		// fingerprint. Treat the pair as one operator decision so accepting the
		// first row cannot leave the other row (or the old positive port) behind.
		// Keep service-only changes independent: a port that is still open may
		// legitimately lose only its fingerprint. A service that appeared on a
		// port the baseline does not contain yet also needs that port, so the
		// open port incident is accepted with it.
		accepted := []model.Change{change}
		acceptedKeys := []string{key}
		relatedKey, related, hasRelated := relatedIncident(state, key, change)
		if !hasRelated {
			relatedKey, related, hasRelated = newPortIncidentForService(state, key, change)
		}
		if hasRelated {
			// Apply the port first so a paired service removal cannot leave a
			// positive port behind. The order is deterministic regardless of
			// which incident row the administrator selected.
			if change.Kind == "port" {
				accepted = []model.Change{change, related.Change}
				acceptedKeys = []string{key, relatedKey}
			} else {
				accepted = []model.Change{related.Change, change}
				acceptedKeys = []string{relatedKey, key}
			}
		}
		for index := range accepted {
			if accepted[index].Key == "" {
				accepted[index].Key = acceptedKeys[index]
			}
		}
		hostIndex, joined := buildAcceptedHostAddressIndex(state.Baseline), joinedAddresses(state)
		var expectedServices map[string]bool
		if change.Kind == "host" && change.New == "down" {
			expectedServices = baselineServiceKeys(state.Baseline)
			if err := ts.addLastSeenAddresses(ctx, tx, jobID, state.Baseline, joined); err != nil {
				return nil, err
			}
		}
		addedPorts := make(map[string]bool, len(accepted))
		for index, acceptedChange := range accepted {
			if acceptedChange.Kind == "port" && !baselineHasPort(state.Baseline, acceptedChange) {
				addedPorts[fingerprintCandidateKey(acceptedChange)] = true
			}
			observed := state.Incidents[acceptedKeys[index]]
			observed.Change = acceptedChange
			if err := applyAcceptedIncidentWithHostIndex(state.Baseline, observed, hostIndex, joined); err != nil {
				return nil, err
			}
		}
		// Accepting a port's closure on one address of a DNS target recomputes
		// the port's expected service from the addresses that still expose it.
		// A service incident that reported exactly that service is resolved by
		// the same decision; left open, the next scan would announce it as a
		// recovery to the old fingerprint.
		if serviceKey, serviceIncident, ok := serviceIncidentResolvedByPortAddress(state, change); ok {
			resolved := serviceIncident.Change
			if resolved.Key == "" {
				resolved.Key = serviceKey
			}
			accepted = append(accepted, resolved)
			acceptedKeys = append(acceptedKeys, serviceKey)
		}
		for _, resolved := range resolveServicesOfRemovedPorts(state, expectedServices) {
			accepted = append(accepted, resolved)
			acceptedKeys = append(acceptedKeys, resolved.Key)
		}
		// The accepted comparison state is now a deliberate runtime overlay on
		// the immutable source scan. Host explorer endpoints use this marker to
		// avoid serving the source scan's stale expected ports or services.
		state.BaselineModified = true
		for index, acceptedChange := range accepted {
			acceptedKey := acceptedChange.Key
			if acceptedKey == "" {
				acceptedKey = acceptedKeys[index]
			}
			forgetFinding(state, acceptedKey)
			if acceptedChange.Kind != "service" && acceptedChange.Kind != "port" {
				continue
			}
			serviceKey := fingerprintCandidateKey(acceptedChange)
			delete(state.FingerprintCandidates, serviceKey)
			// A port accepted on its own enters the baseline without the
			// service that was reported with it. That fingerprint stays under
			// normal comparison until an administrator accepts a service for
			// the port, or the port's removal; fingerprint learning must not
			// take it silently. Changes are applied port first, so a service
			// accepted together with its new port ends the decision here too.
			if acceptedChange.Kind == "service" || acceptedChange.New == "not-open" {
				delete(state.ServiceDecisionRequired, serviceKey)
			} else if addedPorts[serviceKey] {
				if state.ServiceDecisionRequired == nil {
					state.ServiceDecisionRequired = map[string]bool{}
				}
				state.ServiceDecisionRequired[serviceKey] = true
			}
		}
		return []model.Event{{Type: "incident-accepted", Job: jobName, ScanID: incident.ScanID, Message: acceptedIncidentMessage(len(accepted)), Changes: accepted, CreatedAt: time.Now().UTC()}}, nil
	})
}

// AcceptIncidentWithOutboxAndAudit folds one active incident into the current
// baseline and queues the resulting event for the supplied job destinations in
// the same transaction as the state and audit mutation. It is retained for
// internal callers that already operate inside a trusted, current-state flow;
// HTTP handlers should use the expected-snapshot variant above.
func (ts *TenantStore) AcceptIncidentWithOutboxAndAudit(ctx context.Context, jobID, jobName, key string, destinations []string, audit AuditEntry) ([]model.Event, error) {
	return ts.AcceptIncidentWithExpectedOutboxAndAudit(ctx, jobID, jobName, key, nil, destinations, audit)
}

// AcceptIncidentWithAudit is retained for callers that only need the durable
// state/audit mutation. Passing no destinations deliberately preserves the
// historical silent behavior for those callers.
func (ts *TenantStore) AcceptIncidentWithAudit(ctx context.Context, jobID, jobName, key string, audit AuditEntry) ([]model.Event, error) {
	return ts.AcceptIncidentWithOutboxAndAudit(ctx, jobID, jobName, key, nil, audit)
}

// relatedIncident finds the sibling port/service change for the same scan and
// effective logical target. An empty scan ID is retained for legacy runtime
// state, but non-empty IDs must match so unrelated incidents are never folded
// into one administrator decision.
func relatedIncident(state *model.JobState, key string, change model.Change) (string, model.Incident, bool) {
	if change.Kind != "port" && change.Kind != "service" {
		return "", model.Incident{}, false
	}
	primary := state.Incidents[key]
	primaryScanID := strings.TrimSpace(primary.ScanID)
	for candidateKey, candidate := range state.Incidents {
		if candidateKey == key {
			continue
		}
		if change.Kind == candidate.Change.Kind || (candidate.Change.Kind != "port" && candidate.Change.Kind != "service") {
			continue
		}
		if strings.TrimSpace(candidate.Change.Target) != strings.TrimSpace(change.Target) ||
			!strings.EqualFold(strings.TrimSpace(candidate.Change.Protocol), strings.TrimSpace(change.Protocol)) ||
			candidate.Change.Port != change.Port {
			continue
		}
		// Pair only the disappearance of a port and its fingerprint. A newly
		// opened port can legitimately have a separate service change, and an
		// administrator accepting the port alone must not silently approve that
		// fingerprint too.
		if change.New != "not-open" || candidate.Change.New != "not-open" {
			continue
		}
		candidateScanID := strings.TrimSpace(candidate.ScanID)
		if primaryScanID != "" || candidateScanID != "" {
			// Incident scan identity prevents two observations of the same
			// target/port from being folded together when one is stale.
			if primaryScanID == "" || candidateScanID == "" || primaryScanID != candidateScanID {
				continue
			}
		}
		return candidateKey, candidate, true
	}
	return "", model.Incident{}, false
}

// newPortIncidentForService finds the open port incident that a service
// appearance depends on. A fingerprint cannot be expected on a port that is
// absent from the baseline, so accepting that service also accepts its port.
// The reverse is deliberately not paired: accepting a new port alone leaves
// its fingerprint for a separate decision.
func newPortIncidentForService(state *model.JobState, key string, change model.Change) (string, model.Incident, bool) {
	if change.Kind != "service" || change.New == "not-open" || state.Baseline == nil || baselineHasPort(state.Baseline, change) {
		return "", model.Incident{}, false
	}
	for candidateKey, candidate := range state.Incidents {
		if candidateKey == key || candidate.Change.Kind != "port" {
			continue
		}
		if candidate.Change.Target != change.Target || candidate.Change.Protocol != change.Protocol || candidate.Change.Port != change.Port {
			continue
		}
		if candidate.Change.New == "not-open" || strings.TrimSpace(candidate.Change.New) == "" {
			continue
		}
		return candidateKey, candidate, true
	}
	return "", model.Incident{}, false
}

// serviceIncidentResolvedByPortAddress finds the open service incident of the
// port whose closure on one address was just accepted, when the baseline's
// recomputed service now matches what that incident reported.
func serviceIncidentResolvedByPortAddress(state *model.JobState, change model.Change) (string, model.Incident, bool) {
	if change.Kind != "port-address" || change.New != "not-open" || state.Baseline == nil {
		return "", model.Incident{}, false
	}
	key := fingerprintCandidateKey(change)
	incident, open := state.Incidents[key]
	if !open || incident.Change.Kind != "service" {
		return "", model.Incident{}, false
	}
	unitIndex := findUnit(state.Baseline, change.Target, change.Protocol)
	if unitIndex < 0 {
		return "", model.Incident{}, false
	}
	for _, port := range state.Baseline.Units[unitIndex].Ports {
		if port.Port != change.Port {
			continue
		}
		expected := port.Service
		if expected == "" {
			// A fingerprint that disappeared is reported as not-open.
			expected = "not-open"
		}
		if incident.Change.New != expected {
			break
		}
		return key, incident, true
	}
	return "", model.Incident{}, false
}

// resolveServicesOfRemovedPorts ends the service findings of the ports that a
// decision took out of the baseline, given the service keys that the baseline
// had before. It returns the changes of the incidents that were open. While the
// host of such a port is down, no scan can end these findings, and an incident
// for a service without its port cannot be accepted.
func resolveServicesOfRemovedPorts(state *model.JobState, expected map[string]bool) []model.Change {
	if len(expected) == 0 {
		return nil
	}
	remaining := baselineServiceKeys(state.Baseline)
	var resolved []model.Change
	for _, key := range slices.Sorted(maps.Keys(expected)) {
		if remaining[key] {
			continue
		}
		if incident, open := state.Incidents[key]; open {
			change := incident.Change
			change.Key = key
			resolved = append(resolved, change)
		}
		forgetFinding(state, key)
		delete(state.FingerprintCandidates, key)
		delete(state.ServiceDecisionRequired, key)
	}
	return resolved
}

// forgetFinding removes everything that a job tracks about a finding.
func forgetFinding(state *model.JobState, key string) {
	delete(state.Incidents, key)
	delete(state.Pending, key)
	delete(state.Suppressed, key)
	delete(state.SuppressedChanges, key)
	state.SetSuppressedAddresses(key, nil, nil)
}

// baselineServiceKeys returns the key of the service finding of each port that
// the baseline expects.
func baselineServiceKeys(snapshot *model.Snapshot) map[string]bool {
	keys := map[string]bool{}
	for _, unit := range snapshot.Units {
		for _, port := range unit.Ports {
			keys[fingerprintCandidateKey(model.Change{Target: unit.Target, Protocol: unit.Protocol, Port: port.Port})] = true
		}
	}
	return keys
}

func baselineHasPort(snapshot *model.Snapshot, change model.Change) bool {
	unitIndex := findUnit(snapshot, change.Target, change.Protocol)
	if unitIndex < 0 {
		return false
	}
	for _, port := range snapshot.Units[unitIndex].Ports {
		if port.Port == change.Port {
			return true
		}
	}
	return false
}

func acceptedIncidentMessage(count int) string {
	if count > 1 {
		return fmt.Sprintf("%d related incidents accepted into baseline", count)
	}
	return "Incident accepted into baseline"
}

// SuppressIncidentWithExpectedOutboxAndAudit hides an active incident of the
// tenant's job for exactly one future successful scan and queues the action
// event for the supplied job destinations transactionally. The expected
// change must match the current incident exactly so a stale dialog cannot
// suppress new evidence. A job of another tenant is ErrNotFound, and nothing
// changes.
func (ts *TenantStore) SuppressIncidentWithExpectedOutboxAndAudit(ctx context.Context, jobID, jobName, key string, expected *IncidentExpectation, destinations []string, audit AuditEntry) ([]model.Event, error) {
	return ts.updateIncidentAction(ctx, jobID, destinations, []AuditEntry{audit}, func(_ *sql.Tx, state *model.JobState) ([]model.Event, error) {
		incident, ok := state.Incidents[key]
		if !ok {
			return nil, ErrIncidentNotFound
		}
		if !incidentMatchesExpectation(key, incident, expected) {
			return nil, ErrIncidentConflict
		}
		if state.Suppressed == nil {
			state.Suppressed = map[string]int{}
		}
		if state.SuppressedChanges == nil {
			state.SuppressedChanges = map[string]model.Change{}
		}
		state.Suppressed[key] = 1
		change := incident.Change
		if change.Key == "" {
			change.Key = key
		}
		state.SuppressedChanges[key] = change
		state.SetSuppressedAddresses(key, incident.Addresses, incident.AddressStates)
		delete(state.Incidents, key)
		delete(state.Pending, key)
		return []model.Event{{Type: "incident-suppressed", Job: jobName, ScanID: incident.ScanID, Message: "Incident suppressed for the next scan", Changes: []model.Change{change}, CreatedAt: time.Now().UTC()}}, nil
	})
}

// SuppressIncidentWithOutboxAndAudit hides an active incident for exactly one
// future successful scan and queues the action event for the supplied job
// destinations transactionally. It is retained for trusted internal callers;
// HTTP handlers should use the expected-snapshot variant above.
func (ts *TenantStore) SuppressIncidentWithOutboxAndAudit(ctx context.Context, jobID, jobName, key string, destinations []string, audit AuditEntry) ([]model.Event, error) {
	return ts.SuppressIncidentWithExpectedOutboxAndAudit(ctx, jobID, jobName, key, nil, destinations, audit)
}

// SuppressIncidentWithAudit is retained for source compatibility with callers
// that do not provide notification destinations.
func (ts *TenantStore) SuppressIncidentWithAudit(ctx context.Context, jobID, jobName, key string, audit AuditEntry) ([]model.Event, error) {
	return ts.SuppressIncidentWithOutboxAndAudit(ctx, jobID, jobName, key, nil, audit)
}

func incidentMatchesExpectation(key string, incident model.Incident, expected *IncidentExpectation) bool {
	// A nil expectation is used only by the legacy trusted wrappers below. HTTP
	// callers always provide the reviewed change snapshot.
	if expected == nil {
		return true
	}
	actual := incident.Change
	if actual.Key == "" {
		actual.Key = key
	}
	want := expected.Change
	if want.Key == "" {
		want.Key = key
	}
	return actual == want
}

// updateIncidentAction applies a baseline/incident mutation only when the job
// is not actively scanning. Keeping the active-scan check, state transition,
// event write, and audit insert in one transaction prevents a scan from
// finishing against a half-applied operator decision.
//
// The transaction first confirms that the job belongs to the tenant. Every
// later statement names only the job, so a job of another tenant is
// ErrNotFound, as an unknown job is, before anything is read or written.
func (ts *TenantStore) updateIncidentAction(ctx context.Context, jobID string, destinations []string, audits []AuditEntry, fn func(*sql.Tx, *model.JobState) ([]model.Event, error)) ([]model.Event, error) {
	if err := ts.ready(); err != nil {
		return nil, err
	}
	tx, err := ts.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var owned int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM jobs WHERE id=? AND tenant_id=?`, jobID, ts.scope.id).Scan(&owned); errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: job %s", ErrNotFound, jobID)
	} else if err != nil {
		return nil, err
	}
	active, err := jobActiveTx(ctx, tx, jobID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if active {
		return nil, ErrJobScanActive
	}
	epochBefore, err := runtimeBaselineEpochTx(ctx, tx, jobID)
	if err != nil {
		return nil, err
	}
	events, err := updateRuntimeTxWithOutbox(ctx, tx, jobID, destinations, func(state *model.JobState) ([]model.Event, error) {
		return fn(tx, state)
	})
	if err != nil {
		return nil, err
	}
	epochAfter, err := runtimeBaselineEpochTx(ctx, tx, jobID)
	if err != nil {
		return nil, err
	}
	if epochAfter != epochBefore {
		// Accepting an incident changes the comparison baseline, which fences
		// paused resumable progress. Discard that progress in this transaction,
		// as baseline reset and approval do, so the next trigger starts a fresh
		// cycle instead of reporting the fenced cycle as a failed scan.
		if err := discardUnpromotedCyclesTx(ctx, tx, jobID, "incident accepted", time.Now().UTC()); err != nil {
			return nil, err
		}
	}
	if err := ts.insertAuditEntries(ctx, tx, audits, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return events, nil
}

func fingerprintCandidateKey(change model.Change) string {
	return fmt.Sprintf("service|%s|%s|%d", change.Target, change.Protocol, change.Port)
}

// applyAcceptedChange updates the comparison fields represented by an
// incident. The immutable scan history remains untouched; the runtime
// baseline's host evidence is updated only enough for the expected host view
// to agree with its accepted port/service state.
func applyAcceptedChange(snapshot *model.Snapshot, change model.Change) error {
	return applyAcceptedIncidentWithHostIndex(snapshot, model.Incident{Change: change}, buildAcceptedHostAddressIndex(snapshot), nil)
}

// applyAcceptedIncidentWithHostIndex applies the change of an incident. The
// incident also tells on which addresses of a DNS name, and in which state, a
// scan last saw the port. joined has the addresses of each name that scans reach
// and that can be missing in the baseline's DNS answer.
func applyAcceptedIncidentWithHostIndex(snapshot *model.Snapshot, incident model.Incident, hostIndex acceptedHostAddressIndex, joined map[string][]string) error {
	if snapshot == nil {
		return ErrBaselineNotReady
	}
	change := incident.Change
	switch change.Kind {
	case "port":
		return acceptPortIncidentWithIndex(snapshot, incident, hostIndex)
	case "port-address":
		return acceptPortAddressIncident(snapshot, incident)
	case "service":
		return acceptServiceChangeWithIndex(snapshot, change, hostIndex)
	case "host":
		return acceptHostChangeWithIndex(snapshot, change, hostIndex, joined)
	case "dns-added", "dns-removed":
		return acceptDNSChange(snapshot, change)
	default:
		return fmt.Errorf("%w: %s", ErrUnsupportedIncidentChange, change.Kind)
	}
}

// joinedAddresses returns the addresses that joined the DNS answer of each name
// while nobody accepted that change yet. The baseline's answer lacks them, but
// scans reach them, and a port can be accepted on one of them.
func joinedAddresses(state *model.JobState) map[string][]string {
	joined := map[string][]string{}
	add := func(change model.Change) {
		if change.Kind == "dns-added" {
			joined[change.Target] = append(joined[change.Target], change.New)
		}
	}
	for _, incident := range state.Incidents {
		add(incident.Change)
	}
	for _, pending := range state.Pending {
		add(pending.Change)
	}
	for _, change := range state.SuppressedChanges {
		add(change)
	}
	return joined
}

// lastSeenScansQuery selects, newest first, the last scan of job ?1 of tenant ?2
// that was compared or was a sample of the baseline, and the last complete one.
// That is one scan, unless the last one is incomplete.
const lastSeenScansQuery = `SELECT snapshot_json FROM scans WHERE tenant_id=?2 AND id IN (
 (SELECT id FROM scans WHERE job_id=?1 AND tenant_id=?2 AND status IN ('success','incomplete') AND comparison<>'` + model.ScanComparisonNotCompared + `' ORDER BY finished_at DESC,id DESC LIMIT 1),
 (SELECT id FROM scans WHERE job_id=?1 AND tenant_id=?2 AND status='success' AND comparison<>'` + model.ScanComparisonNotCompared + `' ORDER BY finished_at DESC,id DESC LIMIT 1))
 ORDER BY finished_at DESC,id DESC`

// addLastSeenAddresses adds what the last scans saw of the job's DNS names, and
// no finding tells. Accepting that a host is down needs it to know which ports
// another address still exposes:
//
//   - joined gets the last DNS answer of each name. An incomplete scan does not
//     report that an address joined a name when it could not cover the whole
//     name.
//   - The baseline ports of a job in aggregate mode get the addresses that
//     expose them. Such a job never reports that a port is on another address.
func (ts *TenantStore) addLastSeenAddresses(ctx context.Context, tx *sql.Tx, jobID string, baseline *model.Snapshot, joined map[string][]string) error {
	if !slices.ContainsFunc(baseline.Units, func(unit model.Unit) bool { return net.ParseIP(normalizedAcceptedTarget(unit.Target)) == nil }) {
		return nil
	}
	var definition []byte
	if err := tx.QueryRowContext(ctx, `SELECT definition_json FROM jobs WHERE id=? AND tenant_id=?`, jobID, ts.scope.id).Scan(&definition); err != nil {
		return err
	}
	job, err := unmarshalJob(definition)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, lastSeenScansQuery, jobID, ts.scope.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	answered := map[string]bool{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var seen model.Snapshot
		if err := json.Unmarshal(raw, &seen); err != nil {
			return err
		}
		for target, answer := range seen.DNS {
			if !answered[target] {
				answered[target] = true
				joined[target] = append(joined[target], answer...)
			}
		}
		if job.DNSComparisonMode == config.DNSComparisonAggregate {
			addExposingAddresses(baseline, seen)
		}
	}
	return rows.Err()
}

// addExposingAddresses adds the addresses on which a scan saw the ports of DNS
// names to the ports that the baseline has already.
func addExposingAddresses(baseline *model.Snapshot, seen model.Snapshot) {
	for _, unit := range seen.Units {
		// A job can have tens of thousands of other targets, so leave those out
		// before any search.
		if _, named := seen.DNS[unit.Target]; !named {
			continue
		}
		unitIndex := findUnit(baseline, unit.Target, unit.Protocol)
		if unitIndex < 0 {
			continue
		}
		exposing := make(map[int][]string, len(unit.Ports))
		for _, port := range unit.Ports {
			if positiveAcceptedPortState(port.State) {
				exposing[port.Port] = port.Evidence
			}
		}
		ports := baseline.Units[unitIndex].Ports
		for index := range ports {
			if !positiveAcceptedPortState(ports[index].State) {
				continue
			}
			for _, address := range exposing[ports[index].Port] {
				appendUniqueString(&ports[index].Evidence, normalizedAcceptedTarget(address))
			}
		}
	}
}

func acceptHostChangeWithIndex(snapshot *model.Snapshot, change model.Change, hostIndex acceptedHostAddressIndex, joined map[string][]string) error {
	address := normalizedAcceptedTarget(change.Target)
	if net.ParseIP(address) == nil || (change.New != "up" && change.New != "down") {
		return fmt.Errorf("%w: invalid host-state change", ErrUnsupportedIncidentChange)
	}
	if change.New == "down" {
		for unitIndex := range snapshot.Units {
			unit := &snapshot.Units[unitIndex]
			unitTarget := normalizedAcceptedTarget(unit.Target)
			if unitTarget == address {
				unit.Ports = nil
				continue
			}
			answer := slices.Concat(snapshot.DNS[unit.Target], joined[unit.Target])
			resolves := func(address string) bool {
				return slices.ContainsFunc(answer, func(resolved string) bool { return normalizedAcceptedTarget(resolved) == address })
			}
			// An accepted DNS change edits only the answer. An address that it added
			// is only there, and one that it removed is still among the addresses
			// that the baseline's scan had.
			scanned := func(address string) bool {
				_, ok := hostIndex[unitTarget][address]
				return ok
			}
			removed := func(address string) bool { return scanned(address) && !resolves(address) }
			if !scanned(address) && !resolves(address) {
				continue
			}
			ports := unit.Ports[:0]
			for _, port := range unit.Ports {
				if !positiveAcceptedPortState(port.State) {
					ports = append(ports, port)
					continue
				}
				if len(port.Evidence) == 0 {
					if len(unit.Addresses) == 1 && normalizedAcceptedTarget(unit.Addresses[0]) == address {
						continue
					}
					// Without address-specific evidence, keep an aggregate positive
					// port when sibling DNS answers may still provide it.
					ports = append(ports, port)
					continue
				}
				remaining := make([]string, 0, len(port.Evidence))
				for _, evidence := range port.Evidence {
					if normalizedAcceptedTarget(evidence) != address {
						remaining = append(remaining, normalizedAcceptedTarget(evidence))
					}
				}
				// A port keeps an address that an accepted DNS change removed.
				// When only such addresses remain, the port is gone.
				if len(remaining) == 0 || resolves(address) && len(slices.DeleteFunc(slices.Clone(remaining), removed)) == 0 {
					continue
				}
				port.Evidence = remaining
				delete(port.AddressStates, address)
				if service, found := acceptedServiceForEvidence(snapshot, unit.Protocol, port.Port, remaining); found {
					port.Service = service
				}
				ports = append(ports, port)
			}
			unit.Ports = ports
		}
	}
	states := make(map[string]string, len(snapshot.HostStates)+1)
	for _, state := range snapshot.HostStates {
		if normalizedAcceptedTarget(state.Address) != address {
			states[normalizedAcceptedTarget(state.Address)] = state.State
		}
	}
	states[address] = change.New
	snapshot.HostStates = snapshot.HostStates[:0]
	for hostAddress, state := range states {
		snapshot.HostStates = append(snapshot.HostStates, model.HostState{Address: hostAddress, State: state})
	}
	for hostIndex := range snapshot.Hosts {
		host := &snapshot.Hosts[hostIndex]
		if normalizedAcceptedTarget(host.Address) != address {
			continue
		}
		if change.New == "down" {
			host.Status = "unreachable"
			host.StatusReason = "accepted-host-down"
		} else {
			host.Status = "up"
			host.StatusReason = "accepted-host-up"
		}
		for protocolIndex := range host.Protocols {
			protocol := &host.Protocols[protocolIndex]
			protocol.DiscoveryState = change.New
			if change.New == "down" {
				protocol.Status = "unreachable"
				protocol.StatusReason = "accepted-host-down"
				protocol.Ports = nil
				protocol.StateSummaries = nil
			} else {
				protocol.Status = "up"
				protocol.StatusReason = "accepted-host-up"
			}
		}
	}
	snapshot.Normalize()
	return nil
}

func positiveAcceptedPortState(state string) bool {
	state = strings.ToLower(strings.TrimSpace(state))
	return state == "open" || state == "open|filtered"
}

func acceptedServiceForEvidence(snapshot *model.Snapshot, protocol string, port int, addresses []string) (string, bool) {
	allowed := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		allowed[normalizedAcceptedTarget(address)] = struct{}{}
	}
	services := map[string]struct{}{}
	found := false
	for _, host := range snapshot.Hosts {
		if _, ok := allowed[normalizedAcceptedTarget(host.Address)]; !ok {
			continue
		}
		for _, observation := range host.Protocols {
			if !strings.EqualFold(observation.Protocol, protocol) {
				continue
			}
			for _, observedPort := range observation.Ports {
				if observedPort.Port != port {
					continue
				}
				found = true
				service := observedPort.Service
				if service == nil {
					continue
				}
				var fingerprint string
				switch service.Method {
				case "accepted":
					// Accepted fingerprints are stored verbatim in Product. Rebuilding
					// them from the descriptive fields would produce a different value
					// and cause an unchanged next scan to look like a service change.
					fingerprint = strings.TrimSpace(service.Product)
				case "probed":
					fingerprint = strings.TrimSpace(model.Fingerprint(service.Name, service.Product, service.Version, service.ExtraInfo, service.CPEs))
				default:
					// Nmap's table-only service guesses are descriptive metadata; the
					// scanner does not include them in the baseline fingerprint.
					continue
				}
				if fingerprint != "" {
					services[fingerprint] = struct{}{}
				}
			}
		}
	}
	if !found {
		return "", false
	}
	if len(services) == 0 {
		return "", true
	}
	values := make([]string, 0, len(services))
	for service := range services {
		values = append(values, service)
	}
	sort.Strings(values)
	return strings.Join(values, " || "), true
}

func acceptPortChange(snapshot *model.Snapshot, change model.Change) error {
	return acceptPortIncidentWithIndex(snapshot, model.Incident{Change: change}, buildAcceptedHostAddressIndex(snapshot))
}

func acceptPortIncidentWithIndex(snapshot *model.Snapshot, incident model.Incident, hostIndex acceptedHostAddressIndex) error {
	change := incident.Change
	if strings.TrimSpace(change.Target) == "" || strings.TrimSpace(change.Protocol) == "" || change.Port < 1 || change.Port > 65535 {
		return fmt.Errorf("%w: invalid port change", ErrUnsupportedIncidentChange)
	}
	unitIndex := findUnit(snapshot, change.Target, change.Protocol)
	if change.New == "not-open" {
		if unitIndex < 0 {
			return nil
		}
		ports := snapshot.Units[unitIndex].Ports[:0]
		for _, port := range snapshot.Units[unitIndex].Ports {
			if port.Port != change.Port {
				ports = append(ports, port)
			}
		}
		snapshot.Units[unitIndex].Ports = ports
		syncAcceptedPortHostsWithIndex(snapshot, change, nil, hostIndex)
		snapshot.Normalize()
		return nil
	}
	if strings.TrimSpace(change.New) == "" {
		return fmt.Errorf("%w: port state is empty", ErrUnsupportedIncidentChange)
	}
	if unitIndex < 0 {
		snapshot.Units = append(snapshot.Units, model.Unit{Target: change.Target, Protocol: change.Protocol})
		unitIndex = len(snapshot.Units) - 1
	}
	ports := &snapshot.Units[unitIndex].Ports
	portIndex := slices.IndexFunc(*ports, func(port model.PortState) bool { return port.Port == change.Port })
	if portIndex < 0 {
		portIndex = len(*ports)
		*ports = append(*ports, model.PortState{Port: change.Port})
	}
	port := &(*ports)[portIndex]
	if len(port.Evidence) == 0 && positiveAcceptedPortState(change.New) {
		port.Evidence = acceptedPortAddresses(incident.Addresses)
	}
	// The other names keep what they expect, so sync the hosts, which all names
	// share, before this name gets its new state.
	states := acceptedAddressStates(snapshot.AddressStateIndex(), *port, incident)
	syncAcceptedPortHostsWithIndex(snapshot, change, states, hostIndex)
	port.State, port.AddressStates = change.New, nil
	if strings.EqualFold(change.Protocol, "udp") && change.New == "open" {
		port.AddressStates = states
	}
	snapshot.Normalize()
	return nil
}

// acceptedPortAddresses returns the addresses that an accepted port of a DNS
// target gets when the baseline has none for it: the ones that its incident
// recorded. The next scans compare the port on each of them, also while an
// address of the name has no network route and no scan can supply all its
// addresses.
//
// An address that is not in the baseline's DNS answer is recorded too, because
// the user accepted the port on it. Its ports are compared once that DNS change
// is accepted, and the port must not be reported as new there.
func acceptedPortAddresses(recorded []string) []string {
	addresses := make([]string, 0, len(recorded))
	for _, address := range recorded {
		addresses = append(addresses, normalizedAcceptedTarget(address))
	}
	slices.Sort(addresses)
	return addresses
}

// acceptedAddressStates returns the state that an accepted port of a DNS name
// gets on each address that the baseline has for it: the state in which a scan
// last saw it there, or else the accepted state. A silent UDP port does not
// become open because the port answers on another address, so a later answer on
// the silent address is still reported.
//
// An incident lists the addresses on which scans saw the port. Any other address
// was closed, down or skipped then, and the incident says nothing about it. When
// the port was silent there in the baseline, it stays so.
func acceptedAddressStates(baseline model.AddressStateIndex, port model.PortState, incident model.Incident) map[string]string {
	seen := acceptedPortAddresses(incident.Addresses)
	states := make(map[string]string, len(port.Evidence))
	for _, address := range port.Evidence {
		address = normalizedAcceptedTarget(address)
		states[address] = cmp.Or(incident.AddressStates[address], incident.Change.New)
		if len(seen) > 0 && !slices.Contains(seen, address) && baseline.State(incident.Change.Protocol, port, address) == "open|filtered" {
			states[address] = "open|filtered"
		}
	}
	return states
}

// acceptPortAddressChange records that a port of a DNS target is now, or is
// no longer, exposed on one of the target's resolved addresses. The logical
// port stays in the baseline. Its address evidence changes, the expected host
// view of the address follows, and a closure recomputes the port's expected
// service from the addresses that still expose it, as an accepted host-down
// change does.
func acceptPortAddressChange(snapshot *model.Snapshot, change model.Change) error {
	return acceptPortAddressIncident(snapshot, model.Incident{Change: change})
}

func acceptPortAddressIncident(snapshot *model.Snapshot, incident model.Incident) error {
	change := incident.Change
	address := normalizedAcceptedTarget(change.Address)
	if strings.TrimSpace(change.Target) == "" || strings.TrimSpace(change.Protocol) == "" || change.Port < 1 || change.Port > 65535 || net.ParseIP(address) == nil {
		return fmt.Errorf("%w: invalid port address change", ErrUnsupportedIncidentChange)
	}
	opened := positiveAcceptedPortState(change.New)
	if !opened && change.New != "not-open" {
		return fmt.Errorf("%w: invalid port address state", ErrUnsupportedIncidentChange)
	}
	unitIndex := findUnit(snapshot, change.Target, change.Protocol)
	portIndex := -1
	if unitIndex >= 0 {
		for i := range snapshot.Units[unitIndex].Ports {
			if snapshot.Units[unitIndex].Ports[i].Port == change.Port {
				portIndex = i
				break
			}
		}
	}
	if portIndex < 0 {
		// A port that has left the baseline is not exposed on any address.
		if !opened {
			return nil
		}
		return fmt.Errorf("%w: baseline port is missing", ErrUnsupportedIncidentChange)
	}
	port := &snapshot.Units[unitIndex].Ports[portIndex]
	if len(port.Evidence) == 0 && !opened {
		// The port's addresses are unknown, and the next complete scan records
		// them. There is no expectation to change.
		return nil
	}
	evidence := make([]string, 0, len(port.Evidence)+1)
	for _, existing := range port.Evidence {
		if existing = normalizedAcceptedTarget(existing); existing != address {
			evidence = append(evidence, existing)
		}
	}
	if opened {
		evidence = append(evidence, address)
	}
	port.Evidence = evidence
	// The name's port can be open while this address stays silent, so the
	// address gets the state in which a scan last saw it.
	state := cmp.Or(incident.AddressStates[address], change.New)
	delete(port.AddressStates, address)
	if opened && port.State == "open" && strings.EqualFold(change.Protocol, "udp") {
		if port.AddressStates == nil {
			port.AddressStates = map[string]string{}
		}
		port.AddressStates[address] = state
	}
	syncAcceptedPortAddressHost(snapshot, change, address, state, opened)
	if !opened && len(evidence) > 0 {
		if service, found := acceptedServiceForEvidence(snapshot, change.Protocol, change.Port, evidence); found {
			port.Service = service
		}
	}
	snapshot.Normalize()
	return nil
}

// syncAcceptedPortAddressHost adds the accepted port to, or removes it from,
// the expected host view of one address. Other addresses of the target keep
// their own evidence.
func syncAcceptedPortAddressHost(snapshot *model.Snapshot, change model.Change, address, state string, opened bool) {
	if opened {
		target := normalizedAcceptedTarget(change.Target)
		ensureAcceptedHostProtocols(snapshot, change, acceptedHostAddressIndex{target: {address: {}}})
	}
	keepAddressStates(snapshot, change)
	for hostIndex := range snapshot.Hosts {
		host := &snapshot.Hosts[hostIndex]
		if normalizedAcceptedTarget(host.Address) != address {
			continue
		}
		for protocolIndex := range host.Protocols {
			protocol := &host.Protocols[protocolIndex]
			if !strings.EqualFold(protocol.Protocol, change.Protocol) {
				continue
			}
			ports := protocol.Ports[:0]
			found := false
			for _, port := range protocol.Ports {
				if port.Port != change.Port {
					ports = append(ports, port)
					continue
				}
				if opened {
					port.State = state
					ports = append(ports, port)
					found = true
				}
			}
			if opened && !found {
				ports = append(ports, model.PortObservation{Port: change.Port, State: state})
			}
			protocol.Ports = ports
		}
	}
}

func acceptServiceChange(snapshot *model.Snapshot, change model.Change) error {
	return acceptServiceChangeWithIndex(snapshot, change, buildAcceptedHostAddressIndex(snapshot))
}

func acceptServiceChangeWithIndex(snapshot *model.Snapshot, change model.Change, hostIndex acceptedHostAddressIndex) error {
	if strings.TrimSpace(change.Target) == "" || strings.TrimSpace(change.Protocol) == "" || change.Port < 1 || change.Port > 65535 {
		return fmt.Errorf("%w: invalid service change", ErrUnsupportedIncidentChange)
	}
	unitIndex := findUnit(snapshot, change.Target, change.Protocol)
	if unitIndex < 0 {
		// A port-removal incident and its service-removal incident are emitted
		// together. If the administrator accepts the port first, the related
		// service change is already reflected by the missing unit and is safe to
		// acknowledge as an idempotent no-op.
		if change.New == "not-open" {
			return nil
		}
		return fmt.Errorf("%w: baseline port is missing", ErrUnsupportedIncidentChange)
	}
	for i := range snapshot.Units[unitIndex].Ports {
		if snapshot.Units[unitIndex].Ports[i].Port == change.Port {
			snapshot.Units[unitIndex].Ports[i].Service = ""
			if change.New != "not-open" {
				if strings.TrimSpace(change.New) == "" {
					return fmt.Errorf("%w: service value is empty", ErrUnsupportedIncidentChange)
				}
				snapshot.Units[unitIndex].Ports[i].Service = change.New
			}
			syncAcceptedServiceHostsWithIndex(snapshot, change, hostIndex)
			snapshot.Normalize()
			return nil
		}
	}
	if change.New == "not-open" {
		// The port may have been accepted first and removed from this unit. The
		// service is absent as a consequence, so there is nothing left to write.
		return nil
	}
	return fmt.Errorf("%w: baseline port is missing", ErrUnsupportedIncidentChange)
}

func normalizedAcceptedTarget(target string) string {
	target = strings.TrimSpace(target)
	if ip := net.ParseIP(target); ip != nil {
		return ip.String()
	}
	return target
}

type acceptedHostAddressIndex map[string]map[string]struct{}

func buildAcceptedHostAddressIndex(snapshot *model.Snapshot) acceptedHostAddressIndex {
	index := acceptedHostAddressIndex{}
	if snapshot == nil {
		return index
	}
	for _, unit := range snapshot.Units {
		target := normalizedAcceptedTarget(unit.Target)
		if target == "" {
			continue
		}
		addresses := index[target]
		if addresses == nil {
			addresses = map[string]struct{}{}
			index[target] = addresses
		}
		for _, address := range unit.Addresses {
			address = normalizedAcceptedTarget(address)
			if address != "" {
				addresses[address] = struct{}{}
			}
		}
	}
	return index
}

func acceptedHostMatches(snapshot *model.Snapshot, host model.HostObservation, target string) bool {
	return acceptedHostMatchesWithIndex(host, target, buildAcceptedHostAddressIndex(snapshot))
}

func acceptedHostMatchesWithIndex(host model.HostObservation, target string, index acceptedHostAddressIndex) bool {
	target = normalizedAcceptedTarget(target)
	if normalizedAcceptedTarget(host.Address) == target {
		return true
	}
	for _, value := range append(append([]string(nil), host.SourceTargets...), host.DNSNames...) {
		if normalizedAcceptedTarget(value) == target {
			return true
		}
	}
	if addresses := index[target]; addresses != nil {
		if _, ok := addresses[normalizedAcceptedTarget(host.Address)]; ok {
			return true
		}
	}
	return false
}

func syncAcceptedPortHosts(snapshot *model.Snapshot, change model.Change) {
	syncAcceptedPortHostsWithIndex(snapshot, change, nil, buildAcceptedHostAddressIndex(snapshot))
}

// syncAcceptedPortHostsWithIndex writes an accepted port change to the expected
// host view. states has the port's state on each address that exposes it. It is
// empty for an IP target, for a closed port, and when the addresses are not
// known: every host of the target then gets the accepted state.
func syncAcceptedPortHostsWithIndex(snapshot *model.Snapshot, change model.Change, states map[string]string, index acceptedHostAddressIndex) {
	if change.New != "not-open" {
		ensureAcceptedHostProtocols(snapshot, change, index)
	}
	keepAddressStates(snapshot, change)
	for hostIndex := range snapshot.Hosts {
		host := &snapshot.Hosts[hostIndex]
		if !acceptedHostMatchesWithIndex(*host, change.Target, index) {
			continue
		}
		accepted := change.New
		if len(states) > 0 {
			if accepted = states[normalizedAcceptedTarget(host.Address)]; accepted == "" {
				continue
			}
		}
		for protocolIndex := range host.Protocols {
			protocol := &host.Protocols[protocolIndex]
			if protocol.Protocol != change.Protocol {
				continue
			}
			if change.New == "not-open" {
				ports := protocol.Ports[:0]
				for _, port := range protocol.Ports {
					if port.Port != change.Port {
						ports = append(ports, port)
					}
				}
				protocol.Ports = ports
				continue
			}
			found := false
			for portIndex := range protocol.Ports {
				if protocol.Ports[portIndex].Port != change.Port {
					continue
				}
				protocol.Ports[portIndex].State = accepted
				found = true
				break
			}
			if !found {
				protocol.Ports = append(protocol.Ports, model.PortObservation{Port: change.Port, State: accepted})
			}
		}
	}
}

// keepAddressStates gives the other DNS names their own copy of the states in
// which they expect the port of an accepted UDP change. Names can share an
// address, and the hosts of a snapshot have one state for it, so a change that
// an administrator accepts for one name would otherwise also change what the
// other names expect.
func keepAddressStates(snapshot *model.Snapshot, change model.Change) {
	if !strings.EqualFold(change.Protocol, "udp") {
		return
	}
	index := snapshot.AddressStateIndex()
	for unitIndex := range snapshot.Units {
		unit := &snapshot.Units[unitIndex]
		if _, named := snapshot.DNS[unit.Target]; !named || unit.Target == change.Target || !strings.EqualFold(unit.Protocol, change.Protocol) {
			continue
		}
		for portIndex := range unit.Ports {
			port := &unit.Ports[portIndex]
			if port.Port != change.Port || port.State != "open" || len(port.Evidence) == 0 {
				continue
			}
			states := make(map[string]string, len(port.Evidence))
			for _, address := range port.Evidence {
				states[normalizedAcceptedTarget(address)] = index.State(unit.Protocol, *port, address)
			}
			port.AddressStates = states
		}
	}
}

func syncAcceptedServiceHosts(snapshot *model.Snapshot, change model.Change) {
	syncAcceptedServiceHostsWithIndex(snapshot, change, buildAcceptedHostAddressIndex(snapshot))
}

func syncAcceptedServiceHostsWithIndex(snapshot *model.Snapshot, change model.Change, index acceptedHostAddressIndex) {
	if change.New != "not-open" {
		ensureAcceptedHostProtocols(snapshot, change, index)
	}
	for hostIndex := range snapshot.Hosts {
		host := &snapshot.Hosts[hostIndex]
		if !acceptedHostMatchesWithIndex(*host, change.Target, index) {
			continue
		}
		for protocolIndex := range host.Protocols {
			protocol := &host.Protocols[protocolIndex]
			if protocol.Protocol != change.Protocol {
				continue
			}
			foundPort := false
			for portIndex := range protocol.Ports {
				port := &protocol.Ports[portIndex]
				if port.Port != change.Port {
					continue
				}
				foundPort = true
				if change.New == "not-open" {
					port.Service = nil
				} else {
					port.Service = &model.ServiceObservation{Product: change.New, Method: "accepted"}
				}
			}
			if !foundPort && change.New != "not-open" {
				protocol.Ports = append(protocol.Ports, model.PortObservation{Port: change.Port, State: "open", Service: &model.ServiceObservation{Product: change.New, Method: "accepted"}})
			}
		}
	}
}

// ensureAcceptedHostProtocols keeps the technical baseline projection in
// lockstep with the logical unit when an accepted incident introduces a host
// or protocol that was not present in the source scan's detailed evidence.
// The change engine still compares only Units; this helper only repairs the
// operator-facing host view inside the same runtime transaction.
func ensureAcceptedHostProtocols(snapshot *model.Snapshot, change model.Change, index acceptedHostAddressIndex) {
	target := normalizedAcceptedTarget(change.Target)
	addresses := make(map[string]struct{})
	for address := range index[target] {
		if normalized := normalizedAcceptedTarget(address); normalized != "" {
			addresses[normalized] = struct{}{}
		}
	}
	if len(addresses) == 0 {
		if ip := net.ParseIP(strings.TrimSpace(change.Target)); ip != nil {
			addresses[ip.String()] = struct{}{}
		}
	}
	for address := range addresses {
		hostIndex := -1
		for i := range snapshot.Hosts {
			if normalizedAcceptedTarget(snapshot.Hosts[i].Address) == address {
				hostIndex = i
				break
			}
		}
		if hostIndex < 0 {
			host := model.HostObservation{Address: address, AddressFamily: "IPv4", Status: "up"}
			if ip := net.ParseIP(address); ip != nil && ip.To4() == nil {
				host.AddressFamily = "IPv6"
			}
			snapshot.Hosts = append(snapshot.Hosts, host)
			hostIndex = len(snapshot.Hosts) - 1
		}
		host := &snapshot.Hosts[hostIndex]
		if net.ParseIP(change.Target) == nil {
			appendUniqueString(&host.SourceTargets, change.Target)
			appendUniqueString(&host.DNSNames, change.Target)
		} else {
			appendUniqueString(&host.SourceTargets, change.Target)
		}
		protocolIndex := -1
		for i := range host.Protocols {
			if strings.EqualFold(host.Protocols[i].Protocol, change.Protocol) {
				protocolIndex = i
				break
			}
		}
		if protocolIndex < 0 {
			host.Protocols = append(host.Protocols, model.ProtocolObservation{Protocol: strings.ToLower(strings.TrimSpace(change.Protocol))})
		}
	}
}

func appendUniqueString(values *[]string, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	for _, existing := range *values {
		if strings.EqualFold(existing, value) {
			return
		}
	}
	*values = append(*values, value)
}

func acceptDNSChange(snapshot *model.Snapshot, change model.Change) error {
	target := strings.TrimSpace(change.Target)
	address := strings.TrimSpace(change.New)
	if change.Kind == "dns-removed" {
		address = strings.TrimSpace(change.Old)
	}
	if target == "" || address == "" {
		return fmt.Errorf("%w: DNS target or address is empty", ErrUnsupportedIncidentChange)
	}
	if snapshot.DNS == nil {
		snapshot.DNS = map[string][]string{}
	}
	addresses := snapshot.DNS[target]
	if change.Kind == "dns-added" {
		found := false
		for _, value := range addresses {
			if value == address {
				found = true
				break
			}
		}
		if !found {
			snapshot.DNS[target] = append(addresses, address)
		}
	} else {
		filtered := addresses[:0]
		for _, value := range addresses {
			if value != address {
				filtered = append(filtered, value)
			}
		}
		if len(filtered) == 0 {
			delete(snapshot.DNS, target)
		} else {
			snapshot.DNS[target] = filtered
		}
	}
	snapshot.Normalize()
	return nil
}

func findUnit(snapshot *model.Snapshot, target, protocol string) int {
	for i := range snapshot.Units {
		if snapshot.Units[i].Target == target && snapshot.Units[i].Protocol == protocol {
			return i
		}
	}
	return -1
}
