package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// WorkUnit is one independently checkpointable scanner invocation. Targets
// are repeated in the plan deliberately: a plan is persisted as a self-contained
// immutable snapshot so it can resume after a process restart or DNS change.
type WorkUnit struct {
	Sequence int `json:"sequence"`
	// Engine and Phase identify alternate scanner orchestration without
	// changing the legacy Nmap unit shape. A Naabu pipeline starts with one
	// pinned full-range discovery unit per address batch; deterministic Nmap
	// enrichment units are appended after committed discovery checkpoints.
	Engine    string           `json:"engine,omitempty"`
	Phase     string           `json:"phase,omitempty"`
	Protocol  string           `json:"protocol"`
	Family    int              `json:"family"`
	Targets   []ResolvedTarget `json:"targets"`
	Addresses []string         `json:"addresses"`
	Ports     string           `json:"ports"`
	PortCount int              `json:"port_count"`
	Probes    int64            `json:"probes"`
}

// ResolvedTarget is the pinned result of expanding one configured target.
// Aggregate and Hostname preserve the logical DNS comparison behavior while
// Addresses identifies the effective hosts scanned by each work unit.
type ResolvedTarget struct {
	Name             string   `json:"name"`
	ConfiguredTarget string   `json:"configured_target"`
	Addresses        []string `json:"addresses"`
	Aggregate        bool     `json:"aggregate,omitempty"`
	Hostname         bool     `json:"hostname,omitempty"`
}

// WorkPlan is an immutable execution plan for one complete scan cycle.
type WorkPlan struct {
	CreatedAt      time.Time                     `json:"created_at"`
	Job            config.Job                    `json:"job"`
	Targets        []ResolvedTarget              `json:"targets"`
	DNS            map[string][]string           `json:"dns,omitempty"`
	Scopes         []model.Scope                 `json:"scopes"`
	TargetFailures []model.TargetCoverageFailure `json:"target_failures,omitempty"`
	Units          []WorkUnit                    `json:"units"`
	TotalProbes    int64                         `json:"total_probes"`
	TotalUnits     int                           `json:"total_units"`
}

const (
	// maxWorkUnitProbes keeps one invocation small enough to checkpoint. It is
	// an execution guard, not a deployment budget; the latter remains enforced
	// by App.CheckScanWorkBudget.
	MaxWorkUnitProbes int64 = 65_536
	MaxWorkUnitPorts        = 4_096
	maxWorkUnitProbes       = MaxWorkUnitProbes
	maxWorkUnitPorts        = MaxWorkUnitPorts
	minRetryPortChunk       = 256
)

// NmapAddressBatchLimit returns the maximum number of effective addresses a
// planned Nmap invocation may carry for the supplied validated profile
// template. A singular {address} placeholder can only render one address;
// profiles using the plural {addresses} placeholder retain the normal bounded
// batch size. Keeping this rule in the scanner package lets both the initial
// plan and the resumable Naabu enrichment planner use identical arithmetic.
func NmapAddressBatchLimit(template []string) int {
	if templateContains(template, config.PlaceholderAddress) {
		return 1
	}
	return nmapBatchSize
}

// nmapInvocationAddressLimit keeps the selected host-by-port scope of one XML
// result within the parser's materialization ceiling. The profile still sets
// the independent maximum command batch size.
func nmapInvocationAddressLimit(template []string, portCount int) int {
	limit := NmapAddressBatchLimit(template)
	if portCount <= 0 {
		return limit
	}
	portLimited := int(maxNmapXMLMaterializedPortSlots / int64(portCount))
	if portLimited < 1 {
		portLimited = 1
	}
	return min(limit, portLimited)
}

// ResumableScanner is implemented by scanners that can create and execute
// deterministic checkpointable work units. The ordinary Scanner interface is
// intentionally left unchanged for deterministic test and plugin scanners.
type ResumableScanner interface {
	Plan(context.Context, config.Job) (WorkPlan, error)
	ScanWorkUnit(context.Context, config.Job, WorkUnit, ProgressReporter) (model.Snapshot, error)
}

// Plan resolves targets once and creates deterministic address/port work
// units. It does not start a scan process beyond the DNS resolution needed to
// pin the cycle's effective targets.
//
// A configured CIDR is pinned as one target that holds all of its addresses,
// in the plan and in each unit, rather than as one target per address. A
// scan reads such a target exactly as it reads one literal target per
// address, including a release that predates the grouping and resumes the
// cycle, while the plan keeps one copy of each address in its targets and
// one in its units.
func (n *Nmap) Plan(ctx context.Context, job config.Job) (WorkPlan, error) {
	job = config.NormalizeJob(job)
	naabu := job.TCP != nil && job.TCP.Engine == config.EngineNaabuNmap
	targets, failures, err := n.resolveTargets(ctx, job, !naabu)
	if err != nil {
		return WorkPlan{}, err
	}
	if naabu {
		return n.planNaabuPipeline(ctx, job, targets, failures)
	}
	plan := WorkPlan{CreatedAt: time.Now().UTC(), Job: job, Targets: shareResolvedTargets(targets), DNS: map[string][]string{}, TargetFailures: coverageFailures(failures)}
	for _, target := range targets {
		if target.Hostname {
			plan.DNS[target.Name] = append([]string(nil), target.Addresses...)
		}
	}
	pinned := pinAddresses(targets)
	families := map[int]addressGroups{4: pinned.family(4), 6: pinned.family(6)}
	for _, item := range []struct {
		protocol string
		config.Protocol
	}{
		{protocol: "tcp", Protocol: valueProtocol(job.TCP)},
		{protocol: "udp", Protocol: valueProtocol(job.UDP)},
	} {
		if item.Ports == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return WorkPlan{}, err
		}
		ports, err := config.ParsePorts(item.Ports)
		if err != nil {
			return WorkPlan{}, ConfigurationError(fmt.Errorf("%s: %w", item.protocol, err))
		}
		for _, target := range targets {
			if !target.network {
				plan.Scopes = append(plan.Scopes, model.Scope{Target: target.Name, Protocol: item.protocol, Ports: item.Ports, ServiceDetection: item.ServiceDetection})
				continue
			}
			for _, address := range target.Addresses {
				plan.Scopes = append(plan.Scopes, model.Scope{Target: address, Protocol: item.protocol, Ports: item.Ports, ServiceDetection: item.ServiceDetection})
			}
		}
		// A singular address placeholder is an explicit profile contract: the
		// rendered command can carry only one target, so the immutable plan must
		// use the same one-address batch size as the scanner executor. Without
		// this, persisted probe and invocation totals describe work that cannot be
		// executed by the selected template.
		addressBatchSize := nmapInvocationAddressLimit(item.NmapArgs, len(ports))
		for _, family := range []int{4, 6} {
			if err := ctx.Err(); err != nil {
				return WorkPlan{}, err
			}
			familyAddresses := families[family]
			for addressStart := 0; addressStart < len(familyAddresses); addressStart += addressBatchSize {
				addressEnd := min(addressStart+addressBatchSize, len(familyAddresses))
				// Every port chunk of the batch shares its addresses and
				// targets; the plan never changes them.
				addressBatch := familyAddresses[addressStart:addressEnd].addresses()
				unitTargets := familyAddresses[addressStart:addressEnd].targets(plan.Targets)
				factor := int64(1)
				if item.ServiceDetection {
					factor = 2
				}
				perChunk := maxWorkUnitPorts
				if capacity := maxWorkUnitProbes / (int64(len(addressBatch)) * factor); capacity > 0 && int64(perChunk) > capacity {
					perChunk = int(capacity)
				}
				if perChunk < 1 {
					perChunk = 1
				}
				for portStart := 0; portStart < len(ports); portStart += perChunk {
					portEnd := min(portStart+perChunk, len(ports))
					chunk := ports[portStart:portEnd]
					unit := WorkUnit{
						Sequence:  len(plan.Units),
						Protocol:  item.protocol,
						Family:    family,
						Targets:   unitTargets,
						Addresses: addressBatch,
						Ports:     formatPorts(chunk),
						PortCount: len(chunk),
						Probes:    int64(len(addressBatch)) * int64(len(chunk)) * factor,
					}
					plan.Units = append(plan.Units, unit)
					plan.TotalProbes += unit.Probes
				}
			}
		}
	}
	plan.Scopes = appendTargetFailureScopes(plan.Scopes, plan.TargetFailures, job)
	plan.TotalUnits = len(plan.Units)
	return plan, nil
}

// pinnedAddress is one address of a pinned target: target is the target's
// index in the plan and position the address's index in the target.
type pinnedAddress struct {
	address  string
	target   int32
	position int32
}

// pinnedAddresses are the addresses of a plan's targets, each with every
// target it belongs to, sorted by address and then by target.
type pinnedAddresses []pinnedAddress

func pinAddresses(targets []resolvedTarget) pinnedAddresses {
	count := 0
	for _, target := range targets {
		count += len(target.Addresses)
	}
	pinned := make(pinnedAddresses, 0, count)
	for index, target := range targets {
		for position, address := range target.Addresses {
			pinned = append(pinned, pinnedAddress{address: address, target: int32(index), position: int32(position)})
		}
	}
	sort.Slice(pinned, func(i, j int) bool {
		if pinned[i].address != pinned[j].address {
			return pinned[i].address < pinned[j].address
		}
		return pinned[i].target < pinned[j].target
	})
	return pinned
}

// family returns the distinct addresses of an address family, each with all
// of its targets, as groups in address order. An address that several
// targets hold is scanned once.
func (pinned pinnedAddresses) family(family int) addressGroups {
	var groups addressGroups
	for start := 0; start < len(pinned); {
		end := start + 1
		for end < len(pinned) && pinned[end].address == pinned[start].address {
			end++
		}
		if (net.ParseIP(pinned[start].address).To4() == nil) == (family == 6) {
			groups = append(groups, pinned[start:end])
		}
		start = end
	}
	return groups
}

// addressGroups are consecutive distinct addresses from pinnedAddresses.family.
type addressGroups []pinnedAddresses

func (groups addressGroups) addresses() []string {
	out := make([]string, 0, len(groups))
	for _, group := range groups {
		out = append(out, group[0].address)
	}
	return out
}

// targets returns the targets that hold the batch's addresses, in plan order,
// each with only those of its addresses, in its own order.
func (groups addressGroups) targets(planTargets []ResolvedTarget) []ResolvedTarget {
	var selected []pinnedAddress
	for _, group := range groups {
		selected = append(selected, group...)
	}
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].target != selected[j].target {
			return selected[i].target < selected[j].target
		}
		return selected[i].position < selected[j].position
	})
	var out []ResolvedTarget
	for start := 0; start < len(selected); {
		end := start + 1
		for end < len(selected) && selected[end].target == selected[start].target {
			end++
		}
		target := planTargets[selected[start].target]
		target.Addresses = make([]string, 0, end-start)
		for _, address := range selected[start:end] {
			target.Addresses = append(target.Addresses, address.address)
		}
		out = append(out, target)
		start = end
	}
	return out
}

// shareResolvedTargets is exportResolvedTargets without copying the
// addresses, which the plan only reads.
func shareResolvedTargets(targets []resolvedTarget) []ResolvedTarget {
	out := make([]ResolvedTarget, 0, len(targets))
	for _, target := range targets {
		out = append(out, ResolvedTarget{Name: target.Name, ConfiguredTarget: target.ConfiguredTarget, Addresses: target.Addresses, Aggregate: target.Aggregate, Hostname: target.Hostname})
	}
	return out
}

// planNaabuPipeline resolves the complete target set once and creates one
// checkpointable discovery unit per Naabu address batch. Nmap enrichment and
// optional UDP units are deliberately generated only after discovery
// checkpoints are committed by the store; this keeps the persisted plan
// phase-aware and makes a restart unable to repeat a completed full-range
// discovery pass.
func (n *Nmap) planNaabuPipeline(ctx context.Context, job config.Job, targets []resolvedTarget, failureSets ...[]targetResolutionFailure) (WorkPlan, error) {
	var failures []targetResolutionFailure
	if len(failureSets) > 0 {
		failures = failureSets[0]
	}
	if job.TCP == nil {
		return WorkPlan{}, ConfigurationError(errors.New("naabu pipeline requires tcp"))
	}
	options := *job.TCP.Naabu
	config.ApplyNaabuDefaultsForScanner(&options)
	if err := config.ValidateNaabuOptions(options); err != nil {
		return WorkPlan{}, ConfigurationError(fmt.Errorf("tcp naabu: %w", err))
	}
	addresses := uniqueAddresses(targets)
	if len(addresses) == 0 {
		return WorkPlan{}, ConfigurationError(errors.New("no effective targets"))
	}
	if err := ctx.Err(); err != nil {
		return WorkPlan{}, err
	}
	plan := WorkPlan{CreatedAt: time.Now().UTC(), Job: job, Targets: exportResolvedTargets(targets), DNS: map[string][]string{}, TargetFailures: coverageFailures(failures)}
	for _, target := range targets {
		if target.Hostname {
			plan.DNS[target.Name] = append([]string(nil), target.Addresses...)
		}
		plan.Scopes = append(plan.Scopes, model.Scope{Target: target.Name, Protocol: "tcp", Ports: naabuFullPortExpression, ServiceDetection: job.TCP.ServiceDetection})
		if job.UDP != nil {
			plan.Scopes = append(plan.Scopes, model.Scope{Target: target.Name, Protocol: "udp", Ports: job.UDP.Ports, ServiceDetection: job.UDP.ServiceDetection})
		}
	}
	plan.Scopes = appendTargetFailureScopes(plan.Scopes, plan.TargetFailures, job)
	batchSize := options.AddressBatchSize
	if batchSize < 1 {
		batchSize = 16
	}
	// Naabu can accept mixed address families, but keeping each checkpoint
	// family-homogeneous makes the immutable plan truthful and lets the
	// enrichment phase render deterministic -4/-6 arguments for custom
	// profiles. Preserve the resolver's sorted order within each family.
	addressesByFamily := map[int][]string{4: {}, 6: {}}
	for _, address := range addresses {
		family := 4
		if net.ParseIP(address).To4() == nil {
			family = 6
		}
		addressesByFamily[family] = append(addressesByFamily[family], address)
	}
	for _, family := range []int{4, 6} {
		familyAddresses := addressesByFamily[family]
		for start := 0; start < len(familyAddresses); start += batchSize {
			if err := ctx.Err(); err != nil {
				return WorkPlan{}, err
			}
			end := min(start+batchSize, len(familyAddresses))
			batch := append([]string(nil), familyAddresses[start:end]...)
			unitTargets := subsetResolvedTargets(targets, batch)
			// Discovery probes are known exactly. Nmap enrichment is data-dependent
			// and is added transactionally once this unit's JSONL checkpoint exists;
			// UDP units are added after all discovery units so the phase order is
			// discovery → enrichment → UDP.
			probes := int64(len(batch)) * 65535
			plan.Units = append(plan.Units, WorkUnit{
				Sequence:  len(plan.Units),
				Engine:    config.EngineNaabuNmap,
				Phase:     "discovery",
				Protocol:  "tcp",
				Family:    family,
				Targets:   exportResolvedTargets(unitTargets),
				Addresses: batch,
				Ports:     naabuFullPortExpression,
				PortCount: 65535,
				Probes:    probes,
			})
			plan.TotalProbes += probes
		}
	}
	plan.TotalUnits = len(plan.Units)
	return plan, nil
}

func familyForBatch(addresses []string) int {
	if len(addresses) > 0 && net.ParseIP(addresses[0]).To4() == nil {
		return 6
	}
	return 4
}

func phaseLabel(phase string) string {
	switch phase {
	case "discovery":
		return "tcp discovery"
	case "pipeline":
		return "tcp pipeline"
	default:
		return phase
	}
}

// ScanWorkUnit executes exactly one planned Nmap invocation and returns a
// fragment that can be committed independently by the application.
func (n *Nmap) ScanWorkUnit(ctx context.Context, job config.Job, unit WorkUnit, report ProgressReporter) (model.Snapshot, error) {
	if err := n.validatePersistedWorkUnit(unit); err != nil {
		return model.Snapshot{}, err
	}
	if unit.Engine == config.EngineNaabuNmap || (unit.Engine == "" && job.TCP != nil && job.TCP.Engine == config.EngineNaabuNmap && (unit.Phase == "" || unit.Phase == "pipeline")) {
		started := time.Now().UTC()
		emit := func(progress Progress) {
			if progress.ElapsedSeconds <= 0 {
				progress.ElapsedSeconds = int64(time.Since(started).Seconds())
			}
			reportProgress(report, progress)
		}
		phase := unit.Phase
		if phase == "" {
			phase = "pipeline"
		}
		if phase != "pipeline" && phase != "discovery" {
			return model.Snapshot{}, ConfigurationError(fmt.Errorf("unsupported Naabu work-unit phase %q", phase))
		}
		emit(Progress{StartedAt: started, Phase: phaseLabel(phase), Protocol: "tcp", TotalProbes: unit.Probes, TotalInvocations: 1, CurrentInvocation: 1, TotalBatches: 1, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: naabuFullPortExpression, UnitAddresses: len(unit.Addresses), ProcessAlive: true})
		runReport := func(progress Progress) {
			progress.StartedAt = started
			progress.CurrentUnit = unit.Sequence + 1
			progress.TotalUnits = 1
			if progress.TotalProbes <= 0 {
				progress.TotalProbes = unit.Probes
			}
			emit(progress)
		}
		var result model.Snapshot
		var err error
		if phase == "discovery" {
			result, err = n.scanNaabuDiscoveryResolved(ctx, job, importResolvedTargets(unit.Targets), runReport)
		} else {
			result, err = n.scanNaabuPipelineResolved(ctx, job, importResolvedTargets(unit.Targets), runReport)
		}
		if err != nil {
			emit(Progress{StartedAt: started, Phase: "failed", Protocol: "tcp", TotalProbes: unit.Probes, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitAddresses: len(unit.Addresses), ProcessAlive: false})
			// Keep partial discovery/enrichment evidence alongside the error. The
			// caller marks the scan or cycle incomplete, so this data cannot enter
			// a baseline, but it gives operators a useful checkpoint and allows a
			// resumed cycle to explain where the child stopped.
			return result, err
		}
		emit(Progress{StartedAt: started, Phase: phase + " complete", Protocol: "tcp", TotalProbes: unit.Probes, CompletedProbes: unit.Probes, CompletedInvocations: 1, TotalInvocations: 1, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: naabuFullPortExpression, UnitAddresses: len(unit.Addresses), ProcessAlive: false})
		return result, nil
	}
	pc, ok := protocolForJob(job, unit.Protocol)
	if !ok {
		return model.Snapshot{}, ConfigurationError(fmt.Errorf("%s scan is not enabled", unit.Protocol))
	}
	pc.Ports = unit.Ports
	started := time.Now().UTC()
	emit := func(progress Progress) {
		if progress.ElapsedSeconds <= 0 {
			progress.ElapsedSeconds = int64(time.Since(started).Seconds())
		}
		if progress.ElapsedSeconds < 0 {
			progress.ElapsedSeconds = 0
		}
		if report != nil {
			report(progress)
		}
	}
	emit(Progress{StartedAt: started, TotalProbes: unit.Probes, TotalInvocations: 1, Phase: unit.Protocol + " scanning", Protocol: unit.Protocol, TotalBatches: 1, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: unit.Ports, UnitAddresses: len(unit.Addresses), ProcessAlive: true})
	lastOutput := ""
	lastFraction := 0.0
	template := pc.NmapArgs
	if unit.Phase == "enrichment" {
		template = pc.EnrichmentArgs
		if len(template) == 0 {
			// Older Naabu profiles used nmap_args for the confirmation command.
			// Keep those revisions executable while newer profiles can use the
			// clearer enrichment_args field.
			template = pc.NmapArgs
		}
	}
	assumeAlive := job.AssumesAlive()
	includeDownHosts := reportsDownHosts(unit.Protocol, pc, assumeAlive)
	if unit.Phase == "enrichment" {
		// Naabu has already discovered each address while finding open ports.
		// Skip redundant Nmap host discovery and do not treat its output as
		// authoritative host-state evidence.
		assumeAlive = true
		includeDownHosts = false
	}
	result, err := n.scanProtocolBatchDetailedProgressWithTemplate(ctx, importResolvedTargets(unit.Targets), unit.Protocol, pc, job.Timing, assumeAlive, includeDownHosts, template, nil, func(update invocationProgress) {
		lastOutput = update.Output
		if update.Fraction > lastFraction {
			lastFraction = update.Fraction
		}
		emit(Progress{StartedAt: started, CompletedProbes: int64(float64(unit.Probes) * lastFraction), TotalProbes: unit.Probes, CompletedInvocations: 0, TotalInvocations: 1, Phase: unit.Protocol + " scanning", Protocol: unit.Protocol, CurrentInvocation: 1, TotalBatches: 1, ProcessProgressPercent: int(lastFraction * 100), LastOutput: lastOutput, ProcessAlive: update.Alive, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: unit.Ports, UnitAddresses: len(unit.Addresses)})
	})
	if err != nil {
		emit(Progress{StartedAt: started, CompletedProbes: int64(float64(unit.Probes) * lastFraction), TotalProbes: unit.Probes, TotalInvocations: 1, Phase: unit.Protocol + " scanning", Protocol: unit.Protocol, CurrentInvocation: 1, TotalBatches: 1, ProcessProgressPercent: int(lastFraction * 100), LastOutput: lastOutput, ProcessAlive: false, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: unit.Ports, UnitAddresses: len(unit.Addresses)})
		return model.Snapshot{}, err
	}
	snapshot := model.Snapshot{Units: result.Units, Hosts: mapHosts(result.Hosts)}
	snapshot.Normalize()
	emit(Progress{StartedAt: started, CompletedProbes: unit.Probes, TotalProbes: unit.Probes, CompletedInvocations: 1, TotalInvocations: 1, Phase: "unit complete", Protocol: unit.Protocol, CurrentInvocation: 1, TotalBatches: 1, ProcessProgressPercent: 100, LastOutput: lastOutput, ProcessAlive: false, CurrentUnit: unit.Sequence + 1, TotalUnits: 1, UnitPorts: unit.Ports, UnitAddresses: len(unit.Addresses)})
	return snapshot, nil
}

// validatePersistedWorkUnit re-applies the deployment target policy at the
// point of execution. A resumable plan can outlive a configuration reload;
// never allow a checkpoint created before an exclusion change to probe the
// newly forbidden address.
func (n *Nmap) validatePersistedWorkUnit(unit WorkUnit) error {
	for _, raw := range unit.Addresses {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if exclusion := n.excludedNetwork(ip); exclusion != "" {
			return ConfigurationError(fmt.Errorf("target %s is excluded by deployment policy (%s)", raw, exclusion))
		}
	}
	return nil
}

func protocolForJob(job config.Job, protocol string) (config.Protocol, bool) {
	if protocol == "tcp" && job.TCP != nil {
		return *job.TCP, true
	}
	if protocol == "udp" && job.UDP != nil {
		return *job.UDP, true
	}
	return config.Protocol{}, false
}

func mapHosts(hosts map[string]model.HostObservation) []model.HostObservation {
	out := make([]model.HostObservation, 0, len(hosts))
	for _, host := range hosts {
		out = append(out, host)
	}
	return out
}

// MergeWorkSnapshots combines independently completed fragments into the
// immutable snapshot used by the comparison engine. The configured scopes are
// restored after merging because each fragment intentionally carries only its
// own port chunk in detailed host evidence.
func MergeWorkSnapshots(plan WorkPlan, fragments []model.Snapshot) model.Snapshot {
	units := map[string]model.Unit{}
	// portIndexes maps each unit key to the position of every port already in
	// that merged unit. A full-range host with every port open arrives as many
	// 4096-port fragments; a linear search per incoming port would make the
	// merge quadratic in the number of port records.
	portIndexes := map[string]map[int]int{}
	// services collects the fingerprints of a port that fragments report
	// with different services. A DNS target's addresses can be scanned in
	// different units (each address family is planned separately), and the
	// single-invocation aggregate() reports the sorted union of every
	// address's fingerprint. Keeping only the first value would hide a change
	// on any later address and make the result depend on fragment order.
	services := map[mergedPort]map[string]struct{}{}
	hosts := map[string]model.HostObservation{}
	missing := noRouteFragments(fragments)
	result := model.Snapshot{
		Scopes:         append([]model.Scope(nil), plan.Scopes...),
		DNS:            map[string][]string{},
		TargetFailures: append([]model.TargetCoverageFailure(nil), plan.TargetFailures...),
	}
	for name, addresses := range plan.DNS {
		result.DNS[name] = append([]string(nil), addresses...)
	}
	for _, fragment := range fragments {
		for _, unit := range fragment.Units {
			key := unit.Target + "\x00" + unit.Protocol
			current, exists := units[key]
			if !exists {
				current = model.Unit{Target: unit.Target, Protocol: unit.Protocol}
			}
			indexes := portIndexes[key]
			if indexes == nil {
				indexes = make(map[int]int, len(unit.Ports))
				portIndexes[key] = indexes
			}
			current.Addresses = append(current.Addresses, unit.Addresses...)
			for _, port := range observedPorts(unit, missing) {
				found, seen := indexes[port.Port]
				if !seen {
					indexes[port.Port] = len(current.Ports)
					current.Ports = append(current.Ports, port)
					continue
				}
				existing := &current.Ports[found]
				if existing.State != "open" && port.State == "open" {
					existing.State = port.State
				}
				existing.Evidence = append(existing.Evidence, port.Evidence...)
				if port.Service == "" || port.Service == existing.Service {
					continue
				}
				if existing.Service == "" {
					existing.Service = port.Service
					continue
				}
				// existing.Service keeps the first value until the merge ends, so
				// it is added once, when a second value first appears.
				ref := mergedPort{unit: key, index: found}
				fingerprints := services[ref]
				if fingerprints == nil {
					fingerprints = map[string]struct{}{}
					addServiceFingerprints(fingerprints, existing.Service)
					services[ref] = fingerprints
				}
				addServiceFingerprints(fingerprints, port.Service)
			}
			units[key] = current
		}
		for _, host := range fragment.Hosts {
			mergeHostObservationMap(hosts, host.Address, host)
		}
	}
	for ref, fingerprints := range services {
		units[ref.unit].Ports[ref.index].Service = joinServiceFingerprints(fingerprints)
	}
	for _, unit := range units {
		unit.Addresses = uniqueSorted(unit.Addresses)
		for portIndex := range unit.Ports {
			unit.Ports[portIndex].Evidence = uniqueSorted(unit.Ports[portIndex].Evidence)
		}
		result.Units = append(result.Units, unit)
	}
	for _, host := range hosts {
		result.Hosts = append(result.Hosts, host)
	}
	result.Normalize()
	// Restore the exact configured scope on every detailed host protocol. This
	// keeps the host explorer useful while ensuring chunk expressions never leak
	// into the public result.
	scopeByProtocol := map[string]model.Scope{}
	for _, scope := range plan.Scopes {
		if _, exists := scopeByProtocol[scope.Protocol]; !exists {
			scopeByProtocol[scope.Protocol] = scope
		}
	}
	for hostIndex := range result.Hosts {
		// A broad scan is assembled from independently completed port chunks.
		// Each chunk can contribute a protocol observation for the same address;
		// collapse those observations before restoring the configured scope so
		// consumers see one TCP and one UDP record per effective host.
		dedupeHostObservation(&result.Hosts[hostIndex])
		// Resumable Naabu scans merge discovery and enrichment as separate
		// checkpoints. Reconstruct the same disagreement evidence produced by
		// the direct pipeline after those fragments have been coalesced. The
		// evidence remains descriptive only; markNaabuDisagreements never adds
		// ports to Units or the comparison hash.
		markMergedNaabuDisagreements(&result.Hosts[hostIndex])
		for protocolIndex := range result.Hosts[hostIndex].Protocols {
			protocol := &result.Hosts[hostIndex].Protocols[protocolIndex]
			if scope, ok := scopeByProtocol[protocol.Protocol]; ok {
				protocol.ScannedPorts = scope.Ports
				protocol.ServiceDetection = scope.ServiceDetection
				if ports, err := config.ParsePorts(scope.Ports); err == nil {
					protocol.ScannedPortCount = len(ports)
				}
			}
		}
	}
	result.Normalize()
	return result
}

// mergedPort names one port record of a unit that MergeWorkSnapshots is
// assembling: the unit key and the port's position in that unit.
type mergedPort struct {
	unit  string
	index int
}

// addServiceFingerprints adds each fingerprint of a service value to the set.
// A fragment that scanned several addresses of a DNS target already joined
// their fingerprints, so the value is split to count each one once.
func addServiceFingerprints(fingerprints map[string]struct{}, service string) {
	for _, fingerprint := range strings.Split(service, serviceFingerprintSeparator) {
		if fingerprint != "" {
			fingerprints[fingerprint] = struct{}{}
		}
	}
}

// joinServiceFingerprints formats a set of fingerprints the way aggregate()
// does: sorted and joined with the separator.
func joinServiceFingerprints(fingerprints map[string]struct{}) string {
	sorted := make([]string, 0, len(fingerprints))
	for fingerprint := range fingerprints {
		sorted = append(sorted, fingerprint)
	}
	sort.Strings(sorted)
	return strings.Join(sorted, serviceFingerprintSeparator)
}

func markMergedNaabuDisagreements(host *model.HostObservation) {
	if host == nil {
		return
	}
	seen := make(map[int]struct{})
	discovered := make([]int, 0)
	for _, protocol := range host.Protocols {
		if protocol.Protocol != "tcp" || protocol.DiscoveryEngine != "naabu" {
			continue
		}
		for _, port := range protocol.DiscoveredPorts {
			if _, exists := seen[port.Port]; exists {
				continue
			}
			seen[port.Port] = struct{}{}
			discovered = append(discovered, port.Port)
		}
	}
	sort.Ints(discovered)
	markNaabuDisagreements(host, discovered)
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

// SplitWorkUnit deterministically halves a timed-out invocation. Addresses
// are split before ports so a single difficult host is not repeatedly retried
// alongside otherwise fast hosts. Once one address remains, a port range is
// split until each retry is at most minRetryPortChunk ports wide. Halving is
// intentional: it avoids creating a one-port tail for ranges just above the
// checkpoint bound while still guaranteeing that a 257-port unit can make
// progress toward the 256-port retry size.
func SplitWorkUnit(unit WorkUnit) (WorkUnit, WorkUnit, bool) {
	if len(unit.Addresses) > 1 {
		mid := len(unit.Addresses) / 2
		firstAddresses := append([]string(nil), unit.Addresses[:mid]...)
		secondAddresses := append([]string(nil), unit.Addresses[mid:]...)
		first := unit
		first.Addresses = firstAddresses
		first.Targets = exportResolvedTargets(subsetResolvedTargets(importResolvedTargets(unit.Targets), firstAddresses))
		second := unit
		second.Sequence = 0
		second.Addresses = secondAddresses
		second.Targets = exportResolvedTargets(subsetResolvedTargets(importResolvedTargets(unit.Targets), secondAddresses))
		first.Probes = scaleWorkUnitProbes(unit, len(firstAddresses), unit.PortCount)
		second.Probes = scaleWorkUnitProbes(unit, len(secondAddresses), unit.PortCount)
		return first, second, true
	}
	// A Naabu unit's port field is the mandatory full-range discovery scope;
	// splitting it would silently turn a retry into a partial discovery pass.
	// Keep a single difficult address intact and let the cycle retry/stall
	// policy surface the issue for operator intervention.
	if unit.Engine == config.EngineNaabuNmap {
		return WorkUnit{}, WorkUnit{}, false
	}
	ports, err := config.ParsePorts(unit.Ports)
	if err != nil || len(ports) <= minRetryPortChunk {
		return WorkUnit{}, WorkUnit{}, false
	}
	mid := len(ports) / 2
	if mid <= 0 || mid >= len(ports) {
		return WorkUnit{}, WorkUnit{}, false
	}
	first := unit
	first.Ports = formatPorts(ports[:mid])
	first.PortCount = mid
	second := unit
	second.Sequence = 0
	second.Ports = formatPorts(ports[mid:])
	second.PortCount = len(ports) - mid
	first.Probes = scaleWorkUnitProbes(unit, len(unit.Addresses), first.PortCount)
	second.Probes = scaleWorkUnitProbes(unit, len(unit.Addresses), second.PortCount)
	return first, second, true
}

func scaleWorkUnitProbes(unit WorkUnit, addresses, ports int) int64 {
	if addresses <= 0 || ports <= 0 {
		return 0
	}
	// Alternate scanners may omit PortCount while still providing a valid
	// expression. Derive it from the expression before scaling so splitting a
	// checkpoint never loses (or invents) probe progress metadata.
	portCount := unit.PortCount
	if portCount <= 0 {
		if parsed, err := config.ParsePorts(unit.Ports); err == nil {
			portCount = len(parsed)
		}
	}
	denominator := int64(len(unit.Addresses)) * int64(portCount)
	factor := int64(1)
	if denominator > 0 && unit.Probes > 0 {
		factor = unit.Probes / denominator
		if factor < 1 {
			factor = 1
		}
	}
	return int64(addresses) * int64(ports) * factor
}

func exportResolvedTargets(targets []resolvedTarget) []ResolvedTarget {
	out := make([]ResolvedTarget, 0, len(targets))
	for _, target := range targets {
		out = append(out, ResolvedTarget{Name: target.Name, ConfiguredTarget: target.ConfiguredTarget, Addresses: append([]string(nil), target.Addresses...), Aggregate: target.Aggregate, Hostname: target.Hostname})
	}
	return out
}

func importResolvedTargets(targets []ResolvedTarget) []resolvedTarget {
	out := make([]resolvedTarget, 0, len(targets))
	for _, target := range targets {
		out = append(out, resolvedTarget{Name: target.Name, ConfiguredTarget: target.ConfiguredTarget, Addresses: append([]string(nil), target.Addresses...), Aggregate: target.Aggregate, Hostname: target.Hostname})
	}
	return out
}

func subsetResolvedTargets(targets []resolvedTarget, addresses []string) []resolvedTarget {
	set := make(map[string]bool, len(addresses))
	for _, address := range addresses {
		set[address] = true
	}
	var out []resolvedTarget
	for _, target := range targets {
		var selected []string
		for _, address := range target.Addresses {
			if set[address] {
				selected = append(selected, address)
			}
		}
		if len(selected) == 0 {
			continue
		}
		out = append(out, resolvedTarget{Name: target.Name, ConfiguredTarget: target.ConfiguredTarget, Addresses: selected, Aggregate: target.Aggregate, Hostname: target.Hostname})
	}
	return out
}

func formatPorts(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ports))
	start, previous := ports[0], ports[0]
	flush := func() {
		if start == previous {
			parts = append(parts, fmt.Sprintf("%d", start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, previous))
		}
	}
	for _, port := range ports[1:] {
		if port == previous+1 {
			previous = port
			continue
		}
		flush()
		start, previous = port, port
	}
	flush()
	return strings.Join(parts, ",")
}
