package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// ScanFinalizationFailureMessage marks the durable fallback scan row written
// when a completed scan result cannot be finalized. Resumable-cycle recovery
// uses this exact message to distinguish that failure from cancellation,
// destination lookup errors, and other failed scans.
const ScanFinalizationFailureMessage = "scan result could not be finalized; inspect the EdgeWatch server log"

// PortState is a port of a unit and its state. Evidence, which the JSON
// calls addresses, lists the effective addresses on which a positive port
// was observed.
type PortState struct {
	Port     int      `json:"port"`
	State    string   `json:"state"`
	Service  string   `json:"service,omitempty"`
	Evidence []string `json:"addresses,omitempty"`
	// AddressStates holds the state on single addresses of an open UDP port of
	// a baseline that was edited, for example by an accepted incident. The
	// hosts of the snapshot give the state on every other address.
	AddressStates map[string]string `json:"address_states,omitempty"`
}

type Unit struct {
	Target    string      `json:"target"`
	Protocol  string      `json:"protocol"`
	Addresses []string    `json:"addresses,omitempty"`
	Ports     []PortState `json:"ports,omitempty"`
}

// StatusReasonNoRoute is the status reason of an address that a scan did not
// observe because the EdgeWatch host has no network route to it. Nmap's own
// "no-route" is the answer of a router on the way to the address.
const StatusReasonNoRoute = "no-local-route"

const (
	// StatusReasonScanComplete is the status reason of an unknown address
	// whose configured ports Naabu examined without finding an open one.
	StatusReasonScanComplete = "scan-complete"
	// StatusReasonNoLinkResponse is the status reason of an unknown address on
	// a network of the EdgeWatch host that did not answer the request for its
	// link address (ARP or IPv6 neighbor discovery). Nmap sends that request
	// before a UDP or SYN scan, also when the job assumes that targets are
	// alive, and nothing can be open on an address that does not answer it.
	StatusReasonNoLinkResponse = "no-link-response"
)

// CompleteWithoutResponse reports whether an observation with this status and
// reason covers its whole scope although the address showed no sign of life.
// Every other unknown observation leaves the scope incomplete.
func CompleteWithoutResponse(status, reason string) bool {
	if !strings.EqualFold(strings.TrimSpace(status), "unknown") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case StatusReasonScanComplete, StatusReasonNoLinkResponse:
		return true
	default:
		return false
	}
}

// HostObservation is the technical, per-effective-address evidence captured
// from one or more protocol scans. Units remain the compact logical view used
// by the baseline/change engine; observations deliberately do not participate
// in that comparison.
type HostObservation struct {
	Address       string                `json:"address"`
	SourceTargets []string              `json:"source_targets,omitempty"`
	DNSNames      []string              `json:"dns_names,omitempty"`
	AddressFamily string                `json:"address_family,omitempty"`
	Status        string                `json:"status,omitempty"`
	StatusReason  string                `json:"status_reason,omitempty"`
	ReasonTTL     int                   `json:"reason_ttl,omitempty"`
	LatencyMS     float64               `json:"latency_ms,omitempty"`
	LinkAddresses []LinkAddress         `json:"link_addresses,omitempty"`
	Hostnames     []Hostname            `json:"hostnames,omitempty"`
	Protocols     []ProtocolObservation `json:"protocols,omitempty"`
}

type LinkAddress struct {
	Address string `json:"address"`
	Type    string `json:"type,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
}

type Hostname struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

type ProtocolObservation struct {
	Protocol string `json:"protocol"`
	// Status and StatusReason retain coverage failures independently for TCP
	// and UDP. HostObservation.Status remains a summary for display, while
	// change detection uses these per-protocol values to avoid treating missing
	// evidence in one protocol as missing evidence in every protocol.
	Status       string `json:"status,omitempty"`
	StatusReason string `json:"status_reason,omitempty"`
	// DiscoveryState records an explicit Nmap host-discovery result. Unlike
	// descriptive host metadata, this is consumed only to derive the monitored
	// effective-host state after all configured protocols have been considered.
	// It is blank for omitted, timed-out, assumed-alive, and Naabu-only results.
	DiscoveryState   string            `json:"discovery_state,omitempty"`
	ScanType         string            `json:"scan_type,omitempty"`
	ScannedPorts     string            `json:"scanned_ports"`
	ScannedPortCount int               `json:"scanned_port_count"`
	ServiceDetection bool              `json:"service_detection"`
	DiscoveryEngine  string            `json:"discovery_engine,omitempty"`
	DiscoveredPorts  []PortObservation `json:"discovered_ports,omitempty"`
	UnconfirmedPorts []PortObservation `json:"unconfirmed_ports,omitempty"`
	Ports            []PortObservation `json:"ports,omitempty"`
	StateSummaries   []StateSummary    `json:"state_summaries,omitempty"`
	NSEProfile       string            `json:"nse_profile,omitempty"`
	NSEArgs          map[string]string `json:"nse_args,omitempty"`
	NSEOutput        []string          `json:"nse_output,omitempty"`
	// CommandFingerprint identifies the fixed executable and sanitized argv
	// template used for this protocol. It is diagnostic metadata only and is
	// intentionally excluded from Snapshot.Hash through the host exclusion.
	CommandFingerprint string `json:"command_fingerprint,omitempty"`
}

type PortObservation struct {
	Port      int    `json:"port"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
	ReasonTTL int    `json:"reason_ttl,omitempty"`
	// Verification distinguishes a Naabu discovery from the Nmap result that
	// is authoritative for baselines. Values are discovered, confirmed, or
	// unconfirmed; an empty value preserves legacy snapshots.
	Verification string              `json:"verification,omitempty"`
	Service      *ServiceObservation `json:"service,omitempty"`
}

type ServiceObservation struct {
	Name       string   `json:"name,omitempty"`
	Product    string   `json:"product,omitempty"`
	Version    string   `json:"version,omitempty"`
	ExtraInfo  string   `json:"extra_info,omitempty"`
	Method     string   `json:"method,omitempty"`
	Confidence int      `json:"confidence,omitempty"`
	Tunnel     string   `json:"tunnel,omitempty"`
	OSType     string   `json:"os_type,omitempty"`
	DeviceType string   `json:"device_type,omitempty"`
	CPEs       []string `json:"cpes,omitempty"`
}

type StateSummary struct {
	State   string        `json:"state"`
	Count   int           `json:"count"`
	Reasons []StateReason `json:"reasons,omitempty"`
}

type StateReason struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}

type Scope struct {
	Target           string `json:"target"`
	Protocol         string `json:"protocol"`
	Ports            string `json:"ports"`
	ServiceDetection bool   `json:"service_detection"`
}

// HostState is the small, monitored portion of host reachability that belongs
// in the baseline. It is separate from HostObservation so latency, MAC/vendor,
// reasons, and scanner output cannot affect convergence or incident detection.
type HostState struct {
	Address string `json:"address"`
	State   string `json:"state"`
}

// TargetFailurePartialLookup is the reason of a DNS target whose lookup failed
// for one address family while it returned addresses of the other. The scan
// covers the returned addresses. It is incomplete only when the job already
// knows an address of the missing family, because a name can lack that family
// for good while its name server fails the query instead of saying so.
const TargetFailurePartialLookup = "partial-lookup"

// TargetCoverageFailure records a configured target that could not be fully
// resolved before scanning. It is diagnostic/incomplete-coverage metadata,
// not part of baseline identity.
type TargetCoverageFailure struct {
	Target string `json:"target"`
	Reason string `json:"reason"`
}

// ServiceFingerprintSeparator joins the service fingerprints that the
// addresses of one DNS target report for a port.
const ServiceFingerprintSeparator = " || "

type Snapshot struct {
	Units          []Unit                  `json:"units"`
	Scopes         []Scope                 `json:"scopes"`
	DNS            map[string][]string     `json:"dns,omitempty"`
	Hosts          []HostObservation       `json:"hosts,omitempty"`
	HostStates     []HostState             `json:"host_states,omitempty"`
	TargetFailures []TargetCoverageFailure `json:"target_failures,omitempty"`
}

// Scan comparison outcomes. A managed scan records one when it is finalized,
// so its history keeps the meaning it had when it ran after the baseline is
// established, changed, or reset.
const (
	// ScanComparisonLegacy is the empty value of a scan recorded before the
	// outcome was stored. Only such a scan may be compared with the current
	// baseline when it has no scan-time comparison.
	ScanComparisonLegacy = ""
	// ScanComparisonCompared marks a scan compared with the baseline that
	// existed when it finished; its changes are the scan-time diff.
	ScanComparisonCompared = "compared"
	// ScanComparisonBaselineSample marks a scan that finished while the job
	// had no baseline, so there was nothing to compare it with.
	ScanComparisonBaselineSample = "baseline_sample"
	// ScanComparisonBaselineEstablished marks the sample that completed the
	// job's baseline.
	ScanComparisonBaselineEstablished = "baseline_established"
	// ScanComparisonNotCompared marks a scan that did not complete
	// successfully, or whose result was kept without being compared, such as
	// a result for a security scope that changed while it ran.
	ScanComparisonNotCompared = "not_compared"
)

type Scan struct {
	ID                     string    `json:"id"`
	JobID                  string    `json:"job_id,omitempty"`
	Job                    string    `json:"job"`
	JobRevision            int64     `json:"job_revision,omitempty"`
	StartedAt              time.Time `json:"started_at"`
	FinishedAt             time.Time `json:"finished_at"`
	Status                 string    `json:"status"`
	Error                  string    `json:"error,omitempty"`
	NmapVersion            string    `json:"nmap_version,omitempty"`
	ScannerEngine          string    `json:"scanner_engine,omitempty"`
	ScannerProfileID       string    `json:"scanner_profile_id,omitempty"`
	ScannerProfileRevision int64     `json:"scanner_profile_revision,omitempty"`
	NaabuVersion           string    `json:"naabu_version,omitempty"`
	DiscoveryPorts         int       `json:"discovery_ports,omitempty"`
	ConfirmedPorts         int       `json:"confirmed_ports,omitempty"`
	DiscoveryDurationMS    int64     `json:"discovery_duration_ms,omitempty"`
	EnrichmentDurationMS   int64     `json:"enrichment_duration_ms,omitempty"`
	ConfigHash             string    `json:"config_hash"`
	// Cycle fields describe a resumable broad-scan attempt. They are additive
	// metadata and never participate in snapshot comparison or hashing.
	CycleID         string `json:"cycle_id,omitempty"`
	CycleAttempt    int    `json:"cycle_attempt,omitempty"`
	CycleStatus     string `json:"cycle_status,omitempty"`
	Resumable       bool   `json:"resumable,omitempty"`
	CompletedProbes int64  `json:"completed_probes,omitempty"`
	TotalProbes     int64  `json:"total_probes,omitempty"`
	CompletedUnits  int    `json:"completed_units,omitempty"`
	TotalUnits      int    `json:"total_units,omitempty"`
	NoProgressTries int    `json:"no_progress_attempts,omitempty"`
	// BaselineScanID and BaselineConfigHash identify the comparison used when
	// this scan was processed. Changes is the immutable scan-time diff; list
	// endpoints intentionally use ScanSummary instead of loading it.
	BaselineScanID     string `json:"baseline_scan_id,omitempty"`
	BaselineConfigHash string `json:"baseline_config_hash,omitempty"`
	// Comparison is the ScanComparison outcome recorded at finalization.
	// It is empty for a scan recorded before the outcome was stored.
	Comparison string   `json:"comparison,omitempty"`
	Changes    []Change `json:"changes,omitempty"`
	Snapshot   Snapshot `json:"snapshot"`
	// Interrupted marks a canceled scan that stopped because the daemon
	// stopped, not because someone canceled it. It decides the scan's event
	// and is not stored.
	Interrupted bool `json:"-"`
}

// ScanSummary is the metadata needed for history and dashboard lists. Full
// snapshots remain available through the scan detail/results endpoints and are
// intentionally not loaded for paginated list responses.
type ScanSummary struct {
	ID                     string    `json:"id"`
	JobID                  string    `json:"job_id,omitempty"`
	Job                    string    `json:"job"`
	JobRevision            int64     `json:"job_revision,omitempty"`
	StartedAt              time.Time `json:"started_at"`
	FinishedAt             time.Time `json:"finished_at"`
	Status                 string    `json:"status"`
	Error                  string    `json:"error,omitempty"`
	NmapVersion            string    `json:"nmap_version,omitempty"`
	ScannerEngine          string    `json:"scanner_engine,omitempty"`
	ScannerProfileID       string    `json:"scanner_profile_id,omitempty"`
	ScannerProfileRevision int64     `json:"scanner_profile_revision,omitempty"`
	NaabuVersion           string    `json:"naabu_version,omitempty"`
	DiscoveryPorts         int       `json:"discovery_ports,omitempty"`
	ConfirmedPorts         int       `json:"confirmed_ports,omitempty"`
	DiscoveryDurationMS    int64     `json:"discovery_duration_ms,omitempty"`
	EnrichmentDurationMS   int64     `json:"enrichment_duration_ms,omitempty"`
	ConfigHash             string    `json:"config_hash"`
	CycleID                string    `json:"cycle_id,omitempty"`
	CycleAttempt           int       `json:"cycle_attempt,omitempty"`
	CycleStatus            string    `json:"cycle_status,omitempty"`
	Resumable              bool      `json:"resumable,omitempty"`
	CompletedProbes        int64     `json:"completed_probes,omitempty"`
	TotalProbes            int64     `json:"total_probes,omitempty"`
	CompletedUnits         int       `json:"completed_units,omitempty"`
	TotalUnits             int       `json:"total_units,omitempty"`
	NoProgressTries        int       `json:"no_progress_attempts,omitempty"`
	BaselineScanID         string    `json:"baseline_scan_id,omitempty"`
	BaselineConfigHash     string    `json:"baseline_config_hash,omitempty"`
	Comparison             string    `json:"comparison,omitempty"`
	// TenantID is the tenant that owns the scan. It is set by the store's
	// tenant-scoped reads and is never part of an API response.
	TenantID string `json:"-"`
}

// ActiveScan describes a scan that has acquired its lease and is currently
// executing. It intentionally contains metadata only; the result is not
// persisted until the scanner reaches a terminal state.
type ActiveScan struct {
	ID                   string    `json:"id"`
	JobID                string    `json:"job_id,omitempty"`
	Job                  string    `json:"job"`
	JobRevision          int64     `json:"job_revision,omitempty"`
	StartedAt            time.Time `json:"started_at"`
	EstimatedProbes      int64     `json:"estimated_probes,omitempty"`
	NmapInvocations      int64     `json:"nmap_invocations,omitempty"`
	EstimatedSeconds     int64     `json:"estimated_seconds,omitempty"`
	CompletedProbes      int64     `json:"completed_probes,omitempty"`
	TotalProbes          int64     `json:"total_probes,omitempty"`
	CompletedInvocations int64     `json:"completed_invocations,omitempty"`
	TotalInvocations     int64     `json:"total_invocations,omitempty"`
	ProgressPercent      int       `json:"progress_percent"`
	Phase                string    `json:"phase,omitempty"`
	// CancelRequested stays true once someone asked to cancel the scan, while
	// Phase keeps reporting the scanner's progress until the scan ends.
	CancelRequested         bool   `json:"cancel_requested,omitempty"`
	Protocol                string `json:"protocol,omitempty"`
	Scanner                 string `json:"scanner,omitempty"`
	ScannerProfileID        string `json:"scanner_profile_id,omitempty"`
	ScannerProfileRevision  int64  `json:"scanner_profile_revision,omitempty"`
	DiscoveryPortsFound     int    `json:"discovery_ports_found,omitempty"`
	DiscoveryAddresses      int    `json:"discovery_addresses,omitempty"`
	DiscoveryDurationMS     int64  `json:"discovery_duration_ms,omitempty"`
	EnrichmentDurationMS    int64  `json:"enrichment_duration_ms,omitempty"`
	CurrentInvocation       int64  `json:"current_invocation,omitempty"`
	TotalBatches            int64  `json:"total_batches,omitempty"`
	ProcessProgressPercent  int    `json:"process_progress_percent,omitempty"`
	ElapsedSeconds          int64  `json:"elapsed_seconds,omitempty"`
	LastOutput              string `json:"last_output,omitempty"`
	ProcessAlive            bool   `json:"process_alive"`
	CycleID                 string `json:"cycle_id,omitempty"`
	CycleAttempt            int    `json:"cycle_attempt,omitempty"`
	CycleStatus             string `json:"cycle_status,omitempty"`
	CycleCompletedProbes    int64  `json:"cycle_completed_probes,omitempty"`
	CycleTotalProbes        int64  `json:"cycle_total_probes,omitempty"`
	CycleCompletedUnits     int    `json:"cycle_completed_units,omitempty"`
	CycleTotalUnits         int    `json:"cycle_total_units,omitempty"`
	CycleNoProgressAttempts int    `json:"cycle_no_progress_attempts,omitempty"`
	CurrentUnit             int64  `json:"current_unit,omitempty"`
	CurrentUnitPorts        string `json:"current_unit_ports,omitempty"`
	CurrentUnitAddresses    int    `json:"current_unit_addresses,omitempty"`
}

type Change struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
	// Address is the resolved address of a DNS target on which a port opened,
	// closed, or started to answer (kind port-address). Target remains the
	// configured name.
	Address string `json:"address,omitempty"`
	Old     string `json:"old,omitempty"`
	New     string `json:"new,omitempty"`
}

type Pending struct {
	Change Change `json:"change"`
	Count  int    `json:"count"`
	// Answered counts the scans in a row, up to the last one, that saw a UDP
	// port answer on one address while Change reports it as open|filtered there.
	Answered int `json:"answered,omitempty"`
	// Addresses and AddressStates are as in Incident.
	Addresses     []string          `json:"addresses,omitempty"`
	AddressStates map[string]string `json:"address_states,omitempty"`
}

type ValueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type Incident struct {
	Change        Change    `json:"change"`
	ScanID        string    `json:"scan_id,omitempty"`
	OpenedAt      time.Time `json:"opened_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	RecoveryCount int       `json:"recovery_count"`
	// Addresses are the resolved addresses of a DNS target that exposed the
	// port of a port or service finding when a scan last reported it. A scan
	// that skipped one of them cannot tell whether the finding is over, so an
	// address stays listed while scans that report the finding skip it. It is
	// empty for other findings, for a port that closed, and for a finding
	// that no scan has reported since this field was added.
	Addresses []string `json:"addresses,omitempty"`
	// AddressStates holds the state of the port on each address when a scan
	// last saw it there, for a port or port-address finding. It is empty when
	// the port is in the state of Change.New on every address, and for a
	// finding that no scan has reported since this field was added.
	AddressStates map[string]string `json:"address_states,omitempty"`
}

type JobState struct {
	Baseline           *Snapshot `json:"baseline,omitempty"`
	BaselineScanID     string    `json:"baseline_scan_id,omitempty"`
	BaselineConfigHash string    `json:"baseline_config_hash,omitempty"`
	// BaselineModified is true when an administrator has accepted an incident
	// (or otherwise changed the expected comparison state) without replacing
	// the immutable source scan. Host explorer pages must then read the
	// runtime baseline rather than the source scan's indexed evidence, which
	// would otherwise show a stale expected port or service.
	BaselineModified  bool      `json:"baseline_modified"`
	Candidate         *Snapshot `json:"candidate,omitempty"`
	CandidateHash     string    `json:"candidate_hash,omitempty"`
	CandidateCount    int       `json:"candidate_count"`
	CandidateAttempts int       `json:"candidate_attempts"`
	// IncompleteCandidateAttempts counts successful scan records that could
	// not provide complete host coverage while a baseline is being learned.
	// It is intentionally separate from CandidateAttempts so a sparse or
	// unreachable target cannot make the convergence counter appear healthy.
	IncompleteCandidateAttempts int                 `json:"incomplete_candidate_attempts"`
	Pending                     map[string]Pending  `json:"pending,omitempty"`
	Incidents                   map[string]Incident `json:"incidents,omitempty"`
	// Suppressed contains incident keys whose next successful scan should be
	// ignored. Values are remaining successful scans; the UI currently uses one
	// scan, while keeping the counter makes the state forward-compatible.
	Suppressed map[string]int `json:"suppressed,omitempty"`
	// SuppressedChanges keeps the last confirmed change while its incident is
	// hidden. It lets the engine re-open the same incident immediately when the
	// one-scan suppression expires, without requiring confirmations again.
	SuppressedChanges map[string]Change `json:"suppressed_changes,omitempty"`
	// SuppressedAddresses keeps the Addresses of a suppressed incident. A
	// finding that was suppressed before this field existed has none.
	SuppressedAddresses map[string][]string `json:"suppressed_addresses,omitempty"`
	// SuppressedAddressStates keeps the AddressStates of a suppressed incident.
	SuppressedAddressStates map[string]map[string]string `json:"suppressed_address_states,omitempty"`
	FingerprintCandidates   map[string]ValueCount        `json:"fingerprint_candidates,omitempty"`
	// ServiceDecisionRequired holds the service keys of baseline ports that an
	// administrator accepted without their service. Such a fingerprint was
	// reported rather than unstable while the baseline was established, so it
	// stays under normal comparison and is never learned. Accepting a service
	// or the port's removal for the key, or establishing a new baseline, ends
	// it. A state written before this field existed has no entries.
	ServiceDecisionRequired map[string]bool `json:"service_decision_required,omitempty"`
	// TotalLossCandidateHash and TotalLossCandidateCount track a complete
	// successful scan that returned no positive ports while the baseline still
	// contains positive ports. The engine requires a second matching scan
	// before comparing that result, preventing a transient empty discovery from
	// opening one incident per previously observed port. The hash identifies
	// the scope and baseline, not DNS answers. Once the count reaches the
	// confirmation threshold it stays there until positive ports return or the
	// scope or baseline changes, so one outage is confirmed only once.
	TotalLossCandidateHash  string `json:"total_loss_candidate_hash,omitempty"`
	TotalLossCandidateCount int    `json:"total_loss_candidate_count,omitempty"`
	ConsecutiveFailures     int    `json:"consecutive_failures"`
	LastFailureAlert        int    `json:"last_failure_alert"`
	// LastIncidentReminderAt is the most recent persistent-incident reminder
	// emitted for this job. It lives in runtime state so cadence survives
	// restarts without affecting scan snapshots or baseline hashes.
	LastIncidentReminderAt *time.Time `json:"last_incident_reminder_at,omitempty"`
	// BudgetSkipAlertKey names the scope and probe budget of the last
	// scheduled run that the budget stopped before it started. A skip with
	// the same key is not reported again; any scan that runs clears it.
	BudgetSkipAlertKey string `json:"budget_skip_alert_key,omitempty"`
}

// SetSuppressedAddresses records the addresses of a suppressed finding, with
// the states on them. Without any, it forgets the ones that it has.
func (s *JobState) SetSuppressedAddresses(key string, addresses []string, states map[string]string) {
	delete(s.SuppressedAddresses, key)
	delete(s.SuppressedAddressStates, key)
	if len(addresses) > 0 {
		if s.SuppressedAddresses == nil {
			s.SuppressedAddresses = map[string][]string{}
		}
		s.SuppressedAddresses[key] = addresses
	}
	if len(states) > 0 {
		if s.SuppressedAddressStates == nil {
			s.SuppressedAddressStates = map[string]map[string]string{}
		}
		s.SuppressedAddressStates[key] = states
	}
}

// QueuedRun describes an accepted manual or scheduled run that has not yet
// registered as an active scan. It is process-local operational state, not a
// persisted scan result.
type QueuedRun struct {
	JobID    string    `json:"job_id"`
	Job      string    `json:"job"`
	QueuedAt time.Time `json:"queued_at"`
	Trigger  string    `json:"trigger"`
	TenantID string    `json:"-"`
}

type Event struct {
	Type               string    `json:"type"`
	JobID              string    `json:"job_id,omitempty"`
	Job                string    `json:"job"`
	ScanID             string    `json:"scan_id,omitempty"`
	Message            string    `json:"message"`
	Reason             string    `json:"reason,omitempty"`
	PreviousVersion    string    `json:"previous_version,omitempty"`
	CurrentVersion     string    `json:"current_version,omitempty"`
	LatestVersion      string    `json:"latest_version,omitempty"`
	ReleaseURL         string    `json:"release_url,omitempty"`
	Changes            []Change  `json:"changes,omitempty"`
	ChangesCount       int       `json:"changes_count,omitempty"`
	ChangesTruncated   bool      `json:"changes_truncated,omitempty"`
	HasCriticalChanges bool      `json:"has_critical_changes,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	// Alert is the structured content of a security or deployment-health
	// alert, which FormatEvent renders. Other events leave it out.
	Alert *AlertDetail `json:"alert,omitempty"`
	// TenantID names the tenant of an event without a job, such as a
	// tenant's copy of an update alert. An event without a job or a tenant
	// belongs to the platform, and a job's event always belongs to the job's
	// tenant, whatever this says. It is never part of a payload or an API
	// response.
	TenantID string `json:"-"`
}

// EventScanInterrupted records a scan that stopped because the daemon
// stopped. It appears in the activity history but is never delivered: a
// restart is not an operator's cancellation.
const EventScanInterrupted = "scan-interrupted"

// EventDelivered reports whether events of the given type are queued for the
// job's notification destinations.
func EventDelivered(eventType string) bool {
	return eventType != EventScanInterrupted
}

// EventScanBudgetExceeded records a scheduled run that its probe budget
// stopped before it started.
const EventScanBudgetExceeded = "scan-budget-exceeded"

// EventSecurityAlert is a security alert: an authentication anomaly, or a
// platform administrator's action on a business unit's account. It goes to
// the destinations that its owner, the unit or the platform, selected for
// security alerts, and never enters the activity history; the security
// audit holds the record it reports.
const EventSecurityAlert = "security.alert"

// EventHealthAlert is a deployment-health alert of the application, such as
// a degraded sandbox, a version rollback, or alerts that failed for good. It
// goes only to the platform destinations selected for deployment alerts and
// is recorded in the platform audit.
const EventHealthAlert = "application.health_alert"

// AlertDetail is what a security or deployment-health alert reports. Every
// field is bounded: names and fixed vocabulary, an address, counts, and
// times, never a secret, a token, a URL, a path, or a provider's answer.
type AlertDetail struct {
	// Kind names what happened, from a fixed vocabulary.
	Kind string `json:"kind"`
	// Operation is the operation of a rate-limit episode, such as sign-in.
	Operation string `json:"operation,omitempty"`
	// Unit is the name of the business unit the alert belongs to.
	Unit string `json:"unit,omitempty"`
	// Account is the username of the account the alert is about, and Actor
	// the platform administrator who acted on it.
	Account string `json:"account,omitempty"`
	Actor   string `json:"actor,omitempty"`
	// Source is the client address of an authentication event.
	Source string `json:"source,omitempty"`
	// Previous and Current are the states of a transition, such as the
	// sandbox states or the versions of a rollback.
	Previous string `json:"previous,omitempty"`
	Current  string `json:"current,omitempty"`
	// Subject names the part of the deployment a health alert is about,
	// such as scanner or notification for a sandbox.
	Subject string `json:"subject,omitempty"`
	// Count is the number of events in a security-alert summary, or the
	// additional events held by an alert window on a first alert; for failed
	// deliveries, it is the alerts that failed. PlatformCount is the part of
	// failed deliveries that the platform owns.
	Count         int `json:"count,omitempty"`
	PlatformCount int `json:"platform_count,omitempty"`
	// Since is when the events that Count reports began.
	Since time.Time `json:"since,omitzero"`
}

// EventPayloadLimit is the maximum serialized size of a durable event or
// notification outbox payload. Change details remain available on the scan
// history endpoint; oversized alert events carry a bounded summary instead.
const EventPayloadLimit = 64 << 10

// MarshalBoundedEvent serializes an event under the product payload ceiling.
// If its change list or message is too large, it replaces the detail with an
// explicit summary so callers never write an unbounded event/outbox row.
func MarshalBoundedEvent(event Event, max int) (Event, []byte, error) {
	if max <= 0 {
		max = EventPayloadLimit
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return event, nil, err
	}
	if len(payload) <= max {
		return event, payload, nil
	}
	if len(event.Changes) > 0 {
		event.ChangesCount = len(event.Changes)
		for _, change := range event.Changes {
			if strings.EqualFold(strings.TrimSpace(change.Severity), "critical") {
				event.HasCriticalChanges = true
				break
			}
		}
		event.Changes = nil
		event.ChangesTruncated = true
	}
	if event.Message == "" {
		event.Message = "Event details exceeded the payload limit"
	} else {
		event.Message += " (details truncated)"
	}
	payload, err = json.Marshal(event)
	if err != nil {
		return event, nil, err
	}
	if len(payload) <= max {
		return event, payload, nil
	}
	// A caller could supply an arbitrarily large message even without changes.
	// Compute the JSON string budget once, then walk the UTF-8 runes exactly
	// once. Encoding each rune independently gives the same escaping length as
	// encoding the complete string, while avoiding the quadratic remarshal loop
	// that used to dominate finalization for sparse ranges.
	emptyMessage := event.Message
	event.Message = ""
	basePayload, marshalErr := json.Marshal(event)
	if marshalErr != nil {
		return event, nil, marshalErr
	}
	budget := max - len(basePayload)
	if budget < 0 {
		return event, nil, fmt.Errorf("event payload exceeds %d bytes", max)
	}
	var message strings.Builder
	message.Grow(min(len(emptyMessage), budget))
	used := 0
	for _, r := range emptyMessage {
		encodedRune, runeErr := json.Marshal(string(r))
		if runeErr != nil {
			return event, nil, runeErr
		}
		runeBytes := len(encodedRune) - 2 // remove the enclosing JSON quotes
		if used+runeBytes > budget {
			break
		}
		message.WriteRune(r)
		used += runeBytes
	}
	event.Message = message.String()
	payload, err = json.Marshal(event)
	if err != nil {
		return event, nil, err
	}
	if len(payload) <= max {
		return event, payload, nil
	}
	// The fixed metadata fields are comfortably below the default ceiling. If
	// a caller passes an unusually tiny max, return the marshal error rather
	// than silently exceeding the requested contract.
	return event, nil, fmt.Errorf("event payload exceeds %d bytes", max)
}

func (s *Snapshot) Normalize() {
	for i := range s.Units {
		sort.Strings(s.Units[i].Addresses)
		for j := range s.Units[i].Ports {
			sort.Strings(s.Units[i].Ports[j].Evidence)
		}
		sort.Slice(s.Units[i].Ports, func(a, b int) bool { return s.Units[i].Ports[a].Port < s.Units[i].Ports[b].Port })
	}
	sort.Slice(s.Units, func(i, j int) bool {
		return s.Units[i].Target+"\x00"+s.Units[i].Protocol < s.Units[j].Target+"\x00"+s.Units[j].Protocol
	})
	sort.Slice(s.Scopes, func(i, j int) bool {
		return s.Scopes[i].Target+"\x00"+s.Scopes[i].Protocol < s.Scopes[j].Target+"\x00"+s.Scopes[j].Protocol
	})
	for key := range s.DNS {
		sort.Strings(s.DNS[key])
	}
	for i := range s.Hosts {
		host := &s.Hosts[i]
		if ip := net.ParseIP(strings.TrimSpace(host.Address)); ip != nil {
			host.Address = ip.String()
		} else {
			host.Address = strings.TrimSpace(host.Address)
		}
		sort.Strings(host.SourceTargets)
		sort.Strings(host.DNSNames)
		sort.Slice(host.LinkAddresses, func(a, b int) bool {
			if host.LinkAddresses[a].Type == host.LinkAddresses[b].Type {
				return host.LinkAddresses[a].Address < host.LinkAddresses[b].Address
			}
			return host.LinkAddresses[a].Type < host.LinkAddresses[b].Type
		})
		sort.Slice(host.Hostnames, func(a, b int) bool {
			if host.Hostnames[a].Name == host.Hostnames[b].Name {
				return host.Hostnames[a].Type < host.Hostnames[b].Type
			}
			return host.Hostnames[a].Name < host.Hostnames[b].Name
		})
		for j := range host.Protocols {
			protocol := &host.Protocols[j]
			protocol.DiscoveryState = strings.ToLower(strings.TrimSpace(protocol.DiscoveryState))
			sort.Strings(protocol.NSEOutput)
			for _, ports := range []*[]PortObservation{&protocol.Ports, &protocol.DiscoveredPorts, &protocol.UnconfirmedPorts} {
				sort.Slice(*ports, func(a, b int) bool {
					if (*ports)[a].Port == (*ports)[b].Port {
						return (*ports)[a].State < (*ports)[b].State
					}
					return (*ports)[a].Port < (*ports)[b].Port
				})
			}
			sort.Slice(protocol.Ports, func(a, b int) bool { return protocol.Ports[a].Port < protocol.Ports[b].Port })
			for k := range protocol.Ports {
				if protocol.Ports[k].Service != nil {
					sort.Strings(protocol.Ports[k].Service.CPEs)
				}
			}
			for k := range protocol.StateSummaries {
				sort.Slice(protocol.StateSummaries[k].Reasons, func(a, b int) bool {
					return protocol.StateSummaries[k].Reasons[a].Reason < protocol.StateSummaries[k].Reasons[b].Reason
				})
			}
			sort.Slice(protocol.StateSummaries, func(a, b int) bool { return protocol.StateSummaries[a].State < protocol.StateSummaries[b].State })
		}
		sort.Slice(host.Protocols, func(a, b int) bool { return host.Protocols[a].Protocol < host.Protocols[b].Protocol })
	}
	sort.Slice(s.Hosts, func(i, j int) bool { return s.Hosts[i].Address < s.Hosts[j].Address })
	for i := range s.HostStates {
		if ip := net.ParseIP(strings.TrimSpace(s.HostStates[i].Address)); ip != nil {
			s.HostStates[i].Address = ip.String()
		} else {
			s.HostStates[i].Address = strings.TrimSpace(s.HostStates[i].Address)
		}
		s.HostStates[i].State = strings.ToLower(strings.TrimSpace(s.HostStates[i].State))
	}
	sort.Slice(s.HostStates, func(i, j int) bool {
		if s.HostStates[i].Address == s.HostStates[j].Address {
			return s.HostStates[i].State < s.HostStates[j].State
		}
		return s.HostStates[i].Address < s.HostStates[j].Address
	})
	for i := range s.TargetFailures {
		s.TargetFailures[i].Target = strings.ToLower(strings.TrimSpace(s.TargetFailures[i].Target))
		s.TargetFailures[i].Reason = strings.ToLower(strings.TrimSpace(s.TargetFailures[i].Reason))
	}
	sort.Slice(s.TargetFailures, func(i, j int) bool {
		if s.TargetFailures[i].Target == s.TargetFailures[j].Target {
			return s.TargetFailures[i].Reason < s.TargetFailures[j].Reason
		}
		return s.TargetFailures[i].Target < s.TargetFailures[j].Target
	})
	if len(s.TargetFailures) > 1 {
		unique := s.TargetFailures[:1]
		for _, failure := range s.TargetFailures[1:] {
			if failure != unique[len(unique)-1] {
				unique = append(unique, failure)
			}
		}
		s.TargetFailures = unique
	}
}

func (s Snapshot) Hash() string {
	b, _ := json.Marshal(s)
	var stable Snapshot
	_ = json.Unmarshal(b, &stable)
	for i := range stable.Units {
		for j := range stable.Units[i].Ports {
			stable.Units[i].Ports[j].Service = ""
			stable.Units[i].Ports[j].Evidence = nil
			stable.Units[i].Ports[j].AddressStates = nil
		}
	}
	// Host observations are descriptive evidence (latency, discovery reason,
	// service metadata, and state summaries), not baseline identity. Keep them
	// out of convergence and security hashes so richer output never creates a
	// false change or forces a rebaseline. HostStates is intentionally separate:
	// it contains only normalized reachability expectations that drive incidents.
	stable.Hosts = nil
	// Target resolution failures describe incomplete evidence for this scan;
	// they never change the expected security surface or baseline convergence.
	stable.TargetFailures = nil
	stable.Normalize()
	b, _ = json.Marshal(stable)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func Fingerprint(name, product, version, extra string, cpes []string) string {
	parts := []string{name, product, version, extra}
	// Sort a copy: the caller's slice is often a stored observation's CPEs.
	sorted := append([]string(nil), cpes...)
	sort.Strings(sorted)
	parts = append(parts, sorted...)
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, " | ")
}

func ChangeSummary(c Change) string {
	switch c.Kind {
	case "host":
		return fmt.Sprintf("%s host state: %s -> %s", c.Target, c.Old, c.New)
	case "dns-added", "dns-removed":
		return fmt.Sprintf("%s %s: %s", c.Target, c.Kind, nonempty(c.New, c.Old))
	case "service":
		return fmt.Sprintf("%s %s/%d service: %s -> %s", c.Target, c.Protocol, c.Port, c.Old, c.New)
	case "port-address":
		return fmt.Sprintf("%s %s/%d on %s: %s -> %s", c.Target, c.Protocol, c.Port, c.Address, c.Old, c.New)
	default:
		return fmt.Sprintf("%s %s/%d: %s -> %s", c.Target, c.Protocol, c.Port, c.Old, c.New)
	}
}

func nonempty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return "unknown"
}
