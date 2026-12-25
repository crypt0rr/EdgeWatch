import type { Change, ChangeWindowStatus, HostObservation, JobMonitoringSummary, ScanSummary } from './generated/api-types'

export type NaabuOptions = { scan_type?: 'connect' | 'syn' | string; rate?: number; workers?: number; retries?: number; timeout_ms?: number; warm_up_seconds?: number; verify?: boolean; address_batch_size?: number }
export type Protocol = { ports: string; mode?: string; service_detection: boolean; engine?: 'nmap' | 'naabu_nmap' | string; profile_id?: string; profile_revision?: number; profile_update_available?: boolean; profile_latest_revision?: number; naabu?: NaabuOptions; naabu_args?: string[]; nmap_args?: string[]; enrichment_args?: string[]; nse_profile?: string; nse_args?: Record<string, string> }
export type Pagination = { limit: number; offset: number; total: number; has_more: boolean; next_offset: number | null }
export type JobForm = {
  name: string; schedule: string; timezone: string; run_on_start?: boolean; assume_alive?: boolean
  dns_comparison_mode?: 'address_sensitive' | 'aggregate'
  targets: string[]; max_expanded_hosts: number; tcp?: Protocol; udp?: Protocol; timing: string
  timeout: string; baseline_samples: number; change_confirmations: number; enabled?: boolean; allow_high_cost?: boolean
  resume_window?: string; notification_destinations?: string[]
}
export type WorkEstimate = { hosts: number; tcp_ports: number; udp_ports: number; probes: number; naabu_probes?: number; nmap_probes?: number; naabu_invocations?: number; nmap_invocations: number; estimated_seconds?: number; unknown_dns: number }
export type JobPreviewWarning = { code: string; field?: string; message: string }
export type JobPreview = { job: JobForm; scan_estimate: WorkEstimate; scan_budget: ScanBudget; warnings: JobPreviewWarning[] }
export type Job = { id: string; revision: number; enabled: boolean; archived: boolean; security_hash: string; created_at: string; updated_at: string; job: JobForm; baseline: { status: string; samples?: number; attempts?: number; incomplete_attempts?: number; stalled_reason?: 'incomplete' | 'not_converged' | string; scan_id?: string; modified?: boolean; incidents?: number; pending?: number; host_count?: number }; scan_estimate?: WorkEstimate; scan_budget?: ScanBudget; high_cost_approval_cleared?: boolean; scan_cycle?: ScanCycle | null; scan_cycle_error?: 'cycle_status_unavailable'; monitoring?: JobMonitoringSummary; change_window?: ChangeWindowStatus | null; missing_notification_destinations?: string[] }
// scan_budget says whether the job's estimated work fits its unit's probe
// budget; a scheduled run that does not fit is skipped before it starts.
export type ScanBudget = { exceeded: boolean; estimated_probes?: number; limit?: number; approval_would_fit?: boolean }
// ScanComparison is how a scan was compared with its job's baseline when it
// finished: the values of the `comparison` of a Scan or ScanSummary. A scan's
// `comparison` is absent when it was recorded before EdgeWatch stored the
// outcome.
export type ScanComparison = 'compared' | 'baseline_sample' | 'baseline_established' | 'not_compared'
export type ActiveScan = {
  id: string; job_id?: string; job: string; job_revision?: number; started_at: string
  estimated_probes?: number; nmap_invocations?: number; estimated_seconds?: number
  completed_probes?: number; total_probes?: number; completed_invocations?: number
  total_invocations?: number; progress_percent: number; phase?: string; cancel_requested?: boolean; protocol?: string
  current_invocation?: number; total_batches?: number; process_progress_percent?: number
  elapsed_seconds?: number; last_output?: string; process_alive?: boolean
  cycle_id?: string; cycle_attempt?: number; cycle_status?: string; cycle_completed_probes?: number; cycle_total_probes?: number
  cycle_completed_units?: number; cycle_total_units?: number; cycle_no_progress_attempts?: number; current_unit?: number
  current_unit_ports?: string; current_unit_addresses?: number
  scanner?: string; scanner_profile_id?: string; scanner_profile_revision?: number; discovery_ports_found?: number; discovery_addresses?: number; discovery_duration_ms?: number; enrichment_duration_ms?: number
}
export type QueuedRun = { job_id: string; job: string; queued_at: string; trigger: 'manual' | 'scheduled' | string }
export type ScanCycleUnit = { cycle_id: string; sequence: number; engine?: string; phase?: string; protocol: string; family: number; ports: string; port_count: number; addresses: number; probes: number; status: string; attempts: number; started_at?: string; finished_at?: string; last_error?: string }
export type ScanCycle = { id: string; job_id: string; job_revision: number; status: string; attempt_count: number; no_progress_attempts: number; total_units: number; completed_units: number; total_probes: number; completed_probes: number; started_at: string; updated_at: string; expires_at: string; finished_at?: string; last_error?: string; units?: ScanCycleUnit[] }
export type ActivityEvent = {
  type: string
  job_id?: string
  job: string
  scan_id?: string
  message: string
  changes?: Change[]
  changes_count?: number
  changes_truncated?: boolean
  created_at: string
  previous_version?: string
  current_version?: string
  latest_version?: string
  release_url?: string
}
export type PendingChange = { key: string; change: Change; count: number }

export type HostProtocolSummary = {
  protocol: string; scan_type?: string; scanned_ports: string; scanned_port_count: number
  service_detection: boolean; open_ports: number; open_filtered_ports: number
}
export type HostSummary = {
  address: string; address_family?: string; visibility?: 'public' | 'non_public' | 'unknown' | string; source_targets?: string[]; dns_names?: string[]; protocols?: HostProtocolSummary[]
  open_ports: number; open_filtered_ports: number; has_open_ports: boolean; status_reason?: string; legacy?: boolean
}
export type GlobalHostSummary = HostSummary & {
  job_id?: string; job: string; scan_id: string; scanned_at: string; data_quality: string; archived?: boolean
  /** The newest of the other jobs that cover the address now; `other_jobs_total` counts all of them. */
  other_jobs?: HostJobSummary[]; other_jobs_total?: number
}
export type HostJobSummary = {
  job_id: string; job: string; scan_id: string; scanned_at: string
  protocols: { protocol: string; open_ports: number; open_filtered_ports: number }[]
}
export type GlobalHostsResponse = { hosts: GlobalHostSummary[]; pagination: Pagination }
export type BaselineHostsResponse = {
  job_id: string; job: string; source_scan?: ScanSummary | null; data_quality: string
  hosts: HostSummary[]; pagination: Pagination
}
export type HostDetailResponse = {
  job_id: string; job: string; data_quality: string; host: HostObservation
  expected?: HostObservation | null; source_scan?: ScanSummary | null; scan?: ScanSummary | null
}
export type RdapResult = {
  status: 'success' | 'cached' | 'stale' | 'private' | 'disabled' | 'unavailable' | string
  address: string; registry?: string; network_name?: string; handle?: string
  start_address?: string; end_address?: string; prefix?: string; country?: string
  allocation_type?: string; statuses?: string[]; organizations?: string[]
  events?: { action: string; date?: string }[]; source_url?: string
  fetched_at?: string; expires_at?: string; stale?: boolean; message?: string
}
