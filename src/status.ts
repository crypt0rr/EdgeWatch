/** User-facing labels and tones for recurring job, scan, and change states. */

export type StateTone = 'green' | 'amber' | 'gray' | 'red'

export function jobStatePresentation(archived: boolean, enabled: boolean): { label: string; tone: StateTone } {
  if (archived) return { label: 'Archived', tone: 'gray' }
  if (enabled) return { label: 'Scheduled', tone: 'green' }
  return { label: 'Paused', tone: 'amber' }
}

type ChangeWindowState = { status: string; review_state: string; end_reason?: string; closed_at: string | null }

/**
 * A window's review comes before its lifecycle status. The status is expired
 * from the window's end time on, also while the window is not closed yet.
 */
export function changeWindowPresentation(window: ChangeWindowState): { label: string; tone: 'green' | 'blue' | 'amber' | 'gray' } {
  if (window.review_state === 'due') return { label: 'Review due', tone: 'amber' }
  if (window.review_state === 'reviewed') return { label: 'Reviewed', tone: 'green' }
  switch (window.status) {
    case 'scheduled': return { label: 'Scheduled', tone: 'blue' }
    case 'active': return { label: 'Active', tone: 'amber' }
    case 'cancelled': return { label: 'Cancelled', tone: 'gray' }
    case 'expired': return { label: 'Expired', tone: 'gray' }
    default: return { label: 'Closed', tone: 'gray' }
  }
}

/**
 * Changes are counted once, when a window closes. Until then the counts are
 * zero because nothing was counted, not because nothing changed. A window that
 * was cancelled before it started is never counted.
 */
export function changeWindowCounted(window: ChangeWindowState): boolean {
  return !!window.closed_at && window.end_reason !== 'cancelled-before-start'
}

type ScanOutcome = string | { status: string; resumable?: boolean; cycle_status?: string }

/**
 * Success and failure are emphasized; canceled and incomplete scans stay
 * neutral. A resumable attempt that failed or timed out after saving its
 * progress also stays neutral, matching the scan-paused activity event.
 */
export function scanOutcomeTone(scan: ScanOutcome): 'success' | 'fail' | 'neutral' {
  const { status, resumable, cycle_status: cycleStatus } = typeof scan === 'string' ? { status: scan } : scan
  switch (status.trim().toLowerCase()) {
    case 'success': return 'success'
    case 'failed':
    case 'timed_out': return resumable && cycleStatus === 'paused' ? 'neutral' : 'fail'
    default: return 'neutral'
  }
}

export function changeKindLabel(kind: string, oldValue?: string, newValue?: string): string {
  const normalized = kind.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '')
  if (['port_open', 'port_opened'].includes(normalized)) return 'Port opened'
  if (['port_closed', 'port_removed'].includes(normalized)) return 'Port closed'
  if (['port', 'port_state', 'port_changed'].includes(normalized)) {
    const oldPositive = isPositivePortState(oldValue)
    const newPositive = isPositivePortState(newValue)
    if (newPositive && !oldPositive) return 'Port opened'
    if (oldPositive && !newPositive) return 'Port closed'
    return 'Port state'
  }
  // A port that opened or closed on one resolved address of a DNS target
  // while another address exposes it.
  if (normalized === 'port_address') {
    if (isPositivePortState(newValue) && !isPositivePortState(oldValue)) return 'Port opened on address'
    if (isPositivePortState(oldValue) && !isPositivePortState(newValue)) return 'Port closed on address'
    return 'Port on address'
  }
  if (normalized === 'dns' || normalized.startsWith('dns_')) return 'DNS'
  if (normalized === 'host' || normalized.startsWith('host_')) return 'Host state'
  if (normalized === 'service' || normalized.startsWith('service_')) return 'Service'
  return humanize(normalized || kind)
}

/** Names a change's target, followed by the resolved address for a change on one address of a DNS target. */
export function changeTargetLabel(change: { target: string; address?: string }): string {
  return change.address ? `${change.target} (${change.address})` : change.target
}

export function severityLabel(severity: string): string {
  const normalized = severity.trim().toLowerCase()
  if (normalized === 'critical') return 'Critical'
  if (normalized === 'warning') return 'Warning'
  if (normalized === 'info') return 'Info'
  return humanize(severity)
}

/** Give informational changes a neutral tone while retaining warning/critical emphasis. */
export function severityTone(severity: string): 'red' | 'amber' | 'gray' {
  switch (severity.trim().toLowerCase()) {
    case 'critical': return 'red'
    case 'info': return 'gray'
    case 'warning':
    default: return 'amber'
  }
}

export function hostStatusLabel(status: string): string {
  const normalized = status.trim().toLowerCase().replace(/[_-]+/g, ' ')
  if (normalized === 'no response') return 'No response'
  return humanize(normalized)
}

/** The status reason of an address that EdgeWatch has no network route to. */
const noRouteReason = 'no-local-route'

export function hostHasNoRoute(host: { status_reason?: string }): boolean {
  return host.status_reason === noRouteReason
}

/** The status reason of an address on the scanner's own network that did not answer the request for its link address. */
const noLinkResponseReason = 'no-link-response'

/** Explains a complete protocol scan of an address that showed no sign of life. */
export function completedWithoutResponseLabel(protocol: { status?: string; status_reason?: string }): string | undefined {
  if (protocol.status !== 'unknown') return undefined
  if (protocol.status_reason === 'scan-complete') return 'full-range scan completed with no positive ports'
  if (protocol.status_reason === noLinkResponseReason) return 'no positive ports, because nothing answered at this address on the local network'
  return undefined
}

/** Explains the scanner's reason for a host or protocol status. */
export function statusReasonLabel(reason?: string): string | undefined {
  if (reason === 'scan-complete') return 'full-range scan complete'
  if (reason === noLinkResponseReason) return 'no answer at this address on the local network'
  if (reason === noRouteReason) return 'EdgeWatch has no network route to this address'
  return reason
}

/** Counts a scanned host's positive ports. No ports on an address without a route does not mean that they are closed. */
export function hostPortsLabel(host: { open_ports: number; open_filtered_ports: number; status_reason?: string }): string {
  const ports = host.open_ports + host.open_filtered_ports
  if (!hostHasNoRoute(host)) return `${ports} positive ports`
  return ports ? `No network route · ${ports} positive ports` : 'No network route'
}

function isPositivePortState(state?: string) {
  const normalized = state?.trim().toLowerCase()
  return normalized === 'open' || normalized === 'open|filtered'
}

function humanize(value: string) {
  const words = value.trim().replace(/[_-]+/g, ' ').replace(/\s+/g, ' ')
  return words ? words[0].toUpperCase() + words.slice(1) : value
}

const eventLabels: Record<string, string> = {
  'changes-detected': 'Incident opened',
  'changes-reminder': 'Incident reminder',
  'changes-recovered': 'Incident recovered',
  'incident-accepted': 'Change accepted',
  'incident-suppressed': 'Incident suppressed',
  'scan-incomplete': 'Scan incomplete',
  'scan-failure': 'Scan failed',
  'scan-canceled': 'Scan canceled',
  'scan-interrupted': 'Scan interrupted',
  'scan-anomaly': 'Scan anomaly',
  'scan-budget-exceeded': 'Scheduled scan skipped',
  'application-update-available': 'Update available',
  'application-updated': 'Application updated',
  'application.health_alert': 'Deployment alert',
  'security.alert': 'Security alert',
  'job-silent': 'Job notification warning',
}

/** The display name of an event type; an unknown type is shown in words. */
export function eventTypeLabel(type: string) {
  return eventLabels[type] ?? type.replace(/[-_.]+/g, ' ')
}

const deliveryFailureLabels: Record<string, string> = {
  dns: 'Server name did not resolve',
  connect: 'No connection to the server',
  tls: 'Certificate or TLS connection not accepted',
  timeout: 'No answer in time',
  credentials: 'Credentials or access refused',
  not_found: 'Address not known to the provider',
  rejected: 'Message refused',
  rate_limited: 'No more messages accepted for now',
  server_error: 'Problem at the provider',
  redirect: 'Redirected without the message',
  recipients: 'Not accepted for every recipient',
}

/** Why the last delivery to a destination failed. A failure without a class that has a label is shown by its error code. */
export function deliveryFailureLabel(destination: { last_error_class?: string; last_error_code?: string }) {
  return deliveryFailureLabels[destination.last_error_class ?? ''] ?? destination.last_error_code ?? ''
}
