/** @vitest-environment jsdom */

import { fireEvent, screen } from '@testing-library/react'
import type { ComponentProps } from 'react'
import { useLocation } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { ScheduleSuggestion } from '../api'
import { renderWithProviders } from '../test/test-utils'
import type { Job } from '../types'
import type { ScanSummary } from '../generated/api-types'
import { MonitorNextActions } from './MonitorNextActions'

const baseJob: Job = {
  id: 'job-1', revision: 4, enabled: true, archived: false, security_hash: 'scope-current',
  created_at: '2026-10-01T00:00:00Z', updated_at: '2026-10-01T00:00:00Z',
  job: { name: 'Production', schedule: '0 * * * *', timezone: 'Europe/Amsterdam', targets: ['192.0.2.10'], max_expanded_hosts: 32, tcp: { ports: '22,443', mode: 'connect', service_detection: false }, timing: 'balanced', timeout: '1h', baseline_samples: 2, change_confirmations: 1 },
  baseline: { status: 'learning', samples: 1, attempts: 1 },
  scan_budget: { exceeded: false },
}

const schedule: ScheduleSuggestion = { suggested: false, draft_next_run: '2026-10-10T09:00:00+02:00', gap_minutes: 90 }
const incompleteScan: ScanSummary = { id: 'scan-incomplete', job_id: 'job-1', job: 'Production', started_at: '2026-10-09T08:00:00Z', finished_at: '2026-10-09T08:01:00Z', status: 'incomplete', error: 'target did not respond', config_hash: 'scope-current' }

function RouteProbe() {
  const location = useLocation()
  return <output data-testid="route">{location.pathname}{location.hash} {JSON.stringify(location.state ?? null)}</output>
}

function renderActions(overrides: Partial<ComponentProps<typeof MonitorNextActions>> = {}) {
  const onRun = vi.fn()
  const props: ComponentProps<typeof MonitorNextActions> = {
    job: baseJob,
    canRun: true,
    canReadScans: true,
    canReadBaseline: true,
    canReadIncidents: true,
    liveStatusRequested: true,
    liveStatusReady: true,
    liveStatusLoading: false,
    liveStatusError: false,
    pendingRun: false,
    cycleKnown: true,
    cycle: null,
    scansLoading: false,
    scansError: false,
    baseline: { snapshot: { units: [] }, pagination: { limit: 10, offset: 0, total: 0, has_more: false, next_offset: null } },
    baselineLoading: false,
    baselineError: false,
    schedule,
    scheduleLoading: false,
    scheduleError: false,
    runBusy: false,
    onRun,
    onRetryScans: vi.fn(),
    onRetrySchedule: vi.fn(),
    ...overrides,
  }
  const view = renderWithProviders(<><MonitorNextActions {...props} /><RouteProbe /></>, { route: ['/jobs/job-1'] })
  return {
    ...view,
    onRun,
    rerenderActions: (next: Partial<ComponentProps<typeof MonitorNextActions>>) => view.rerender(<><MonitorNextActions {...props} {...next} /><RouteProbe /></>),
  }
}

describe('monitor next actions', () => {
  it('shows persisted sample progress, the next scheduled run, and an explicit run action', () => {
    const { onRun } = renderActions()

    expect(screen.getByText('1 of 2 successful samples collected.')).toBeInTheDocument()
    expect(screen.getByText(/Next scheduled sample:/)).toHaveTextContent('Europe/Amsterdam')
    fireEvent.click(screen.getByRole('button', { name: 'Run another sample' }))
    expect(onRun).toHaveBeenCalledTimes(1)
  })

  it('explains a paused schedule and keeps manual sampling explicit', () => {
    renderActions({ job: { ...baseJob, enabled: false } })

    expect(screen.getByText(/The schedule is paused, so no automatic sample is planned/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run another sample' })).toBeEnabled()
    expect(screen.queryByText(/Next scheduled sample:/)).not.toBeInTheDocument()
  })

  it('does not offer another sample while a job scan is active or queued', () => {
    const active = { id: 'active-1', job_id: 'job-1', job: 'Production', started_at: '2026-10-09T08:00:00Z', progress_percent: 20 } as const
    const queued = { job_id: 'job-1', job: 'Production', queued_at: '2026-10-09T08:00:00Z', trigger: 'manual' } as const

    const activeView = renderActions({ activeScan: active })
    expect(screen.getByText(/A scan is running/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run another sample' })).not.toBeInTheDocument()
    activeView.rerenderActions({ activeScan: undefined, queuedRun: queued })
    expect(screen.getByText(/waiting for an available unit scan slot/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run another sample' })).not.toBeInTheDocument()
  })

  it('keeps the run action hidden when live state or the probe budget is unknown', () => {
    const statusError = renderActions({ liveStatusReady: false, liveStatusError: true })
    expect(screen.getByText(/Current scan status could not be confirmed/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run another sample' })).not.toBeInTheDocument()
    statusError.rerenderActions({ job: { ...baseJob, scan_budget: undefined }, liveStatusReady: true, liveStatusError: false })
    expect(screen.getByText(/probe budget could not be confirmed/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run another sample' })).not.toBeInTheDocument()
  })

  it('reports the latest incomplete sample and links evidence and correction only to permitted roles', () => {
    const job = { ...baseJob, baseline: { status: 'stalled', stalled_reason: 'incomplete', samples: 1, attempts: 3, incomplete_attempts: 2 } }
    renderActions({ job, scans: [incompleteScan] })

    expect(screen.getByText('Baseline learning is stalled.')).toBeInTheDocument()
    expect(screen.getByText(/2 incomplete observations did not count as samples; 1 of 2 successful samples are collected/)).toBeInTheDocument()
    expect(screen.getByText(/The latest scan was incomplete/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Review scan evidence →' })).toHaveAttribute('href', '/jobs/job-1/scans/scan-incomplete')
    expect(screen.getByRole('link', { name: 'Review targets and scanner profile →' })).toHaveAttribute('href', '/jobs/job-1/edit')
    expect(screen.getByRole('button', { name: 'Retry baseline scan' })).toBeInTheDocument()
  })

  it('explains a baseline that does not converge and offers only steps that help', () => {
    const job: Job = { ...baseJob, baseline: { status: 'stalled', stalled_reason: 'not_converged', samples: 1, attempts: 24, incomplete_attempts: 0 } }
    const success: ScanSummary = { ...incompleteScan, id: 'scan-success', status: 'success', error: undefined }
    const view = renderActions({ job, scans: [success] })

    expect(screen.getByText('Not converging')).toBeInTheDocument()
    expect(screen.getByText('Consecutive scans differ, so no baseline has formed yet.')).toBeInTheDocument()
    expect(screen.getByText(/24 complete scans have run, but the last 2 results do not match\. .*Learning continues with every complete scan/)).toBeInTheDocument()
    expect(screen.getByText(/find the port or target that keeps changing, and take it out of the job\. .*choose Use as baseline/)).toBeInTheDocument()
    expect(screen.queryByText(/incomplete observations/)).not.toBeInTheDocument()
    expect(screen.queryByText(/DNS comparison/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run another sample' })).toBeEnabled()
    expect(screen.getByRole('link', { name: 'Review recent scan evidence →' })).toHaveAttribute('href', '/jobs/job-1#recent-scans')
    expect(screen.getByRole('link', { name: 'Review targets and ports →' })).toHaveAttribute('href', '/jobs/job-1/edit')

    // A failed latest scan has its own link, but the differing scans remain
    // the evidence to compare.
    view.rerenderActions({ job, scans: [incompleteScan, success] })
    expect(screen.getByRole('link', { name: 'Review scan evidence →' })).toHaveAttribute('href', '/jobs/job-1/scans/scan-incomplete')
    expect(screen.getByRole('link', { name: 'Review recent scan evidence →' })).toBeInTheDocument()

    // The aggregate mode helps only a job with a DNS name that does not use it.
    const dnsJob: Job = { ...job, job: { ...job.job, targets: ['edge.example'] }, scan_estimate: { hosts: 1, tcp_ports: 2, udp_ports: 0, probes: 2, nmap_invocations: 1, unknown_dns: 1 } }
    view.rerenderActions({ job: dnsJob, scans: [success] })
    expect(screen.getByText(/If the answers of a DNS name rotate, set DNS comparison to Aggregate port and service surface/)).toBeInTheDocument()
    view.rerenderActions({ job: { ...dnsJob, job: { ...dnsJob.job, dns_comparison_mode: 'aggregate' } }, scans: [success] })
    expect(screen.queryByText(/DNS comparison/)).not.toBeInTheDocument()

    view.rerenderActions({ job, scans: undefined, canRun: false, canReadScans: false })
    expect(screen.getByText('Consecutive scans differ, so no baseline has formed yet.')).toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('hands the job link state to every link to this job’s pages', () => {
    const jobLinkState = { returnTo: '/jobs?q=database&filter=attention' }
    const stalled = { ...baseJob, baseline: { status: 'stalled', samples: 1, attempts: 3, incomplete_attempts: 2 } }
    const view = renderActions({ job: stalled, scans: [incompleteScan], jobLinkState })
    const followed = (name: string) => {
      fireEvent.click(screen.getByRole('link', { name }))
      return screen.getByTestId('route').textContent
    }
    expect(followed('Review scan evidence →')).toBe(`/jobs/job-1/scans/scan-incomplete ${JSON.stringify(jobLinkState)}`)
    expect(followed('Review targets and scanner profile →')).toBe(`/jobs/job-1/edit ${JSON.stringify(jobLinkState)}`)
    view.rerenderActions({ job: stalled, scans: [], jobLinkState })
    expect(followed('Review recent scan evidence →')).toBe(`/jobs/job-1#recent-scans ${JSON.stringify(jobLinkState)}`)
    view.rerenderActions({ job: { ...baseJob, baseline: { status: 'complete', samples: 2, host_count: 1 } }, latestSuccessfulScan: { ...incompleteScan, status: 'success', id: 'scan-ready' }, jobLinkState })
    expect(followed('View baseline evidence →')).toBe(`/jobs/job-1/baseline ${JSON.stringify(jobLinkState)}`)
    expect(followed('Open latest scan →')).toBe(`/jobs/job-1/scans/scan-ready ${JSON.stringify(jobLinkState)}`)
  })

  it('does not call an older failure the latest attempt after a newer success', () => {
    const newerSuccess: ScanSummary = { ...incompleteScan, id: 'scan-new-success', status: 'success', finished_at: '2026-10-09T09:00:00Z' }
    renderActions({ scans: [newerSuccess, incompleteScan] })

    expect(screen.queryByText(/The latest scan was incomplete/)).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Review scan evidence →' })).not.toBeInTheDocument()
  })

  it('does not call a failed attempt the latest after a later run recovered its completed cycle', () => {
    const cycle = { cycle_id: 'cycle-1', cycle_status: 'completed', resumable: true }
    const fallback: ScanSummary = { ...incompleteScan, ...cycle, id: 'scan-fallback', status: 'failed', error: 'scan finalization failed', finished_at: '2026-10-09T08:02:00Z' }
    const recovered: ScanSummary = { ...incompleteScan, ...cycle, id: 'scan-recovered', status: 'success', error: '', finished_at: '2026-10-09T08:01:00Z' }
    const view = renderActions({ scans: [fallback, recovered] })

    expect(screen.queryByText(/The latest scan did not complete successfully/)).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Review scan evidence →' })).not.toBeInTheDocument()

    // A failure that no run recovered, or a later failure, is still the latest attempt.
    view.rerenderActions({ scans: [fallback] })
    expect(screen.getByText(/The latest scan did not complete successfully/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Review scan evidence →' })).toHaveAttribute('href', '/jobs/job-1/scans/scan-fallback')
    const laterFailure: ScanSummary = { ...incompleteScan, id: 'scan-later-failure', status: 'failed', finished_at: '2026-10-09T09:00:00Z' }
    view.rerenderActions({ scans: [laterFailure, fallback, recovered] })
    expect(screen.getByRole('link', { name: 'Review scan evidence →' })).toHaveAttribute('href', '/jobs/job-1/scans/scan-later-failure')
  })

  it('treats zero positive ports as a valid active baseline and gates evidence links by permission', () => {
    const job = { ...baseJob, baseline: { status: 'complete', samples: 2, host_count: 0 } }
    const baseline = { snapshot: { units: [{ target: '192.0.2.10', protocol: 'tcp', ports: [] }] }, pagination: { limit: 10, offset: 0, total: 1, has_more: false, next_offset: null } }
    const ready = renderActions({ job, baseline, latestSuccessfulScan: { ...incompleteScan, status: 'success', id: 'scan-ready' } })

    expect(screen.getByText(/valid complete baseline with zero positive ports/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View baseline evidence →' })).toHaveAttribute('href', '/jobs/job-1/baseline')
    expect(screen.getByRole('link', { name: 'Open latest scan →' })).toHaveAttribute('href', '/jobs/job-1/scans/scan-ready')
    expect(screen.getByRole('link', { name: 'View scan activity →' })).toHaveAttribute('href', '/activity?job_id=job-1')
    expect(screen.getByRole('link', { name: 'View incidents →' })).toHaveAttribute('href', '/incidents')

    ready.rerenderActions({ job, baseline, canReadBaseline: false, canReadScans: false, canReadIncidents: false })
    expect(screen.queryByRole('link', { name: 'View baseline evidence →' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'View scan activity →' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'View incidents →' })).not.toBeInTheDocument()
  })

  it('does not turn baseline evidence read errors into a zero-port result', () => {
    renderActions({
      job: { ...baseJob, baseline: { status: 'complete', samples: 2 } },
      baseline: undefined,
      baselineError: true,
    })

    expect(screen.queryByText(/zero positive ports/)).not.toBeInTheDocument()
  })

  it('does not call a paginated empty page a zero-port baseline', () => {
    const job = { ...baseJob, baseline: { status: 'complete', samples: 2, host_count: 0 } }
    renderActions({
      job,
      baseline: { snapshot: { units: [] }, pagination: { limit: 10, offset: 0, total: 12, has_more: true, next_offset: 10 } },
    })

    expect(screen.queryByText(/zero positive ports/)).not.toBeInTheDocument()
  })

  it('does not show a live-status error when the role cannot request live scan state', () => {
    renderActions({ liveStatusRequested: false, liveStatusReady: false, liveStatusError: false })

    expect(screen.queryByText(/Current scan status/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Checking for an active or queued scan/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run another sample' })).not.toBeInTheDocument()
  })
})
