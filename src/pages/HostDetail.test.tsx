/** @vitest-environment jsdom */

import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { baselineHost, baselineHostRDAP, historicalScanHost, historicalScanHostRDAP, scanHost, scanHostRDAP } from '../api'
import type { HostDetailResponse, RdapResult } from '../types'
import type { HostObservation, ScanSummary } from '../generated/api-types'
import { HostDetail } from './HostDetail'

vi.mock('../api', () => ({
  baselineHost: vi.fn(),
  baselineHostRDAP: vi.fn(),
  historicalScanHost: vi.fn(),
  historicalScanHostRDAP: vi.fn(),
  scanHost: vi.fn(),
  scanHostRDAP: vi.fn(),
}))

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const sourceScan = {
  id: 'scan-1',
  job_id: 'job-1',
  job: 'production',
  started_at: '2026-09-12T07:00:00Z',
  finished_at: '2026-09-12T07:01:00Z',
  status: 'success',
  config_hash: 'hash',
  job_revision: 4,
  nmap_version: '7.99',
  scanner_engine: 'naabu_nmap',
  scanner_profile_id: 'profile-1',
  scanner_profile_revision: 2,
  naabu_version: '2.6.1',
  discovery_ports: 3,
  confirmed_ports: 2,
  discovery_duration_ms: 500,
  enrichment_duration_ms: 1500,
} as ScanSummary

const host: HostObservation = {
  address: '198.51.100.10',
  address_family: 'IPv4',
  status: 'up',
  status_reason: 'syn-ack',
  reason_ttl: 64,
  latency_ms: 2.5,
  source_targets: ['router.example'],
  dns_names: ['router.example'],
  hostnames: [{ name: 'edge-router', type: 'PTR' }],
  link_addresses: [{ address: '00:11:22:33:44:55', type: 'mac', vendor: 'Example Vendor' }],
  protocols: [
    {
      protocol: 'tcp',
      scan_type: 'connect',
      scanned_ports: '1-65535',
      scanned_port_count: 65535,
      service_detection: true,
      discovery_engine: 'naabu',
      ports: [
        { port: 443, state: 'open', reason: 'syn-ack', reason_ttl: 64, service: { name: 'https', product: 'nginx', version: '1.25', extra_info: 'TLS', method: 'probed', confidence: 10, tunnel: 'ssl', os_type: 'Linux', device_type: 'server', cpes: ['cpe:/a:nginx:nginx:1.25'] } },
        { port: 80, state: 'open|filtered', reason: 'no-response' },
      ],
      discovered_ports: [{ port: 80, state: 'open', verification: 'discovered', reason: 'syn-ack' }],
      unconfirmed_ports: [{ port: 8080, state: 'open', verification: 'unconfirmed', reason: 'reset' }],
      state_summaries: [{ state: 'closed', count: 65533, reasons: [{ reason: 'reset', count: 65533 }] }],
      nse_profile: 'banner',
    },
    { protocol: 'udp', status: 'unreachable', status_reason: 'nmap-host-timeout', scan_type: 'udp', scanned_ports: '53', scanned_port_count: 1, service_detection: false, ports: [], state_summaries: [{ state: 'filtered', count: 1 }] },
  ],
}

function RouteStateProbe() {
  const location = useLocation()
  return <output data-testid="route">{location.pathname}{location.search} {JSON.stringify(location.state)}</output>
}

const detail: HostDetailResponse = { job_id: 'job-1', job: 'production', data_quality: 'detailed', host, source_scan: sourceScan }
const rdap: RdapResult = { status: 'success', address: host.address, network_name: 'Example Network', handle: 'NET-1', prefix: '198.51.100.0/24', country: 'ZZ', allocation_type: 'ASSIGNED', registry: 'example.registry', organizations: ['Example Org'], statuses: ['active'], events: [{ action: 'registration', date: '2020-01-01T00:00:00Z' }], source_url: 'https://registry.example/record', fetched_at: '2026-09-12T08:00:00Z' }

describe('host detail', () => {
  let root: Root
  let container: HTMLDivElement
  let queryClient: QueryClient

  beforeEach(() => {
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    vi.mocked(baselineHost).mockResolvedValue(detail)
    vi.mocked(baselineHostRDAP).mockResolvedValue({ rdap })
    vi.mocked(historicalScanHost).mockResolvedValue({ ...detail, scan: sourceScan, expected: host })
    vi.mocked(historicalScanHostRDAP).mockResolvedValue({ rdap: { ...rdap, status: 'private' } })
    vi.mocked(scanHost).mockResolvedValue(detail)
    vi.mocked(scanHostRDAP).mockResolvedValue({ rdap })
  })

  afterEach(() => {
    act(() => root.unmount())
    queryClient.clear()
    container.remove()
    vi.clearAllMocks()
  })

  async function renderRoute(path: string, pattern: string, state?: unknown) {
    const queryAt = path.indexOf('?')
    const entry = state === undefined
      ? path
      : { pathname: queryAt < 0 ? path : path.slice(0, queryAt), search: queryAt < 0 ? '' : path.slice(queryAt), state }
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[entry]}><Routes><Route path={pattern} element={<HostDetail />} /></Routes></MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(container.textContent).not.toContain('Loading host evidence'), { timeout: 1000 })
  }

  it('explains that EdgeWatch has no network route to the address', async () => {
    const protocol = { protocol: 'tcp', status: 'unreachable', status_reason: 'no-local-route', scan_type: 'connect', scanned_ports: '443', scanned_port_count: 1, service_detection: false, ports: [], state_summaries: [] }
    vi.mocked(scanHost).mockResolvedValue({ ...detail, host: { address: '2001:db8::10', status: 'unreachable', status_reason: 'no-local-route', protocols: [protocol] } })
    vi.mocked(historicalScanHost).mockResolvedValue({ ...detail, host: { address: '2001:db8::10', status: 'unreachable', status_reason: 'no-local-route', protocols: [protocol] }, scan: sourceScan })
    await renderRoute('/scans/scan-1/hosts/2001:db8::10', '/scans/:scanId/hosts/:address')
    expect(container.querySelector('.host-badges')?.textContent).toContain('EdgeWatch has no network route to this address')
    expect(container.textContent).toContain('TCP scan coverage: unreachable · EdgeWatch has no network route to this address')
    expect(container.textContent).not.toContain('no-local-route')
  })

  it('renders identity, RDAP, scanner provenance, service evidence, and sortable ports', async () => {
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    // The address is the page's level-one heading (#1680).
    expect(Array.from(container.querySelectorAll('h1'), heading => heading.textContent)).toEqual(['198.51.100.10'])
    expect(container.textContent).toContain('syn-ack · TTL 64')
    expect(container.textContent).toContain('router.example')
    expect(container.textContent).toContain('Example Vendor')
    expect(container.textContent).toContain('Example Network')
    expect(container.textContent).toContain('NET-1')
    expect(container.textContent).toContain('Naabu discovery → Nmap confirmation')
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe('/jobs/job-1/baseline')
    expect(container.textContent).toContain('UDP scan coverage: unreachable')
    expect(container.textContent).toContain('nmap-host-timeout')
    expect(container.textContent).toContain('nginx · 1.25')
    expect(container.textContent).toContain('confidence 10')
    expect(container.textContent).toContain('cpe:/a:nginx:nginx:1.25')
    expect(container.textContent).toContain('Naabu discoveries')
    expect(container.textContent).toContain('Nmap disagreements')
    expect(container.textContent).toContain('Closed, filtered, and other non-open ports')
    expect(container.querySelector('a[href="https://registry.example/record"]')).toBeTruthy()

    const stateSort = container.querySelector('button[aria-label="Sort by state"]') as HTMLButtonElement
    act(() => stateSort.click())
    expect(stateSort.textContent).toContain('↑')
    act(() => stateSort.click())
    expect(stateSort.textContent).toContain('↓')
    const serviceSort = container.querySelector('button[aria-label="Sort by service and evidence"]') as HTMLButtonElement
    act(() => serviceSort.click())
    expect(serviceSort.textContent).toContain('↑')
  })

  it('renders a host that answers on every port one layout and one page at a time', async () => {
    const ports = Array.from({ length: 65_535 }, (_, index) => ({ port: index + 1, state: 'open', reason: 'syn-ack' }))
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, host: { ...host, protocols: [{ ...host.protocols![0], ports, nse_output: [] }] } })
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    // Only the table renders on a desktop-width screen, a page at a time.
    expect(container.querySelector('.mobile-port-list')).toBeNull()
    expect(container.querySelectorAll('.port-table tbody tr')).toHaveLength(500)
    expect(container.textContent).toContain('Showing 500 of 65,535 positive ports.')
    const more = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Show 500 more') as HTMLButtonElement
    await act(async () => more.click())
    expect(container.querySelectorAll('.port-table tbody tr')).toHaveLength(1000)
    expect(container.textContent).toContain('Showing 1,000 of 65,535 positive ports.')
  })

  it('renders port cards instead of the table on a phone', async () => {
    const matchMedia = vi.fn().mockReturnValue({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() })
    vi.stubGlobal('matchMedia', matchMedia)
    try {
      await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
      expect(container.querySelector('.port-table-wrap')).toBeNull()
      expect(container.querySelectorAll('.mobile-port-card').length).toBeGreaterThan(0)
      expect(container.querySelector('.port-page-more')).toBeNull()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('renders every stored NSE script summary as safe text without truncating it again', async () => {
    const tcpProtocol = host.protocols?.[0]
    if (!tcpProtocol) throw new Error('test host is missing TCP evidence')
    const untrusted = '<img src=x onerror=alert(1)>'
    const outputs = [
      `http-title: ${untrusted}`,
      'ssl-cert: Subject: CN=host.example\nIssuer: Example CA',
      `long-output: ${'x'.repeat(600)}`,
      ...Array.from({ length: 31 }, (_, index) => `script-${index}: result ${index}`),
    ]
    const withScripts: HostObservation = {
      ...host,
      protocols: [{ ...tcpProtocol, nse_output: outputs }],
    }
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, host: withScripts })

    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')

    const panel = container.querySelector('[aria-label="TCP Nmap script results"]')
    expect(panel).toBeTruthy()
    // Below the host's h1, the protocol, its evidence, and each script result
    // never skip a heading level (#1680).
    const levels = Array.from(container.querySelectorAll('h1, h2, h3, h4, h5, h6'), heading => Number(heading.tagName[1]))
    expect(levels.slice(0, 4)).toEqual([1, 2, 3, 4])
    expect(levels.filter((level, index) => index > 0 && level - levels[index - 1] > 1)).toEqual([])
    expect(panel?.querySelectorAll('.nse-output-item')).toHaveLength(34)
    expect(panel?.textContent).toContain('http-title')
    expect(panel?.querySelector('img')).toBeNull()
    expect(panel?.querySelector('.nse-output-item pre')?.textContent).toBe(untrusted)
    expect(panel?.textContent).toContain('ssl-cert')
    expect(panel?.querySelectorAll('.nse-output-item')[1]?.querySelector('pre')?.textContent).toBe('Subject: CN=host.example\nIssuer: Example CA')
    expect(panel?.querySelectorAll('.nse-output-item')[2]?.querySelector('pre')?.textContent).toBe('x'.repeat(600))
    expect(panel?.textContent).not.toContain('Output truncated for display.')
    expect(panel?.textContent).not.toContain('Showing the first 32 of 34 script results.')
    expect(panel?.textContent).toContain('script-30')

    const portEvidence = container.querySelector('.port-table-wrap')
    expect(portEvidence).toBeTruthy()
    expect(portEvidence!.compareDocumentPosition(panel!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('explains Nmap output shortened during capture and preserves the stored summary', async () => {
    const tcpProtocol = host.protocols?.[0]
    if (!tcpProtocol) throw new Error('test host is missing TCP evidence')
    const capturedOutput = `Subject: CN=${'x'.repeat(487)}…`
    const storedSummary = `ssl-cert: ${capturedOutput}`
    expect(new TextEncoder().encode(storedSummary)).toHaveLength(512)
    vi.mocked(baselineHost).mockResolvedValue({
      ...detail,
      host: { ...host, protocols: [{ ...tcpProtocol, nse_output: [storedSummary] }] },
    })

    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')

    const panel = container.querySelector('[aria-label="TCP Nmap script results"]')
    expect(panel?.querySelector('.nse-output-text')?.textContent).toBe(capturedOutput)
    expect(panel?.textContent).toContain('Nmap shortened this output when it was captured.')
  })

  it('omits the NSE evidence panel when no script output was recorded', async () => {
    const tcpProtocol = host.protocols?.[0]
    if (!tcpProtocol) throw new Error('test host is missing TCP evidence')
    vi.mocked(baselineHost).mockResolvedValue({
      ...detail,
      host: { ...host, protocols: [{ ...tcpProtocol, nse_output: [] }] },
    })

    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')

    expect(container.querySelector('[aria-label="TCP Nmap script results"]')).toBeNull()
  })

  it('shows baseline expectations and special-use RDAP state for historical hosts', async () => {
    await renderRoute('/scans/scan-1/hosts/198.51.100.10', '/scans/:scanId/hosts/:address')
    expect(historicalScanHost).toHaveBeenCalledWith('scan-1', '198.51.100.10')
    expect(container.textContent).toContain('Baseline expectation')
    expect(container.textContent).toContain('Private or special-use addresses are not sent to an external registry.')
    expect(container.querySelector('a[href="/hosts"]')).toBeTruthy()
  })

  it('returns a global host to the exact originating filtered page', async () => {
    const returnTo = '/hosts?q=router&protocol=tcp&has_open_ports=true&offset=50'
    await renderRoute('/scans/scan-1/hosts/198.51.100.10', '/scans/:scanId/hosts/:address', { returnTo })
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe(returnTo)
  })

  it('accepts a trailing slash on a global host list return URL', async () => {
    await renderRoute('/scans/scan-1/hosts/198.51.100.10', '/scans/:scanId/hosts/:address', { returnTo: '/hosts/?q=router' })
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe('/hosts/?q=router')
  })

  it('accepts a trailing slash on a baseline host list return URL', async () => {
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address', { returnTo: '/jobs/job-1/baseline/?q=router' })
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe('/jobs/job-1/baseline/?q=router')
  })

  it('keeps job-scoped historical evidence visible when RDAP is unavailable', async () => {
    vi.mocked(scanHostRDAP).mockRejectedValue(new Error('registry timeout'))
    await renderRoute('/jobs/job-1/scans/scan-1/hosts/198.51.100.10', '/jobs/:id/scans/:scanId/hosts/:address')
    expect(scanHost).toHaveBeenCalledWith('job-1', 'scan-1', '198.51.100.10')
    expect(container.textContent).toContain('nginx · 1.25')
    expect(container.textContent).toContain('Registry lookup is temporarily unavailable. Local host evidence is unaffected.')
  })

  it('returns a job-scan host to the scan results page it was opened from', async () => {
    await renderRoute('/jobs/job-1/scans/scan-1/hosts/198.51.100.10?results=50', '/jobs/:id/scans/:scanId/hosts/:address')
    const back = container.querySelector('.back-link')
    expect(back?.getAttribute('href')).toBe('/jobs/job-1/scans/scan-1?results=50')
    expect(back?.textContent).toBe('← Scan')
  })

  it('returns a baseline host to the exact originating list URL', async () => {
    const returnTo = '/jobs/job-1/baseline?q=router&protocol=tcp&has_open_ports=true&offset=50'
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address', { returnTo })
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe(returnTo)
  })

  async function followBackLink(path: string, pattern: string, state: unknown, destination: string) {
    const queryAt = path.indexOf('?')
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[{ pathname: queryAt < 0 ? path : path.slice(0, queryAt), search: queryAt < 0 ? '' : path.slice(queryAt), state }]}>
        <Routes>
          <Route path={pattern} element={<HostDetail />} />
          <Route path={destination} element={<p>Return page</p>} />
        </Routes>
        <RouteStateProbe />
      </MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(container.querySelector('.back-link')).toBeTruthy(), { timeout: 1000 })
    await act(async () => fireEvent.click(container.querySelector('.back-link') as HTMLAnchorElement))
    await vi.waitFor(() => expect(container.textContent).toContain('Return page'), { timeout: 1000 })
    return container.querySelector('[data-testid="route"]')?.textContent
  }

  it('hands the job list return path back to the scan a job-scan host was opened from', async () => {
    const jobsReturnTo = '/jobs?q=database&filter=attention'
    expect(await followBackLink('/jobs/job-1/scans/scan-1/hosts/198.51.100.10?results=50', '/jobs/:id/scans/:scanId/hosts/:address', { jobsReturnTo }, '/jobs/:id/scans/:scanId'))
      .toBe(`/jobs/job-1/scans/scan-1?results=50 ${JSON.stringify({ returnTo: jobsReturnTo })}`)
  })

  it('hands the job list return path back to the baseline explorer with its own list state', async () => {
    const returnTo = '/jobs/job-1/baseline?q=router'
    const jobsReturnTo = '/jobs?q=database&filter=attention'
    expect(await followBackLink('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address', { returnTo, jobsReturnTo }, '/jobs/:id/baseline'))
      .toBe(`${returnTo} ${JSON.stringify({ returnTo: jobsReturnTo })}`)
  })

  it('hands back the unfiltered job list when the job list return path is outside it', async () => {
    expect(await followBackLink('/jobs/job-1/scans/scan-1/hosts/198.51.100.10', '/jobs/:id/scans/:scanId/hosts/:address', { jobsReturnTo: '//example.test/jobs?q=x' }, '/jobs/:id/scans/:scanId'))
      .toBe(`/jobs/job-1/scans/scan-1?results=0 ${JSON.stringify({ returnTo: '/jobs' })}`)
  })

  it('keeps a global host return free of job list state', async () => {
    expect(await followBackLink('/scans/scan-1/hosts/198.51.100.10', '/scans/:scanId/hosts/:address', { returnTo: '/hosts?q=router', jobsReturnTo: '/jobs?q=x' }, '/hosts'))
      .toBe('/hosts?q=router null')
  })

  it('ignores a return destination that is outside the matching host list', async () => {
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address', { returnTo: '//example.test' })
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe('/jobs/job-1/baseline')
  })

  it('opens the first results page when a job-scan host has no results offset', async () => {
    await renderRoute('/jobs/job-1/scans/scan-1/hosts/198.51.100.10?results=bogus', '/jobs/:id/scans/:scanId/hosts/:address')
    expect(container.querySelector('.back-link')?.getAttribute('href')).toBe('/jobs/job-1/scans/scan-1?results=0')
  })

  it('does not claim a host is up when no status was recorded', async () => {
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, host: { ...host, status: undefined, status_reason: undefined } })
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    const badges = container.querySelector('.host-badges')
    expect(badges?.textContent).toContain('Status not recorded')
    expect(badges?.textContent).not.toContain('Up')
  })

  it('labels legacy fallback evidence without inventing a source scan', async () => {
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, data_quality: 'legacy', source_scan: undefined })
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    expect(container.textContent).toContain('Legacy detail')
    expect(container.textContent).toContain('Legacy snapshot')
    expect(container.textContent).not.toContain('scan-1')
    expect(container.textContent).toContain('nginx · 1.25')
  })

  it('shows completed full-range coverage without an incomplete warning', async () => {
    const tcpProtocol = host.protocols?.[0]
    if (!tcpProtocol) throw new Error('test host is missing TCP evidence')
    const completedHost: HostObservation = {
      ...host,
      status: 'unknown',
      status_reason: 'scan-complete',
      protocols: [{
        ...tcpProtocol,
        status: 'unknown',
        status_reason: 'scan-complete',
        ports: [],
        discovered_ports: [],
        unconfirmed_ports: [],
      }],
    }
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, host: completedHost })
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    expect(container.textContent).toContain('TCP scan coverage: complete')
    expect(container.textContent).toContain('full-range scan complete')
    expect(container.textContent).not.toContain('TCP scan coverage: unknown')
  })

  it('explains a complete scan of an address that did not answer on the local network', async () => {
    const tcpProtocol = host.protocols?.[0]
    if (!tcpProtocol) throw new Error('test host is missing TCP evidence')
    const silent = { status: 'unknown', status_reason: 'no-link-response' }
    const silentHost: HostObservation = { ...host, ...silent, protocols: [{ ...tcpProtocol, ...silent, ports: [], discovered_ports: [], unconfirmed_ports: [] }] }
    vi.mocked(baselineHost).mockResolvedValue({ ...detail, host: silentHost })
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    expect(container.textContent).toContain('TCP scan coverage: complete')
    expect(container.textContent).toContain('no positive ports, because nothing answered at this address on the local network')
    expect(container.textContent).toContain('no answer at this address on the local network')
    expect(container.textContent).not.toContain('TCP scan coverage: unknown')
  })

  it('renders a not-found state when host evidence is unavailable', async () => {
    vi.mocked(baselineHost).mockRejectedValue(Object.assign(new Error('missing'), { code: 'not_found' }))
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    expect(container.querySelector('.error-card')?.textContent).toContain('could not be found')
    // The page keeps its level-one heading while the host is unavailable (#1680).
    expect(container.querySelector('h1')?.textContent).toBe('Host unavailable')
    expect(container.querySelector('.eyebrow')?.textContent).toBe('Baseline host')
  })

  it('offers retry for transient host evidence failures', async () => {
    vi.mocked(baselineHost).mockRejectedValue(new Error('database unavailable'))
    await renderRoute('/jobs/job-1/baseline/hosts/198.51.100.10', '/jobs/:id/baseline/hosts/:address')
    expect(container.querySelector('.error-card')?.textContent).toContain('could not be loaded')
    const retry = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Retry') as HTMLButtonElement
    expect(retry).toBeTruthy()
    vi.mocked(baselineHost).mockResolvedValueOnce(detail)
    await act(async () => retry.click())
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.10'), { timeout: 1000 })
  })
})
