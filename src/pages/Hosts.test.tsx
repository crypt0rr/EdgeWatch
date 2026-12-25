/** @vitest-environment jsdom */

import { act } from 'react'
import { fireEvent } from '@testing-library/react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { listHosts } from '../api'
import type { GlobalHostsResponse } from '../types'
import { Hosts } from './Hosts'

vi.mock('../api', () => ({ listHosts: vi.fn() }))

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const response: GlobalHostsResponse = {
  hosts: [
    { address: '198.51.100.10', address_family: 'IPv4', visibility: 'non_public', source_targets: ['router.example'], protocols: [{ protocol: 'tcp', scanned_ports: '22,443', scanned_port_count: 2, service_detection: false, open_ports: 1, open_filtered_ports: 0 }], open_ports: 1, open_filtered_ports: 0, has_open_ports: true, job_id: 'job-1', job: 'production', scan_id: 'scan-1', scanned_at: '2026-09-12T07:00:00Z', data_quality: 'detailed' },
    { address: 'fd00::1', address_family: 'IPv6', visibility: 'non_public', dns_names: ['internal.example'], protocols: [{ protocol: 'udp', scanned_ports: '53', scanned_port_count: 1, service_detection: true, open_ports: 0, open_filtered_ports: 1 }], open_ports: 0, open_filtered_ports: 1, has_open_ports: true, job_id: 'job-2', job: 'retired', scan_id: 'scan-2', scanned_at: '2026-09-11T07:00:00Z', data_quality: 'legacy', archived: true, legacy: true },
  ],
  pagination: { limit: 1, offset: 0, total: 2, has_more: true, next_offset: 1 },
}

const emptyResponse: GlobalHostsResponse = {
  hosts: [],
  pagination: { limit: 25, offset: 0, total: 0, has_more: false, next_offset: null },
}

function NavigationProbe() {
  const location = useLocation()
  const navigate = useNavigate()
  const returnTo = (location.state as { returnTo?: unknown } | null)?.returnTo
  return <><output data-testid="current-location">{location.pathname}{location.search}</output><output data-testid="return-to">{typeof returnTo === 'string' ? returnTo : ''}</output><button type="button" onClick={() => navigate(-1)}>Browser Back</button><button type="button" onClick={() => navigate(1)}>Browser Forward</button></>
}

describe('global hosts explorer', () => {
  let root: Root
  let container: HTMLDivElement
  let queryClient: QueryClient

  beforeEach(() => {
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    vi.mocked(listHosts).mockResolvedValue(response)
  })

  afterEach(() => {
    act(() => root.unmount())
    queryClient.clear()
    container.remove()
    vi.clearAllMocks()
    vi.useRealTimers()
  })

  async function renderPage(initialEntry = '/hosts') {
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[initialEntry]}><Hosts /></MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(container.textContent).toContain('Scanned hosts'), { timeout: 1000 })
  }

  function setInputValue(input: HTMLInputElement, value: string) {
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(input, value)
      input.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }))
    })
  }

  function hostEmptyState() {
    return container.querySelector('.host-empty-results')
  }

  function button(name: string) {
    return Array.from(container.querySelectorAll('button')).find(candidate => candidate.textContent === name) as HTMLButtonElement | undefined
  }

  function panelHeading() {
    return Array.from(container.querySelectorAll('h2')).find(heading => heading.textContent === 'Scanned hosts') ?? null
  }

  it('names the other jobs that cover an address below its row', async () => {
    const [host, archived] = response.hosts
    const jobs = [
      { job_id: 'job-udp', job: 'udp weekly', scan_id: 'scan/udp', scanned_at: '2026-09-11T07:00:00Z', protocols: [{ protocol: 'udp', open_ports: 1, open_filtered_ports: 2 }] },
      { job_id: 'job-both', job: 'full monthly', scan_id: 'scan-both', scanned_at: '2026-09-10T07:00:00Z', protocols: [{ protocol: 'tcp', open_ports: 0, open_filtered_ports: 0 }, { protocol: 'udp', open_ports: 1, open_filtered_ports: 0 }] },
    ]
    vi.mocked(listHosts).mockResolvedValue({ ...response, hosts: [{ ...host, other_jobs: jobs, other_jobs_total: 7 }, { ...archived, other_jobs: jobs.slice(0, 1), other_jobs_total: 1 }] })
    await renderPage('/hosts?protocol=tcp')
    const [active, retired] = Array.from(container.querySelectorAll('.host-other-jobs'))
    expect(active.textContent).toContain('Also covered by 7 other jobs')
    expect(active.textContent).toContain('UDP 1 open and 2 open|filtered')
    expect(active.textContent).toContain('TCP 0 open · UDP 1 open')
    expect(active.textContent).toContain('and 5 more')
    expect(retired.textContent).toContain('Also covered by 1 other job')
    expect(retired.textContent).not.toContain('more')
    const links = Array.from(active.querySelectorAll('a'))
    expect(links.map(link => link.getAttribute('href'))).toEqual(['/scans/scan%2Fudp/hosts/198.51.100.10', '/scans/scan-both/hosts/198.51.100.10'])
    expect(links[0].textContent).toBe('udp weekly result for 198.51.100.10')
    // A link must not sit inside the row, which is a link itself.
    expect(container.querySelector('a a')).toBeNull()
  })

  it('shows nothing below the row of an address that one job covers', async () => {
    await renderPage()
    expect(container.querySelectorAll('.host-row')).toHaveLength(2)
    expect(container.querySelector('.host-other-jobs')).toBeNull()
  })

  it('focuses the reloaded panel heading after Go to first page', async () => {
    let releaseFirstPage!: () => void
    const firstPage = new Promise<GlobalHostsResponse>(resolve => { releaseFirstPage = () => resolve(response) })
    vi.mocked(listHosts).mockImplementation(async filters => filters?.offset === 500
      ? { hosts: [], pagination: { limit: 50, offset: 500, total: 30, has_more: false, next_offset: null } }
      : firstPage)
    await renderPage('/hosts?offset=500')

    const goToFirstPage = button('Go to first page')!
    goToFirstPage.focus()
    await act(async () => fireEvent.click(goToFirstPage))
    // The loading state replaces the panel, so its heading cannot hold focus yet.
    await vi.waitFor(() => expect(container.textContent).toContain('Loading hosts…'), { timeout: 1000 })
    expect(panelHeading()).toBeNull()

    await act(async () => releaseFirstPage())
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.10'), { timeout: 1000 })
    await vi.waitFor(() => expect(document.activeElement).toBe(panelHeading()), { timeout: 1000 })
    expect(panelHeading()?.tabIndex).toBe(-1)
  })

  it('moves focus to the search input when a reload cannot show the panel', async () => {
    vi.mocked(listHosts).mockImplementation(async filters => {
      if (filters?.protocol) return emptyResponse
      throw new Error('offline')
    })
    await renderPage('/hosts?protocol=tcp')
    await vi.waitFor(() => expect(button('Reset filters')).toBeTruthy(), { timeout: 1000 })

    button('Reset filters')!.focus()
    await act(async () => fireEvent.click(button('Reset filters')!))
    await vi.waitFor(() => expect(container.textContent).toContain('Could not load scanned hosts.'), { timeout: 1000 })
    await vi.waitFor(() => expect(document.activeElement).toBe(container.querySelector('input[type="search"]')), { timeout: 1000 })
  })

  it('leaves focus where the user moved it while the list reloads', async () => {
    let releaseFirstPage!: () => void
    const firstPage = new Promise<GlobalHostsResponse>(resolve => { releaseFirstPage = () => resolve(response) })
    vi.mocked(listHosts).mockImplementation(async filters => filters?.offset === 500
      ? { hosts: [], pagination: { limit: 50, offset: 500, total: 30, has_more: false, next_offset: null } }
      : firstPage)
    await renderPage('/hosts?offset=500')

    button('Go to first page')!.focus()
    await act(async () => fireEvent.click(button('Go to first page')!))
    await vi.waitFor(() => expect(container.textContent).toContain('Loading hosts…'), { timeout: 1000 })
    const protocol = container.querySelector('select') as HTMLSelectElement
    protocol.focus()

    await act(async () => releaseFirstPage())
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.10'), { timeout: 1000 })
    expect(document.activeElement).toBe(protocol)
  })

  it('marks an address that EdgeWatch has no network route to', async () => {
    vi.mocked(listHosts).mockResolvedValue({ ...response, hosts: [response.hosts[0], { ...response.hosts[0], address: '2001:db8::10', open_ports: 0, has_open_ports: false, status_reason: 'no-local-route' }] })
    await renderPage()
    await vi.waitFor(() => expect(container.textContent).toContain('2001:db8::10'), { timeout: 1000 })
    expect(Array.from(container.querySelectorAll('.host-row'), row => row.textContent?.includes('No network route'))).toEqual([false, true])
  })

  it('renders active and archived hosts with searchable filter controls', async () => {
    await renderPage()
    expect(container.textContent).toContain('Active jobs')
    expect(container.textContent).toContain('Archived jobs')
    expect(container.textContent).toContain('198.51.100.10')
    expect(container.textContent).toContain('IPv6')
    expect(container.textContent).toContain('Non-public')
    expect(container.textContent).toContain('Legacy detail')
    expect(container.querySelector('a[href="/scans/scan-1/hosts/198.51.100.10"]')).toBeTruthy()
    expect(container.querySelector('a[href="/scans/scan-2/hosts/fd00%3A%3A1"]')).toBeTruthy()

    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    vi.mocked(listHosts).mockClear()
    await act(async () => {
      setInputValue(search, 'r')
      setInputValue(search, 'ro')
      setInputValue(search, 'router')
    })
    // Commit the input update before waiting so its debounce timer runs inside a separate act.
    await act(async () => {
      await new Promise(resolve => setTimeout(resolve, 300))
    })
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'router', offset: 0 })), { timeout: 1000 })
    expect(listHosts).toHaveBeenCalledTimes(1)
    const selects = Array.from(container.querySelectorAll('select')) as HTMLSelectElement[]
    fireEvent.change(selects[0], { target: { value: 'udp' } })
    fireEvent.change(selects[1], { target: { value: 'true' } })
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'router', protocol: 'udp', has_open_ports: true, offset: 0 })), { timeout: 1000 })

    await vi.waitFor(() => expect(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Next')).toBeTruthy(), { timeout: 1000 })
    const next = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Next') as HTMLButtonElement
    fireEvent.click(next)
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ offset: 1 })), { timeout: 1000 })
  })

  it('recovers an empty page with remaining hosts', async () => {
    const stalePage: GlobalHostsResponse = {
      hosts: [],
      pagination: { limit: 50, offset: 500, total: 30, has_more: false, next_offset: null },
    }
    vi.mocked(listHosts).mockImplementation(async filters => filters?.offset === 500 ? stalePage : response)
    await renderPage('/hosts?offset=500')

    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ offset: 500 }))
    expect(container).toHaveTextContent('No hosts on this page.')
    expect(container).not.toHaveTextContent('No completed scans have produced effective hosts yet.')
    const goToFirstPage = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Go to first page') as HTMLButtonElement
    expect(goToFirstPage).toBeTruthy()
    fireEvent.click(goToFirstPage)
    await vi.waitFor(() => expect(listHosts).toHaveBeenLastCalledWith(expect.objectContaining({ offset: 0 })), { timeout: 1000 })
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.10'), { timeout: 1000 })

  })

  it('never requests a restored offset above the server maximum', async () => {
    await renderPage('/hosts?offset=20000000')
    expect(listHosts).toHaveBeenCalledTimes(1)
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ offset: 0 }))
  })

  it('keeps search, filters, and page in the URL when returning from a host', async () => {
    const returnTo = '/hosts?q=router&protocol=tcp&has_open_ports=true&offset=50'
    vi.mocked(listHosts).mockResolvedValue({
      ...response,
      pagination: { limit: 50, offset: 50, total: 100, has_more: false, next_offset: null },
    })
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[returnTo]}>
        <Routes>
          <Route path="/hosts" element={<Hosts />} />
          <Route path="/scans/:scanId/hosts/:address" element={<p>Host detail</p>} />
        </Routes>
        <NavigationProbe />
      </MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(container.textContent).toContain('Scanned hosts'), { timeout: 1000 })
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'router', protocol: 'tcp', has_open_ports: true, offset: 50 }))
    expect((container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement).value).toBe('router')
    expect((container.querySelectorAll('select')[0] as HTMLSelectElement).value).toBe('tcp')
    expect((container.querySelectorAll('select')[1] as HTMLSelectElement).value).toBe('true')
    expect(container.textContent).toContain('51–100 of 100')

    const hostLink = container.querySelector('a[href="/scans/scan-1/hosts/198.51.100.10"]') as HTMLAnchorElement
    fireEvent.click(hostLink)
    await vi.waitFor(() => expect(container.querySelector('[data-testid="current-location"]')?.textContent).toBe('/scans/scan-1/hosts/198.51.100.10'), { timeout: 1000 })
    expect(container.querySelector('[data-testid="return-to"]')?.textContent).toBe(returnTo)

    fireEvent.click(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Browser Back')!)
    await vi.waitFor(() => expect(container.querySelector('[data-testid="current-location"]')?.textContent).toBe(returnTo), { timeout: 1000 })
    expect((container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement).value).toBe('router')
    expect((container.querySelectorAll('select')[0] as HTMLSelectElement).value).toBe('tcp')
    expect((container.querySelectorAll('select')[1] as HTMLSelectElement).value).toBe('true')
    expect(container.textContent).toContain('51–100 of 100')
  })

  it('syncs search from browser Back and Forward URL changes', async () => {
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={['/hosts?q=router', '/hosts?q=database']}>
        <Routes><Route path="/hosts" element={<Hosts />} /></Routes>
        <NavigationProbe />
      </MemoryRouter></QueryClientProvider>)
    })
    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    await vi.waitFor(() => expect(search.value).toBe('database'))

    fireEvent.click(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Browser Back')!)
    await vi.waitFor(() => expect(search.value).toBe('router'))
    fireEvent.click(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Browser Forward')!)
    await vi.waitFor(() => expect(search.value).toBe('database'))
  })

  it('replaces search edits without adding a browser history entry per character', async () => {
    const previous = '/hosts?q=previous&protocol=udp&has_open_ports=false&offset=50'
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={[previous, '/hosts?protocol=tcp&has_open_ports=true&offset=50']}>
        <Routes><Route path="/hosts" element={<Hosts />} /></Routes>
        <NavigationProbe />
      </MemoryRouter></QueryClientProvider>)
    })
    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    await vi.waitFor(() => expect(search.value).toBe(''))

    for (const character of 'router') act(() => setInputValue(search, `${search.value}${character}`))
    await vi.waitFor(() => {
      const location = new URL(container.querySelector('[data-testid="current-location"]')?.textContent ?? '', 'http://localhost')
      expect(location.pathname).toBe('/hosts')
      expect(location.searchParams.get('q')).toBe('router')
      expect(location.searchParams.get('protocol')).toBe('tcp')
      expect(location.searchParams.get('has_open_ports')).toBe('true')
      expect(location.searchParams.has('offset')).toBe(false)
    })
    expect((container.querySelectorAll('select')[0] as HTMLSelectElement).value).toBe('tcp')
    expect((container.querySelectorAll('select')[1] as HTMLSelectElement).value).toBe('true')

    fireEvent.click(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Browser Back')!)
    await vi.waitFor(() => expect(container.querySelector('[data-testid="current-location"]')?.textContent).toBe(previous))
    expect(search.value).toBe('previous')
    expect((container.querySelectorAll('select')[0] as HTMLSelectElement).value).toBe('udp')
    expect((container.querySelectorAll('select')[1] as HTMLSelectElement).value).toBe('false')
    fireEvent.click(Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Browser Forward')!)
    await vi.waitFor(() => expect(new URL(container.querySelector('[data-testid="current-location"]')?.textContent ?? '', 'http://localhost').searchParams.get('q')).toBe('router'))
    expect(search.value).toBe('router')
  })

  it('shows the loading state, not a false empty result, while a newly valid search settles', async () => {
    await renderPage()
    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    setInputValue(search, '19')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    setInputValue(search, '198')
    // The debounced query has not started yet: nothing may claim "No hosts match".
    expect(container.querySelector('.host-empty-results')).toBeNull()
    expect(container.querySelector('.loading')).not.toBeNull()
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(container.querySelector('.loading')).toBeNull(), { timeout: 1000 })
    expect(listHosts).toHaveBeenLastCalledWith(expect.objectContaining({ q: '198' }))
  })

  it('asks for three characters and does not submit short or oversized searches', async () => {
    await renderPage()
    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    vi.mocked(listHosts).mockClear()

    setInputValue(search, '1')
    expect(container.querySelector('[role="status"]')?.textContent).toContain('at least 3 characters')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    setInputValue(search, '12')
    expect(container.querySelector('[role="status"]')?.textContent).toContain('at least 3 characters')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    expect(listHosts).not.toHaveBeenCalled()

    setInputValue(search, 'x'.repeat(257))
    expect(container.querySelector('[role="status"]')?.textContent).toContain('limited to 256 characters')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    expect(listHosts).not.toHaveBeenCalled()

    setInputValue(search, '198')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: '198', offset: 0 })), { timeout: 1000 })
    expect(listHosts).toHaveBeenCalledTimes(1)
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: '198', offset: 0 }))
  })

  it('distinguishes an empty inventory from no hosts matching active filters', async () => {
    vi.mocked(listHosts).mockResolvedValue(emptyResponse)
    await renderPage()
    expect(hostEmptyState()).toHaveTextContent('No completed scans have produced effective hosts yet.')

    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    setInputValue(search, 'missing')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'missing', offset: 0 })), { timeout: 1000 })
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'missing', offset: 0 }))
    await vi.waitFor(() => expect(container.textContent).toContain('No hosts match “missing”.'), { timeout: 1000 })
    expect(hostEmptyState()).toHaveTextContent('No hosts match “missing”.')
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'missing', offset: 0 }))
    expect(Array.from(container.querySelectorAll('button')).some(button => button.textContent === 'Clear search')).toBe(true)

    const clearSearch = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Clear search') as HTMLButtonElement
    clearSearch.focus()
    fireEvent.click(clearSearch)
    // The search input stays mounted while the cleared search reloads.
    expect(document.activeElement).toBe(search)
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    expect(search.value).toBe('')
    await vi.waitFor(() => expect(hostEmptyState()).toHaveTextContent('No completed scans have produced effective hosts yet.'), { timeout: 1000 })
    expect(document.activeElement).toBe(search)
    const selects = Array.from(container.querySelectorAll('select')) as HTMLSelectElement[]
    fireEvent.change(selects[0]!, { target: { value: 'tcp' } })
    await vi.waitFor(() => expect(hostEmptyState()).toHaveTextContent('No hosts match TCP.'), { timeout: 1000 })
    expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ protocol: 'tcp', offset: 0 }))

    fireEvent.change(selects[1]!, { target: { value: 'false' } })
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ protocol: 'tcp', has_open_ports: false, offset: 0 })), { timeout: 1000 })
    await vi.waitFor(() => expect(hostEmptyState()).toHaveTextContent('No hosts match TCP and hosts with no positive ports.'), { timeout: 1000 })
    expect(Array.from(container.querySelectorAll('button')).some(button => button.textContent === 'Reset filters')).toBe(true)
    const resetFilters = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Reset filters') as HTMLButtonElement
    resetFilters.focus()
    fireEvent.click(resetFilters)
    expect(selects[0]?.value).toBe('')
    expect(selects[1]?.value).toBe('')
    await vi.waitFor(() => expect(hostEmptyState()).toHaveTextContent('No completed scans have produced effective hosts yet.'), { timeout: 1000 })
    await vi.waitFor(() => expect(document.activeElement).toBe(panelHeading()), { timeout: 1000 })
  })

  it('shows an actionable error when the host index cannot be queried', async () => {
    vi.mocked(listHosts).mockRejectedValueOnce(new Error('offline'))
    vi.mocked(listHosts).mockResolvedValueOnce(response)
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter><Hosts /></MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(container.querySelector('[role="alert"]')).toBeTruthy(), { timeout: 1000 })
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Could not load scanned hosts.')
    const retry = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Retry') as HTMLButtonElement
    await act(async () => retry.click())
    await vi.waitFor(() => expect(container.textContent).toContain('IPv6'), { timeout: 1000 })
  })

  it('keeps newer search results when an aborted request resolves late', async () => {
    const requests: Array<{ filters: NonNullable<Parameters<typeof listHosts>[0]>; resolve: (value: GlobalHostsResponse) => void }> = []
    vi.mocked(listHosts).mockImplementation((filters = {}) => new Promise(resolve => {
      requests.push({ filters, resolve })
    }))

    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter><Hosts /></MemoryRouter></QueryClientProvider>)
    })
    await vi.waitFor(() => expect(requests).toHaveLength(1), { timeout: 1000 })
    await act(async () => {
      requests[0].resolve(response)
      await Promise.resolve()
    })
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.10'), { timeout: 1000 })

    const search = container.querySelector('input[placeholder*="Search IP"]') as HTMLInputElement
    await act(async () => {
      setInputValue(search, 'old')
    })
    await act(async () => {
      await new Promise(resolve => setTimeout(resolve, 300))
    })
    await vi.waitFor(() => expect(requests).toHaveLength(2), { timeout: 1000 })
    await act(async () => {
      setInputValue(search, 'new')
    })
    await act(async () => {
      await new Promise(resolve => setTimeout(resolve, 300))
    })
    await vi.waitFor(() => expect(requests).toHaveLength(3), { timeout: 1000 })

    const oldResponse = { ...response, hosts: [{ ...response.hosts[0], address: '198.51.100.20' }] }
    const newResponse = { ...response, hosts: [{ ...response.hosts[0], address: '198.51.100.30' }] }
    await act(async () => {
      requests[2].resolve(newResponse)
      await Promise.resolve()
    })
    await vi.waitFor(() => expect(container.textContent).toContain('198.51.100.30'), { timeout: 1000 })
    await act(async () => {
      requests[1]!.resolve(oldResponse)
      await Promise.resolve()
    })
    expect(requests[1]!.filters.signal?.aborted).toBe(true)
    expect(container.textContent).toContain('198.51.100.30')
    expect(container.textContent).not.toContain('198.51.100.20')
  })
})
