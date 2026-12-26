/** @vitest-environment jsdom */

import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Link, MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { APIError, getPublicDashboard, getPublicDashboardConfig, listHosts, listJobs, savePublicDashboardConfig } from '../api'
import type { PublicDashboard, PublicDashboardConfig } from '../api'
import type { GlobalHostsResponse } from '../types'
import { limitUnicode, PublicDashboard as PublicDashboardView, PublicDashboardAdmin } from './PublicDashboard'

vi.mock('../api', () => ({
  APIError: class APIError extends Error {
    code?: string
    constructor(message: string, code?: string) {
      super(message)
      this.name = 'APIError'
      this.code = code
    }
  },
  getPublicDashboard: vi.fn(),
  getPublicDashboardConfig: vi.fn(),
  listHosts: vi.fn(),
  listJobs: vi.fn(),
  savePublicDashboardConfig: vi.fn(),
}))

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const dashboard: PublicDashboard = {
  title: 'Edge status',
  introduction: 'Monitored services',
  updated_at: '2026-09-12T08:00:00Z',
  hosts: [
    {
      job: 'production',
      address: '198.51.100.10',
      address_family: 'IPv4',
      public: true,
      private: false,
      last_successful_scan: '2026-09-12T07:00:00Z',
      open_ports: [{ protocol: 'tcp', port: 443, service: 'https' }],
      open_filtered_ports: [{ protocol: 'udp', port: 53 }],
      rdap: { status: 'success', network_name: 'Example network', country: 'ZZ' },
    },
    { job: 'internal', address: '192.0.2.20', address_family: 'IPv4', public: false, private: true, open_ports: [], open_filtered_ports: [] },
  ],
}

const publicConfig: PublicDashboardConfig = {
  enabled: false,
  title: 'EdgeWatch public status',
  introduction: '',
  updated_at: '2026-09-12T08:00:00Z',
  hosts: [],
}

const pickerResponse: GlobalHostsResponse = {
  hosts: [
    { address: '198.51.100.10', job_id: 'job-1', job: 'production', scan_id: 'scan-1', scanned_at: '2026-09-12T07:00:00Z', data_quality: 'detailed', open_ports: 1, open_filtered_ports: 0, has_open_ports: true, archived: false },
    { address: '198.51.100.11', job_id: 'job-2', job: 'retired', scan_id: 'scan-2', scanned_at: '2026-09-11T07:00:00Z', data_quality: 'detailed', open_ports: 0, open_filtered_ports: 0, has_open_ports: false, archived: true },
    { address: '198.51.100.13', job_id: 'job-3', job: 'older retired', scan_id: 'scan-4', scanned_at: '2026-09-09T07:00:00Z', data_quality: 'detailed', open_ports: 0, open_filtered_ports: 0, has_open_ports: false, archived: true },
    { address: '198.51.100.12', job_id: '', job: 'legacy', scan_id: 'scan-3', scanned_at: '2026-09-10T07:00:00Z', data_quality: 'legacy', open_ports: 0, open_filtered_ports: 0, has_open_ports: false },
  ],
  pagination: { limit: 100, offset: 0, total: 4, has_more: false, next_offset: null },
}

const jobList = {
  jobs: [
    { id: 'job-1', archived: false, job: { name: 'production' } },
    { id: 'job-2', archived: true, job: { name: 'retired' } },
    { id: 'job-3', archived: true, job: { name: 'older retired' } },
    { id: 'job-4', archived: false, job: { name: 'earlier scan' } },
  ],
} as Awaited<ReturnType<typeof listJobs>>

describe('public dashboard pages', () => {
  let root: Root
  let container: HTMLDivElement
  let queryClient: QueryClient

  beforeEach(() => {
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    vi.mocked(getPublicDashboard).mockResolvedValue(dashboard)
    vi.mocked(getPublicDashboardConfig).mockResolvedValue(publicConfig)
    vi.mocked(listHosts).mockResolvedValue(pickerResponse)
    vi.mocked(listJobs).mockResolvedValue(jobList)
    vi.mocked(savePublicDashboardConfig).mockResolvedValue({ ...publicConfig, enabled: true })
  })

  afterEach(() => {
    act(() => root.unmount())
    queryClient.clear()
    container.remove()
    vi.clearAllMocks()
  })

  async function renderPage(element: React.ReactNode) {
    await act(async () => {
      root.render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={['/public-dashboard']}>{element}</MemoryRouter></QueryClientProvider>)
    })
    // TanStack Query schedules its observer notification after the fetch
    // promise resolves; wait outside the initial render act for that update.
    await vi.waitFor(() => expect(container.textContent).not.toContain('Loading public'), { timeout: 1000 })
  }

  it('renders public host summaries, services, registration data, and private badges', async () => {
    await renderPage(<PublicDashboardView />)
    expect(container.querySelector('a[href="/source"]')).toBeNull()
    expect(container.querySelector('h1')?.textContent).toBe('Edge status')
    expect(container.textContent).toContain('Monitored services')
    expect(container.textContent).toContain('198.51.100.10')
    expect(container.textContent).toContain('443/tcp')
    expect(container.textContent).toContain('https')
    expect(container.textContent).toContain('Example network')
    expect(container.textContent).toContain('Private IP')
    expect(container.textContent).toContain('No confirmed open ports')
  })

  it('loads the page of the business unit named by the slug, and the default page without one', async () => {
    await renderPage(<PublicDashboardView slug="other" />)
    expect(getPublicDashboard).toHaveBeenCalledWith('other')
    expect(container.querySelector('h1')?.textContent).toBe('Edge status')
    act(() => root.unmount())
    root = createRoot(container)
    vi.mocked(getPublicDashboard).mockClear()
    await renderPage(<PublicDashboardView />)
    expect(getPublicDashboard).toHaveBeenCalledWith(undefined)
  })

  it('shows the same message for any page that is not published', async () => {
    vi.mocked(getPublicDashboard).mockRejectedValue(new APIError('public status is not enabled', 'public_disabled'))
    await renderPage(<PublicDashboardView slug="nobody" />)
    expect(container.querySelector('h1')?.textContent).toBe('Public status unavailable')
    expect(container.querySelector('a[href="/source"]')).toBeNull()
    expect(container.textContent).toContain('This status page is not enabled by the administrator.')
  })

  it('shows a safe message for rate-limited public status requests', async () => {
    vi.mocked(getPublicDashboard).mockRejectedValue(new APIError('try later', 'rate_limited'))
    await renderPage(<PublicDashboardView />)
    expect(container.querySelector('h1')?.textContent).toBe('Public status unavailable')
    expect(container.textContent).toContain('temporarily rate limited')
    expect(container.querySelector('a[href="/login"]')).toBeTruthy()
  })

  it('retries public-status configuration and host-list read failures', async () => {
    vi.mocked(getPublicDashboardConfig).mockRejectedValueOnce(new Error('configuration unavailable'))
    await renderPage(<PublicDashboardAdmin />)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Could not load the public-status configuration')
    vi.mocked(getPublicDashboardConfig).mockResolvedValueOnce(publicConfig)
    await act(async () => (container.querySelector('[role="alert"] button') as HTMLButtonElement).click())
    await vi.waitFor(() => expect(container.textContent).toContain('Published hosts'), { timeout: 1000 })

    act(() => {
      const input = container.querySelector('input:not([type="checkbox"])') as HTMLInputElement
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(input, 'EdgeWatch status')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect((container.querySelector('input:not([type="checkbox"])') as HTMLInputElement).value).toBe('EdgeWatch status')

    act(() => root.unmount())
    root = createRoot(container)
    queryClient.clear()
    vi.mocked(getPublicDashboardConfig).mockResolvedValue(publicConfig)
    vi.mocked(listHosts).mockRejectedValueOnce(new Error('host list unavailable'))
    vi.mocked(listHosts).mockResolvedValueOnce(pickerResponse)
    await renderPage(<PublicDashboardAdmin />)
    await vi.waitFor(() => expect(container.querySelector('[role="alert"]')?.textContent).toContain('Could not load scanned hosts.'), { timeout: 1000 })
    await act(async () => (container.querySelector('[role="alert"] button') as HTMLButtonElement).click())
    await vi.waitFor(() => expect(container.textContent).toContain('production'), { timeout: 1000 })
  })

  it('limits public text by Unicode code points rather than UTF-16 units', () => {
    const emoji = '🙂'.repeat(120)
    expect(Array.from(limitUnicode(`${emoji}x`, 120))).toHaveLength(120)
    expect(limitUnicode(`${emoji}x`, 120)).toBe(emoji)
    expect(limitUnicode('é'.repeat(121), 120)).toBe('é'.repeat(120))
  })

  it('keeps a typed or pasted introduction on one line so the API accepts it', async () => {
    await renderPage(<PublicDashboardAdmin />)
    const introduction = container.querySelector('textarea') as HTMLTextAreaElement
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set
      setter?.call(introduction, 'Line one\nLine two\r\n\r\nLine three')
      introduction.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(introduction.value).toBe('Line one Line two Line three')
    expect(container.textContent).toContain('Line breaks are not allowed')
    const saveButton = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      saveButton.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenCalledWith(expect.objectContaining({ introduction: 'Line one Line two Line three' }))
    expect(vi.mocked(savePublicDashboardConfig).mock.calls[0][0].introduction).not.toMatch(/[\r\n]/)
    expect(container.textContent).toContain('Public view saved.')
  })

  it('asks before unsaved settings are lost, but not after the changes were undone', async () => {
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({ ...publicConfig, hosts: [{ job_id: 'job-1', address: '198.51.100.10' }, { job_id: 'job-4', address: '198.51.100.40' }] })
    await renderPage(<><PublicDashboardAdmin /><Link to="/jobs">Leave</Link></>)
    await vi.waitFor(() => expect(container.querySelector('input[id^="public-host-job-1-"]')).not.toBeNull(), { timeout: 1000 })
    const leave = async () => { await act(async () => Array.from(container.querySelectorAll('a')).find(link => link.textContent === 'Leave')!.click()) }
    const dialog = () => document.querySelector('[role="dialog"]')
    const dialogButton = (label: string) => Array.from(dialog()!.querySelectorAll('button')).find(button => button.textContent === label)!
    const title = container.querySelector('input:not([type="checkbox"])') as HTMLInputElement
    const type = (value: string) => act(() => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(title, value)
      title.dispatchEvent(new Event('input', { bubbles: true }))
    })

    type('Changed title')
    await leave()
    expect(dialog()?.textContent).toContain('Your changes to the public status page are not saved.')
    await act(async () => dialogButton('Cancel').click())
    expect(dialog()).toBeNull()
    expect(title.value).toBe('Changed title')

    // Undo the title, and select a host again after removing it: the order of
    // the hosts is another one, but the settings are the saved ones.
    type(publicConfig.title)
    const host = container.querySelector('input[id^="public-host-job-1-"]') as HTMLInputElement
    act(() => host.click())
    await leave()
    expect(dialog()).not.toBeNull()
    await act(async () => dialogButton('Cancel').click())
    act(() => host.click())
    await leave()
    expect(dialog()).toBeNull()
  })

  it('shows the field-specific reason when the API rejects the text', async () => {
    vi.mocked(savePublicDashboardConfig).mockRejectedValueOnce(new APIError('the introduction cannot contain line breaks', 'validation_failed'))
    await renderPage(<PublicDashboardAdmin />)
    const saveButton = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      saveButton.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    await vi.waitFor(() => expect(container.querySelector('[role="alert"]')?.textContent).toContain('the introduction cannot contain line breaks'), { timeout: 1000 })
    vi.mocked(savePublicDashboardConfig).mockResolvedValueOnce({ ...publicConfig, enabled: true })
    await act(async () => (container.querySelector('[role="alert"] button') as HTMLButtonElement).click())
    await vi.waitFor(() => expect(container.textContent).toContain('Public view saved.'), { timeout: 1000 })
  })

  it('separates archived and legacy hosts and saves checkbox changes', async () => {
    vi.mocked(getPublicDashboardConfig).mockResolvedValueOnce({
      ...publicConfig,
      hosts: [
        { job_id: 'job-2', address: '198.51.100.11' },
        { job_id: '', address: '198.51.100.12' },
      ],
    })
    await renderPage(<PublicDashboardAdmin />)
    expect(container.textContent).toContain('Active jobs')
    expect(container.textContent).toContain('Archived jobs')
    expect(container.textContent).toContain('recreate this host in a web-managed job')
    const checkboxes = Array.from(container.querySelectorAll('input[type="checkbox"][id^="public-host-"]')) as HTMLInputElement[]
    expect(checkboxes).toHaveLength(4)
    const checkbox = (address: string) => checkboxes.find(input => input.id.includes(address))!
    expect(checkbox('198.51.100.10').disabled).toBe(false)
    expect(checkbox('198.51.100.11').disabled).toBe(false)
    expect(checkbox('198.51.100.11').checked).toBe(true)
    expect(checkbox('198.51.100.13').disabled).toBe(true)
    expect(checkbox('198.51.100.13').checked).toBe(false)
    expect(checkbox('198.51.100.12').disabled).toBe(true)
    expect(checkbox('198.51.100.12').checked).toBe(true)

    act(() => checkbox('198.51.100.10').click())
    const enabled = checkbox('198.51.100.10')
    expect(enabled.checked).toBe(true)
    const saveButton = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      saveButton.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenCalledWith(expect.objectContaining({
      hosts: [
        { job_id: 'job-2', address: '198.51.100.11' },
        { job_id: '', address: '198.51.100.12' },
        { job_id: 'job-1', address: '198.51.100.10' },
      ],
      updated_at: publicConfig.updated_at,
    }))
    expect(container.textContent).toContain('Public view saved.')
  })

  const selectedList = () => container.querySelector('.public-selected-hosts') as HTMLDetailsElement
  const removeButton = (name: string) => Array.from(selectedList().querySelectorAll('button')).find(button => button.getAttribute('aria-label') === name) as HTMLButtonElement
  async function savePublicView() {
    const saveButton = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      saveButton.click()
      await Promise.resolve()
      await Promise.resolve()
    })
  }

  it('lists a selection that the inventory shows for another job and removes it', async () => {
    // Both jobs scan the address; the inventory shows only the latest one.
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({
      ...publicConfig,
      hosts: [
        { job_id: 'job-4', address: '198.51.100.10' },
        { job_id: 'job-2', address: '198.51.100.11' },
        { job_id: 'job-gone', address: '198.51.100.99' },
      ],
    })
    await renderPage(<PublicDashboardAdmin />)
    await vi.waitFor(() => expect(removeButton('Remove 198.51.100.10 of earlier scan')).toBeTruthy(), { timeout: 1000 })
    expect(selectedList().open).toBe(true)
    expect(selectedList().querySelector('summary')?.textContent).toBe('Selected for publication (3)')
    const rows = Array.from(selectedList().querySelectorAll('li'))
    expect(rows.map(row => row.textContent?.includes('Archived'))).toEqual([false, true, false])
    // A job that the list does not hold is named by its ID.
    expect(rows[2].textContent).toContain('job job-gone')

    const inventoryRow = await vi.waitFor(() => {
      const input = document.getElementById('public-host-job-1-198.51.100.10-0') as HTMLInputElement
      expect(input).toBeTruthy()
      return input
    }, { timeout: 1000 })
    expect(inventoryRow.checked).toBe(false)
    expect(inventoryRow.closest('label')?.textContent).toContain('already selected for earlier scan')
    expect(document.getElementById('public-host-job-2-198.51.100.11-0')?.closest('label')?.textContent).not.toContain('already selected')

    // The focus continues on the row that takes the removed one's place.
    act(() => removeButton('Remove 198.51.100.10 of earlier scan').click())
    expect(removeButton('Remove 198.51.100.11 of retired')).toHaveFocus()
    expect(inventoryRow.closest('label')?.textContent).not.toContain('already selected')
    act(() => removeButton('Remove 198.51.100.99 of job job-gone').click())
    expect(removeButton('Remove 198.51.100.11 of retired')).toHaveFocus()
    await savePublicView()
    expect(savePublicDashboardConfig).toHaveBeenCalledWith(expect.objectContaining({ hosts: [{ job_id: 'job-2', address: '198.51.100.11' }] }))
  })

  it('moves the focus to the summary after the last selection is removed', async () => {
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({ ...publicConfig, hosts: [{ job_id: 'job-1', address: '198.51.100.10' }] })
    await renderPage(<PublicDashboardAdmin />)
    await vi.waitFor(() => expect(removeButton('Remove 198.51.100.10 of production')).toBeTruthy(), { timeout: 1000 })
    act(() => removeButton('Remove 198.51.100.10 of production').click())
    expect(selectedList().querySelector('summary')).toHaveFocus()
    expect(selectedList().textContent).toContain('No hosts are selected.')
  })

  it('starts with a long list of selections folded', async () => {
    const hosts = Array.from({ length: 21 }, (_, index) => ({ job_id: 'job-1', address: `192.0.2.${index + 1}` }))
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({ ...publicConfig, hosts })
    await renderPage(<PublicDashboardAdmin />)
    expect(selectedList().open).toBe(false)
    expect(selectedList().querySelector('summary')?.textContent).toBe('Selected for publication (21)')
    expect(selectedList().querySelectorAll('li')).toHaveLength(21)
  })

  it('names a selected job by its ID while the job list is unavailable', async () => {
    vi.mocked(listJobs).mockRejectedValue(new Error('jobs unavailable'))
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({ ...publicConfig, hosts: [{ job_id: 'job-1', address: '198.51.100.10' }] })
    await renderPage(<PublicDashboardAdmin />)
    act(() => removeButton('Remove 198.51.100.10 of job job-1').click())
    await savePublicView()
    expect(savePublicDashboardConfig).toHaveBeenCalledWith(expect.objectContaining({ hosts: [] }))
  })

  it('searches by address and job, resets pagination, and keeps off-page draft selections', async () => {
    const selected = pickerResponse.hosts[0]
    const laterHost = { ...selected, address: '198.51.100.99', job_id: 'job-later', job: 'later-job' }
    const firstPage: GlobalHostsResponse = {
      hosts: [selected],
      pagination: { limit: 100, offset: 0, total: 221, has_more: true, next_offset: 100 },
    }
    const secondPage: GlobalHostsResponse = {
      hosts: [laterHost],
      pagination: { limit: 100, offset: 100, total: 221, has_more: true, next_offset: 200 },
    }
    const matchPage: GlobalHostsResponse = {
      hosts: [laterHost],
      pagination: { limit: 100, offset: 0, total: 1, has_more: false, next_offset: null },
    }
    vi.mocked(listHosts).mockImplementation(async filters => {
      if (filters?.q) return matchPage
      return filters?.offset === 100 ? secondPage : firstPage
    })

    await renderPage(<PublicDashboardAdmin />)
    const search = container.querySelector('#public-host-search') as HTMLInputElement
    const hostCheckbox = (address: string) => Array.from(container.querySelectorAll('input[type="checkbox"][id^="public-host-"]')).find(input => (input as HTMLInputElement).id.includes(address)) as HTMLInputElement
    expect(search).toHaveAccessibleName('Search hosts by address, DNS name, target, job, service, product, or port')
    const countRegion = container.querySelector('.public-picker-count')
    expect(countRegion).toHaveAttribute('aria-atomic', 'true')
    expect(countRegion?.textContent).toContain('221 hosts in the inventory')
    expect(countRegion?.textContent).toContain('0 selected for publication')

    const firstHost = hostCheckbox('198.51.100.10')
    act(() => firstHost.click())
    expect(firstHost.checked).toBe(true)

    const next = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Next') as HTMLButtonElement
    expect(next).toBeTruthy()
    await act(async () => {
      next.click()
      await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ offset: 100 })), { timeout: 1000 })
    })
    expect(hostCheckbox('198.51.100.99')).toBeTruthy()

    const setSearch = (value: string) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      act(() => {
        setter?.call(search, value)
        search.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }))
      })
    }
    vi.mocked(listHosts).mockClear()
    setSearch('later-job')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(listHosts).toHaveBeenCalledWith(expect.objectContaining({ q: 'later-job', offset: 0 })), { timeout: 1000 })
    const searchedHost = await vi.waitFor(() => {
      const found = hostCheckbox('198.51.100.99')
      expect(found).toBeTruthy()
      return found
    }, { timeout: 1000 })
    expect(searchedHost.checked).toBe(false)
    expect(container.querySelector('.public-picker-count')).toBe(countRegion)
    expect(countRegion?.textContent).toContain('1 host matches “later-job”')
    expect(countRegion?.textContent).toContain('1 selected for publication')
    expect(savePublicDashboardConfig).not.toHaveBeenCalled()

    setSearch('198.51.100.99')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(listHosts).toHaveBeenLastCalledWith(expect.objectContaining({ q: '198.51.100.99', offset: 0 })), { timeout: 1000 })
    await vi.waitFor(() => expect(hostCheckbox('198.51.100.99').checked).toBe(false), { timeout: 1000 })

    const clear = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Clear search') as HTMLButtonElement
    clear.focus()
    act(() => clear.click())
    expect(search).toHaveFocus()
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(search.value).toBe(''), { timeout: 1000 })
    const retainedHost = hostCheckbox('198.51.100.10')
    expect(retainedHost.checked).toBe(true)
    expect(container.querySelector('.public-picker-count')).toBe(countRegion)
    expect(countRegion?.textContent).toContain('1 selected for publication')
    expect(savePublicDashboardConfig).not.toHaveBeenCalled()

    const save = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      save.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenCalledWith(expect.objectContaining({
      hosts: [{ job_id: 'job-1', address: '198.51.100.10' }],
    }))
  })

  it('shows a searchable no-results state and disables queries shorter than three characters', async () => {
    vi.mocked(listHosts).mockImplementation(async filters => filters?.q
      ? { hosts: [], pagination: { limit: 100, offset: 0, total: 0, has_more: false, next_offset: null } }
      : pickerResponse)
    await renderPage(<PublicDashboardAdmin />)
    const search = container.querySelector('#public-host-search') as HTMLInputElement
    const countRegion = container.querySelector('.public-picker-count')
    vi.mocked(listHosts).mockClear()

    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
    act(() => {
      setter?.call(search, 'ab')
      search.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }))
    })
    expect(countRegion).toHaveAttribute('aria-atomic', 'true')
    expect(container.querySelector('.public-picker-count')).toBe(countRegion)
    expect(countRegion?.textContent).toContain('at least 3 characters')
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    expect(listHosts).not.toHaveBeenCalled()

    act(() => {
      setter?.call(search, 'missing-job')
      search.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }))
    })
    await act(async () => new Promise(resolve => setTimeout(resolve, 300)))
    await vi.waitFor(() => expect(container.querySelector('.public-picker-empty')?.textContent).toContain('No hosts match “missing-job”.'), { timeout: 1000 })
    expect(container.querySelector('.public-picker-count')).toBe(countRegion)
    expect(countRegion?.textContent).toContain('0 hosts match “missing-job”')
    const clearNoMatches = Array.from(container.querySelectorAll('.public-picker-empty button')).find(button => button.textContent === 'Clear search') as HTMLButtonElement
    expect(clearNoMatches).toBeTruthy()
    clearNoMatches.focus()
    act(() => clearNoMatches.click())
    expect(search).toHaveFocus()
  })

  it('keeps the draft after a 409 and lets the administrator rebase it', async () => {
    await renderPage(<PublicDashboardAdmin />)
    const enabled = container.querySelector('#public-status-enabled') as HTMLInputElement
    act(() => enabled.click())
    expect(enabled.checked).toBe(true)

    // Another administrator withdrew the page and changed the introduction.
    const current: PublicDashboardConfig = { ...publicConfig, enabled: false, introduction: 'Changed elsewhere', updated_at: '2026-09-12T09:00:00Z' }
    vi.mocked(getPublicDashboardConfig).mockResolvedValue(current)
    vi.mocked(savePublicDashboardConfig).mockRejectedValueOnce(new APIError('public status was changed by another administrator; reload before saving', 'conflict'))
    const saveButton = () => Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement
    await act(async () => {
      saveButton().click()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: true, updated_at: publicConfig.updated_at }))
    await vi.waitFor(() => expect(container.textContent).toContain('Another administrator saved the public view while you were editing.'), { timeout: 1000 })
    expect((container.querySelector('textarea') as HTMLTextAreaElement).value).toBe(publicConfig.introduction)
    expect((container.querySelector('#public-status-enabled') as HTMLInputElement).checked).toBe(true)
    const keep = Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Keep my edits')) as HTMLButtonElement
    act(() => keep.click())

    vi.mocked(savePublicDashboardConfig).mockResolvedValueOnce({ ...current, enabled: true, introduction: publicConfig.introduction, updated_at: '2026-09-12T09:30:00Z' })
    await act(async () => {
      saveButton().click()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: true, introduction: publicConfig.introduction, updated_at: current.updated_at }))
    await vi.waitFor(() => expect(container.textContent).toContain('Public view saved.'), { timeout: 1000 })
  })
  it('keeps an edited draft when a background refetch brings another administrator\'s save', async () => {
    await renderPage(<PublicDashboardAdmin />)
    const host = () => document.getElementById('public-host-job-1-198.51.100.10-0') as HTMLInputElement
    await vi.waitFor(() => expect(host()).toBeTruthy(), { timeout: 1000 })
    act(() => host().click())
    expect(host().checked).toBe(true)

    // Another administrator saves a title; a focus or reconnect refetch arrives.
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({
      ...publicConfig,
      enabled: true,
      title: 'Changed elsewhere',
      hosts: [{ job_id: 'job-2', address: '198.51.100.11' }],
      updated_at: '2026-09-12T09:00:00Z',
    })
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ['public-dashboard-config'] })
    })
    await vi.waitFor(() => expect(container.textContent).toContain('Another administrator saved the public view while you were editing.'), { timeout: 1000 })
    expect(host().checked).toBe(true)
    expect((container.querySelector('input:not([type])') as HTMLInputElement).value).toBe(publicConfig.title)
    expect((container.querySelector('#public-status-enabled') as HTMLInputElement).checked).toBe(false)
    const reviewLatest = container.querySelector('.public-status-current-settings summary') as HTMLElement
    act(() => reviewLatest.click())
    expect(container.querySelector('.public-status-current-settings')?.textContent).toContain('Enabled')
    expect(container.querySelector('.public-status-current-settings')?.textContent).toContain('Changed elsewhere')
    expect(container.querySelector('.public-status-current-settings')?.textContent).toContain('198.51.100.11 · retired')

    // Saving the draft still carries the token it was loaded with, so the
    // server can refuse it instead of silently undoing the other save.
    vi.mocked(savePublicDashboardConfig).mockRejectedValueOnce(new APIError('public status was changed by another administrator; reload before saving', 'conflict'))
    await act(async () => {
      (Array.from(container.querySelectorAll('button')).find(button => button.textContent?.includes('Save public view')) as HTMLButtonElement).click()
      await Promise.resolve()
    })
    expect(savePublicDashboardConfig).toHaveBeenLastCalledWith(expect.objectContaining({ hosts: [{ job_id: 'job-1', address: '198.51.100.10' }], updated_at: publicConfig.updated_at }))
    await vi.waitFor(() => expect(container.textContent).toContain('Your save was refused because the settings changed.'), { timeout: 1000 })
    expect((container.querySelector('input:not([type])') as HTMLInputElement).value).toBe(publicConfig.title)
    expect(host().checked).toBe(true)
    const load = Array.from(container.querySelectorAll('button')).find(button => button.textContent === 'Load theirs') as HTMLButtonElement
    act(() => load.click())
    await vi.waitFor(() => expect((container.querySelector('input:not([type])') as HTMLInputElement).value).toBe('Changed elsewhere'), { timeout: 1000 })
    expect((container.querySelector('#public-status-enabled') as HTMLInputElement).checked).toBe(true)
    expect(host().checked).toBe(false)
    expect((document.getElementById('public-host-job-2-198.51.100.11-0') as HTMLInputElement).checked).toBe(true)
  })

  it('discards an edited draft on request and follows the server again', async () => {
    await renderPage(<PublicDashboardAdmin />)
    const enabled = container.querySelector('#public-status-enabled') as HTMLInputElement
    act(() => enabled.click())
    vi.mocked(getPublicDashboardConfig).mockResolvedValue({ ...publicConfig, introduction: 'Changed elsewhere', updated_at: '2026-09-12T09:00:00Z' })
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ['public-dashboard-config'] })
    })
    const discard = await vi.waitFor(() => {
      const button = Array.from(container.querySelectorAll('button')).find(item => item.textContent === 'Load theirs')
      expect(button).toBeTruthy()
      return button as HTMLButtonElement
    }, { timeout: 1000 })
    await act(async () => {
      discard.click()
      await Promise.resolve()
    })
    await vi.waitFor(() => expect((container.querySelector('textarea') as HTMLTextAreaElement).value).toBe('Changed elsewhere'), { timeout: 1000 })
    expect((container.querySelector('#public-status-enabled') as HTMLInputElement).checked).toBe(false)
    expect(container.textContent).not.toContain('Another administrator saved the public view while you were editing.')
  })
})
