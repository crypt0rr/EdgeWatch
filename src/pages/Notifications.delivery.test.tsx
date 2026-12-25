/** @vitest-environment jsdom */

import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { act } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { APIError, getSession, listNotificationDestinations, listPlatformNotifications, listTerminalDeliveries, redeliverTerminalDeliveries, testNotificationDestination, updateNotificationDestination } from '../api'
import { renderWithProviders, defaultUnitScope } from '../test/test-utils'
import { Notifications } from './Notifications'
import { PlatformNotifications } from './platform/PlatformNotifications'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, getSession: vi.fn(), listNotificationDestinations: vi.fn(), listPlatformNotifications: vi.fn(), listTerminalDeliveries: vi.fn(), redeliverTerminalDeliveries: vi.fn(), testNotificationDestination: vi.fn(), updateNotificationDestination: vi.fn() }
})

const destination = { id: 'destination-1', name: 'Mattermost', provider: 'mattermost', source: 'web', enabled: true, locked: false, read_only: false, revision: 4, terminal_failures: 2 }
const response = { destinations: [destination], status: { deployment: 0, managed: 1, active: 1, locked: 0, key_state: 'ready' }, update_routing: { configured: true, destinations: [] } }
const failed = [
  { id: 12, event_type: 'changes-detected', job: 'edge', event_at: '2026-10-01T08:30:00Z', terminal_at: '2026-10-04T12:00:00Z', attempts: 15, deferrals: 0, error_code: 'provider_timeout' },
  { id: 9, event_type: 'application-update-available', terminal_at: '2026-10-04T11:00:00Z', attempts: 1, deferrals: 8, error_code: 'destination_locked' },
]

describe('notification delivery outcomes', () => {
  beforeEach(() => {
    vi.mocked(getSession).mockResolvedValue({ role: 'administrator', user_id: 'admin', username: 'admin', permissions: ['notifications.manage'], csrf_token: '', totp_enabled: false, password_requirements: { minimum_length: 12 }, ...defaultUnitScope })
    vi.mocked(listNotificationDestinations).mockResolvedValue(response as never)
    vi.mocked(listPlatformNotifications).mockResolvedValue(response as never)
    vi.mocked(listTerminalDeliveries).mockResolvedValue({ deliveries: failed, next_before: 9 })
    vi.mocked(redeliverTerminalDeliveries).mockResolvedValue({ redelivered: 2 })
    vi.mocked(updateNotificationDestination).mockResolvedValue(destination as never)
  })
  afterEach(() => vi.clearAllMocks())

  async function confirmDialog() {
    const dialog = await screen.findByRole('dialog')
    await act(async () => {
      fireEvent.change(dialog.querySelector('input[type="password"]')!, { target: { value: 'administrator-password' } })
      fireEvent.click(dialog.querySelector('button[type="submit"]')!)
      await Promise.resolve()
    })
  }

  async function openFailedAlerts() {
    renderWithProviders(<Notifications />)
    fireEvent.click(await screen.findByRole('button', { name: 'Failed alerts' }))
    const panel = await screen.findByRole('region', { name: 'Failed alerts for Mattermost' })
    await within(panel).findByText('Incident opened · edge')
    return panel
  }

  it('says why the last delivery failed, also with terminal failures', async () => {
    const health = async (changes: object) => {
      vi.mocked(listNotificationDestinations).mockResolvedValue({ ...response, destinations: [{ ...destination, last_failure_at: '2026-10-04T12:00:00Z', last_error_code: 'delivery_failed', ...changes }] } as never)
      const view = renderWithProviders(<Notifications />)
      const text = (await screen.findByText('Delivery health')).parentElement!.textContent
      view.unmount()
      return text
    }
    expect(await health({ last_error_class: 'credentials' })).toMatch(/2 terminal failuresLast failure .+ · Credentials or access refused$/)
    expect(await health({ terminal_failures: 0, last_error_class: 'rate_limited' })).toMatch(/Last failure .+ · No more messages accepted for now$/)
    expect(await health({ last_error_class: 'provider' })).toMatch(/Last failure .+ · delivery_failed$/)
    expect(await health({ terminal_failures: 0, last_success_at: '2026-10-04T12:00:00Z', last_error_code: 'partly_delivered', last_error_class: 'recipients' })).toMatch(/Last success .+Last failure .+ · Not accepted for every recipient$/)
  })

  it('lists a destination’s failed alerts by their metadata and pages through them', async () => {
    const panel = await openFailedAlerts()
    expect(within(panel).getByText('Update available')).toBeInTheDocument()
    expect(within(panel).getByText(/15 attempts · provider_timeout/)).toBeInTheDocument()
    expect(within(panel).getByText(/1 attempt, 8 deferrals · destination_locked/)).toBeInTheDocument()
    expect(listTerminalDeliveries).toHaveBeenCalledWith('destination-1', undefined)

    fireEvent.click(within(panel).getByRole('button', { name: 'Older' }))
    await waitFor(() => expect(listTerminalDeliveries).toHaveBeenCalledWith('destination-1', 9))
    fireEvent.click(await within(panel).findByRole('button', { name: 'Newest' }))
    fireEvent.click(screen.getByRole('button', { name: 'Hide failed alerts' }))
    expect(screen.queryByRole('region', { name: 'Failed alerts for Mattermost' })).not.toBeInTheDocument()
  })

  it('redelivers one failed alert or all of them', async () => {
    const panel = await openFailedAlerts()
    vi.mocked(redeliverTerminalDeliveries).mockResolvedValueOnce({ redelivered: 1 })
    fireEvent.click(within(panel).getByRole('button', { name: 'Redeliver Incident opened for edge' }))
    await screen.findByText('1 alert queued for redelivery to Mattermost.')
    await waitFor(() => expect(within(panel).getByRole('button', { name: 'Redeliver all' })).toBeEnabled())
    expect(redeliverTerminalDeliveries).toHaveBeenCalledWith('destination-1', [12])

    fireEvent.click(within(panel).getByRole('button', { name: 'Redeliver all' }))
    await screen.findByText('2 alerts queued for redelivery to Mattermost.')
    expect(screen.queryByText('1 alert queued for redelivery to Mattermost.')).not.toBeInTheDocument()
    expect(redeliverTerminalDeliveries).toHaveBeenLastCalledWith('destination-1', undefined)
  })

  it('reports a redelivery with nothing left and one that fails', async () => {
    const panel = await openFailedAlerts()
    vi.mocked(redeliverTerminalDeliveries).mockResolvedValueOnce({ redelivered: 0 })
    fireEvent.click(within(panel).getByRole('button', { name: 'Redeliver all' }))
    await screen.findByText('No failed alerts were left to redeliver.')
    await waitFor(() => expect(within(panel).getByRole('button', { name: 'Redeliver all' })).toBeEnabled())

    vi.mocked(redeliverTerminalDeliveries).mockRejectedValueOnce(new APIError('notification destination not found', 'not_found'))
    fireEvent.click(within(panel).getByRole('button', { name: 'Redeliver all' }))
    expect(await within(panel).findByRole('alert')).toHaveTextContent('notification destination not found')
    expect(screen.queryByText('No failed alerts were left to redeliver.')).not.toBeInTheDocument()
  })

  it('keeps the result and the focus in the row after the last failed alert is queued', async () => {
    const panel = await openFailedAlerts()
    const all = within(panel).getByRole('button', { name: 'Redeliver all' })
    all.focus()
    let answer!: (value: { redelivered: number }) => void
    vi.mocked(redeliverTerminalDeliveries).mockReturnValueOnce(new Promise(resolve => { answer = resolve }))
    fireEvent.click(all)
    // A browser takes the focus from a button that becomes disabled.
    await waitFor(() => expect(all).toBeDisabled())
    all.blur()
    expect(document.body).toHaveFocus()

    vi.mocked(listNotificationDestinations).mockResolvedValue({ ...response, destinations: [{ ...destination, terminal_failures: 0, pending: 2 }] } as never)
    vi.mocked(listTerminalDeliveries).mockResolvedValue({ deliveries: [], next_before: null })
    await act(async () => { answer({ redelivered: 2 }) })
    await waitFor(() => expect(screen.queryByRole('region', { name: 'Failed alerts for Mattermost' })).not.toBeInTheDocument())
    const result = screen.getByText('2 alerts queued for redelivery to Mattermost.')
    expect(result).toHaveAttribute('role', 'status')
    expect(result.closest('.notification-row')).toContainElement(screen.getByText('Mattermost'))
    expect(result).toHaveFocus()
  })

  it('leaves the focus where the user moved it during a redelivery', async () => {
    const panel = await openFailedAlerts()
    let answer!: (value: { redelivered: number }) => void
    vi.mocked(redeliverTerminalDeliveries).mockReturnValueOnce(new Promise(resolve => { answer = resolve }))
    fireEvent.click(within(panel).getByRole('button', { name: 'Redeliver all' }))
    const elsewhere = screen.getByRole('button', { name: /Refresh/ })
    elsewhere.focus()
    await act(async () => { answer({ redelivered: 2 }) })
    await screen.findByText('2 alerts queued for redelivery to Mattermost.')
    expect(elsewhere).toHaveFocus()
  })

  it('returns the focus to the button of a redelivery that failed', async () => {
    const panel = await openFailedAlerts()
    const one = within(panel).getByRole('button', { name: 'Redeliver Incident opened for edge' })
    let refuse!: (reason: Error) => void
    vi.mocked(redeliverTerminalDeliveries).mockReturnValueOnce(new Promise((_, reject) => { refuse = reject }))
    fireEvent.click(one)
    await waitFor(() => expect(one).toBeDisabled())
    one.blur()
    await act(async () => { refuse(new Error('unavailable')) })
    expect(within(panel).getByRole('alert')).toHaveTextContent('unavailable')
    expect(one).toBeEnabled()
    expect(one).toHaveFocus()
  })

  it('leads back to the newest failed alerts from an older page that is empty', async () => {
    const waiting = Array.from({ length: 51 }, (_, index) => ({ ...failed[0], id: 51 - index, job: `job-${51 - index}` }))
    vi.mocked(listTerminalDeliveries).mockImplementation(async (_, before) => {
      const rows = waiting.filter(delivery => before === undefined || delivery.id < before)
      return { deliveries: rows.slice(0, 50), next_before: rows.length > 50 ? rows[49].id : null }
    })
    vi.mocked(redeliverTerminalDeliveries).mockImplementation(async (_, ids) => {
      waiting.splice(waiting.findIndex(delivery => delivery.id === ids![0]), 1)
      return { redelivered: 1 }
    })
    renderWithProviders(<Notifications />)
    fireEvent.click(await screen.findByRole('button', { name: 'Failed alerts' }))
    const panel = await screen.findByRole('region', { name: 'Failed alerts for Mattermost' })
    fireEvent.click(await within(panel).findByRole('button', { name: 'Older' }))
    fireEvent.click(await within(panel).findByRole('button', { name: 'Redeliver Incident opened for job-1' }))

    expect(await within(panel).findByText('No older alerts are left.')).toBeInTheDocument()
    expect(within(panel).queryByText('No failed alerts are waiting for redelivery.')).not.toBeInTheDocument()
    fireEvent.click(within(panel).getByRole('button', { name: 'Newest' }))
    expect(await within(panel).findByText('Incident opened · job-51')).toBeInTheDocument()
    expect(within(panel).getAllByRole('listitem')).toHaveLength(50)
  })

  it('reports an empty or unavailable failed alert list', async () => {
    vi.mocked(listTerminalDeliveries).mockResolvedValueOnce({ deliveries: [], next_before: null })
    const empty = renderWithProviders(<Notifications />)
    fireEvent.click(await screen.findByRole('button', { name: 'Failed alerts' }))
    expect(await screen.findByText('No failed alerts are waiting for redelivery.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Newest' })).not.toBeInTheDocument()
    empty.unmount()

    vi.mocked(listTerminalDeliveries).mockRejectedValueOnce(new Error('unavailable'))
    renderWithProviders(<Notifications />)
    fireEvent.click(await screen.findByRole('button', { name: 'Failed alerts' }))
    expect(await screen.findByText('Could not load the failed alerts.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('Incident opened · edge')).toBeInTheDocument()
  })

  it('offers no failed alerts without terminal failures, to operators, or for platform destinations', async () => {
    vi.mocked(listNotificationDestinations).mockResolvedValue({ ...response, destinations: [{ ...destination, terminal_failures: 0 }] } as never)
    const { unmount } = renderWithProviders(<Notifications />)
    await screen.findByText('Mattermost')
    expect(screen.queryByRole('button', { name: 'Failed alerts' })).not.toBeInTheDocument()
    unmount()

    vi.mocked(listNotificationDestinations).mockResolvedValue(response as never)
    vi.mocked(getSession).mockResolvedValue({ role: 'operator', user_id: 'operator', username: 'operator', permissions: ['notifications.options'], csrf_token: '', totp_enabled: false, password_requirements: { minimum_length: 12 }, ...defaultUnitScope })
    const operator = renderWithProviders(<Notifications />)
    await screen.findByText('Mattermost')
    expect(screen.queryByRole('button', { name: 'Failed alerts' })).not.toBeInTheDocument()
    operator.unmount()

    renderWithProviders(<PlatformNotifications />)
    await screen.findByText('Mattermost')
    expect(screen.queryByRole('button', { name: 'Failed alerts' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
    const editForm = screen.getByRole('button', { name: 'Save changes' }).closest('form')!
    fireEvent.change(editForm.querySelector('input[type="url"]')!, { target: { value: 'generic://example.test/rotated' } })
    expect(screen.queryByText('Keep queued alerts')).not.toBeInTheDocument()
  })

  it('keeps the queued alerts of a repaired URL when asked', async () => {
    renderWithProviders(<Notifications />)
    await screen.findByText('Mattermost')
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }))
    expect(screen.queryByText('Keep queued alerts')).not.toBeInTheDocument()
    const editForm = screen.getByRole('button', { name: 'Save changes' }).closest('form')!
    fireEvent.change(editForm.querySelector('input[type="url"]')!, { target: { value: 'generic://example.test/repaired' } })
    fireEvent.click(screen.getByRole('checkbox', { name: /Keep queued alerts/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    await confirmDialog()
    await waitFor(() => expect(updateNotificationDestination).toHaveBeenCalledWith('destination-1', 4, 'Mattermost', 'administrator-password', { enabled: true, url: 'generic://example.test/repaired', keep_pending: true }))
    expect(await screen.findByText('Notification destination updated. Alerts queued for the previous credentials will be sent with the new ones.')).toBeInTheDocument()
  })

  it('reports a test that the destination did not answer in time', async () => {
    vi.mocked(testNotificationDestination).mockRejectedValueOnce(new APIError('the destination did not answer in time; the message may still arrive', 'notification_timeout', undefined, 504))
    renderWithProviders(<Notifications />)
    fireEvent.click(await screen.findByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Mattermost did not answer in time. The test message may still arrive; check the recipient before testing again.')
  })
})
