/** @vitest-environment jsdom */

import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { Link } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { APIError, archiveScannerProfile, createScannerProfile, getSession, listScannerProfiles, restoreScannerProfile, updateScannerProfile, validateScannerProfile } from '../api'
import type { ScannerProfile } from '../api'
import { renderWithProviders, defaultUnitScope } from '../test/test-utils'
import { ScannerProfiles } from './ScannerProfiles'

vi.mock('../api', async () => {
  const actual = await vi.importActual<typeof import('../api')>('../api')
  return { ...actual, archiveScannerProfile: vi.fn(), createScannerProfile: vi.fn(), getSession: vi.fn(), listScannerProfiles: vi.fn(), restoreScannerProfile: vi.fn(), updateScannerProfile: vi.fn(), validateScannerProfile: vi.fn() }
})

const profile = {
  id: 'profile-1', name: 'Managed connect', description: 'safe defaults', built_in: false, archived: false, revision: 3,
  definition: { engine: 'naabu_nmap', naabu: { scan_type: 'connect', rate: 1000, workers: 25, retries: 3, timeout_ms: 1000, warm_up_seconds: 2, verify: true, address_batch_size: 16 }, nmap_args: ['-n', '{address(es)}', '-p', '{ports}', '{structured_output}'], naabu_args: ['-host', '{address(es)}', '-p', '{ports}', '{structured_output}'], enrichment_args: ['-n', '{address(es)}', '-p', '{ports}', '{structured_output}'], operator_adjustable: ['rate'], operator_bounds: { rate: { min: 1, max: 100000 } } },
} satisfies ScannerProfile
const administrator = { role: 'administrator' as const, user_id: 'admin', username: 'admin', permissions: ['scanner_profiles.manage'], csrf_token: '', totp_enabled: false, password_requirements: { minimum_length: 12 }, ...defaultUnitScope }

describe('scanner profiles', () => {
  beforeEach(() => {
    vi.mocked(getSession).mockResolvedValue(administrator)
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [profile] })
    vi.mocked(validateScannerProfile).mockResolvedValue({ valid: true, preview: [{ executable: '/usr/bin/nmap', args: ['-n', '198.51.100.10'] }] })
    vi.mocked(createScannerProfile).mockResolvedValue(profile)
    vi.mocked(updateScannerProfile).mockResolvedValue(profile)
    vi.mocked(archiveScannerProfile).mockResolvedValue(undefined)
    vi.mocked(restoreScannerProfile).mockResolvedValue(undefined)
  })
  afterEach(() => vi.clearAllMocks())

  it('keeps profile management controls out of the viewer surface', async () => {
    vi.mocked(getSession).mockResolvedValue({ ...administrator, role: 'viewer', permissions: [] })
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'New profile' })).not.toBeInTheDocument()
    expect(screen.getByText('Only administrators can create, validate, or revise scanner profiles.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Validate & preview' })).not.toBeInTheDocument()
  })

  it('validates and creates a profile with bounded Naabu settings and safe arguments', async () => {
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'New profile' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Full scan' } })
    fireEvent.change(screen.getByLabelText('Engine'), { target: { value: 'naabu_nmap' } })
    fireEvent.change(screen.getByLabelText('Nmap argument array'), { target: { value: '-n\n{address(es)}\n-p\n{ports}\n{structured_output}' } })
    fireEvent.change(screen.getByLabelText('Naabu argument array'), { target: { value: '-host\n{address(es)}\n-p\n{ports}\n{structured_output}' } })
    fireEvent.change(screen.getByLabelText('Enrichment argument array'), { target: { value: '-n\n{address(es)}\n-p\n{ports}\n{structured_output}' } })
    fireEvent.change(screen.getByLabelText('NSE profile'), { target: { value: 'banner' } })
    fireEvent.change(screen.getByLabelText(/NSE arguments/), { target: { value: 'timeout=5s\nmode=brief' } })
    fireEvent.click(screen.getByRole('checkbox', { name: /rate/ }))
    fireEvent.change(screen.getByLabelText('Password confirmation'), { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Validate & preview' }))
    await waitFor(() => expect(validateScannerProfile).toHaveBeenCalled())
    await waitFor(() => expect(screen.getByRole('region', { name: 'Effective command preview' })).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Create profile' }))
    await waitFor(() => expect(createScannerProfile).toHaveBeenCalledWith(expect.objectContaining({ name: 'Full scan', engine: 'naabu_nmap', nse_profile: 'banner', nse_args: { timeout: '5s', mode: 'brief' }, operator_adjustable: ['rate'], operator_bounds: { rate: { min: 1, max: 100000 } }, password: 'administrator-password' })))
    expect(screen.getByText('Scanner profile saved. Jobs keep their pinned revision until explicitly upgraded.')).toBeInTheDocument()
  })

  it('names an NSE argument line that it cannot send and sends nothing', async () => {
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Banners' } })
    fireEvent.change(screen.getByLabelText('NSE profile'), { target: { value: 'banner' } })
    const args = screen.getByLabelText(/NSE arguments/)
    const cases = [
      { text: 'banner.ports=common\n\nbanner.timeout 5', message: 'NSE arguments, line 3: “banner.timeout 5” is not key=value.' },
      { text: '=5s', message: 'NSE arguments, line 1: “=5s” is not key=value.' },
      { text: 'banner.timeout=', message: 'NSE arguments, line 1: “banner.timeout=” is not key=value.' },
      { text: 'banner.timeout=5s\nbanner.timeout = 9s', message: 'NSE arguments, line 2: “banner.timeout = 9s” sets banner.timeout a second time.' },
    ]
    for (const { text, message } of cases) {
      fireEvent.change(args, { target: { value: text } })
      for (const button of ['Validate & preview', 'Create profile']) {
        // A pending or finished request would replace the message, so each
        // click must show it again.
        fireEvent.change(args, { target: { value: text } })
        fireEvent.click(screen.getByRole('button', { name: button }))
        await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(message))
        await waitFor(() => expect(screen.getByRole('button', { name: 'Create profile' })).toBeEnabled())
      }
      expect(args).toHaveValue(text)
    }
    expect(validateScannerProfile).not.toHaveBeenCalled()
    expect(createScannerProfile).not.toHaveBeenCalled()

    fireEvent.change(args, { target: { value: '\n banner.timeout = 5s \n\n' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create profile' }))
    await waitFor(() => expect(createScannerProfile).toHaveBeenCalledWith(expect.objectContaining({ nse_args: { 'banner.timeout': '5s' } })))
  })

  it('sends the range that an administrator sets for a job-level field', async () => {
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Small range' } })
    fireEvent.change(screen.getByLabelText('Engine'), { target: { value: 'naabu_nmap' } })
    expect(screen.queryByLabelText('Minimum rate')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('checkbox', { name: /^rate/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /^verify/ }))
    expect(screen.queryByLabelText('Minimum verify')).not.toBeInTheDocument()
    const minimum = screen.getByLabelText('Minimum rate')
    const maximum = screen.getByLabelText('Maximum rate')
    expect(minimum).toHaveValue(1)
    expect(maximum).toHaveValue(100000)

    // A cleared field is not sent as zero.
    fireEvent.change(minimum, { target: { value: '' } })
    expect(screen.getByRole('checkbox', { name: /^rate/ }).closest('label')).toHaveTextContent('Enter the range that jobs can use')
    fireEvent.click(screen.getByRole('button', { name: 'Create profile' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('enter whole numbers as the minimum and maximum of rate'))
    fireEvent.click(screen.getByRole('button', { name: 'Validate & preview' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('enter whole numbers as the minimum and maximum of rate'))
    expect(validateScannerProfile).not.toHaveBeenCalled()
    expect(createScannerProfile).not.toHaveBeenCalled()

    fireEvent.change(minimum, { target: { value: '100' } })
    fireEvent.change(maximum, { target: { value: '500' } })
    expect(screen.getByText('The profile’s own value, 1000, is outside this range. EdgeWatch refuses a job with this profile until the job sets its own value in the full editor.')).toBeInTheDocument()
    fireEvent.change(maximum, { target: { value: '2000' } })
    expect(screen.queryByText(/is outside this range/)).not.toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: /^rate/ }).closest('label')).toHaveTextContent('Jobs can use 100–2000')
    fireEvent.click(screen.getByRole('button', { name: 'Create profile' }))
    await waitFor(() => expect(createScannerProfile).toHaveBeenCalledWith(expect.objectContaining({ operator_adjustable: ['rate', 'verify'], operator_bounds: { rate: { min: 100, max: 2000 } } })))
  })

  it('shows a saved range and keeps it when the field is unticked and ticked again', async () => {
    const ranged = { ...profile, definition: { ...profile.definition, operator_adjustable: ['rate', 'retries'], operator_bounds: { rate: { min: 100, max: 2000 }, retries: { min: 0, max: 2 } } } }
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [ranged] })
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Edit Managed connect' }))
    const rate = screen.getByRole('checkbox', { name: /^rate/ })
    expect(rate.closest('label')).toHaveTextContent('Jobs can use 100–2000')
    expect(screen.getByLabelText('Minimum rate')).toHaveValue(100)
    expect(screen.getByLabelText('Maximum rate')).toHaveValue(2000)
    expect(screen.getByLabelText('Minimum retries')).toHaveValue(0)

    fireEvent.click(rate)
    expect(screen.queryByLabelText('Minimum rate')).not.toBeInTheDocument()
    fireEvent.click(rate)
    expect(screen.getByLabelText('Minimum rate')).toHaveValue(100)
    expect(screen.getByLabelText('Maximum rate')).toHaveValue(2000)
    // An unticked field takes its range out of what is saved.
    fireEvent.click(screen.getByRole('checkbox', { name: /^retries/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(updateScannerProfile).toHaveBeenCalledWith('profile-1', expect.objectContaining({ operator_adjustable: ['rate'], operator_bounds: { rate: { min: 100, max: 2000 } } }), 3))
  })

  it('requires administrator confirmation for archive and surfaces conflicts', async () => {
    vi.mocked(archiveScannerProfile).mockRejectedValue(new APIError('profile changed', 'conflict'))
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Archive Managed connect' }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(dialog.querySelector('input[type="password"]')!, { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Archive profile' }))
    await waitFor(() => expect(archiveScannerProfile).toHaveBeenCalledWith('profile-1', 3, 'administrator-password'))
    expect(screen.getAllByRole('alert').some(element => element.textContent?.includes('profile changed'))).toBe(true)
  })

  it('archives a managed profile after confirmation and reports the completed action', async () => {
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Archive Managed connect' }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(dialog.querySelector('input[type="password"]')!, { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Archive profile' }))

    await waitFor(() => expect(archiveScannerProfile).toHaveBeenCalledWith('profile-1', 3, 'administrator-password'))
    expect(await screen.findByRole('status')).toHaveTextContent('Scanner profile archived.')
  })

  it('edits a profile, toggles operator bounds, and restores an archived profile', async () => {
    const archived = { ...profile, id: 'profile-2', name: 'Archived profile', archived: true, revision: 5 }
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [profile, archived], invalid_profiles: [{ id: 'invalid-1', name: 'Broken profile', error: 'invalid template' }] } as never)
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    expect(screen.getAllByRole('status').some(element => element.textContent?.includes('need attention'))).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Edit Managed connect' }))
    fireEvent.change(screen.getByLabelText('Engine'), { target: { value: 'nmap' } })
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'updated' } })
    const rateCheckbox = screen.getByRole('checkbox', { name: /rate/ })
    fireEvent.click(rateCheckbox)
    fireEvent.click(rateCheckbox)
    fireEvent.change(screen.getByLabelText('Password confirmation'), { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(updateScannerProfile).toHaveBeenCalledWith('profile-1', expect.objectContaining({ engine: 'nmap', description: 'updated', password: 'administrator-password' }), 3))
    fireEvent.click(screen.getByRole('button', { name: 'Restore Archived profile' }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(dialog.querySelector('input[type="password"]')!, { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Restore profile' }))
    await waitFor(() => expect(restoreScannerProfile).toHaveBeenCalledWith('profile-2', 5, 'administrator-password'))
    expect(screen.getByText(/Scanner profile restored/)).toBeInTheDocument()
  })

  it('keeps a conflicted draft pinned until the administrator rebases or loads the saved profile', async () => {
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Edit Managed connect' }))
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'typed while another administrator saved' } })
    fireEvent.change(screen.getByLabelText('Password confirmation'), { target: { value: 'administrator-password' } })
    vi.mocked(updateScannerProfile).mockRejectedValueOnce(new APIError('scanner profile was modified; reload before saving', 'conflict', undefined, 409))
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [{ ...profile, revision: 4, description: 'saved elsewhere' }] })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Your draft still uses revision 3'))
    expect(screen.getByLabelText('Description')).toHaveValue('typed while another administrator saved')
    expect(screen.getByRole('button', { name: 'Keep my edits' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Load theirs' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Keep my edits' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Your profile draft now uses revision 4')

    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(updateScannerProfile).toHaveBeenLastCalledWith('profile-1', expect.objectContaining({ description: 'typed while another administrator saved' }), 4))
  })

  it('keeps a refetched editor draft and saves with its opening revision', async () => {
    const { client } = renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Edit Managed connect' }))
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'typed locally' } })
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [{ ...profile, revision: 4, description: 'saved remotely' }] })
    await act(async () => { await client.fetchQuery({ queryKey: ['scanner-profiles', true], queryFn: () => listScannerProfiles(true), staleTime: 0 }) })
    expect(client.getQueryData<{ profiles: ScannerProfile[] }>(['scanner-profiles', true])?.profiles[0].revision).toBe(4)

    expect(screen.getByLabelText('Description')).toHaveValue('typed locally')
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('saves still use revision 3'))
    fireEvent.change(screen.getByLabelText('Password confirmation'), { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(updateScannerProfile).toHaveBeenCalledWith('profile-1', expect.objectContaining({ description: 'typed locally' }), 3))
  })

  it('loads the saved profile and discards the local draft only after that choice', async () => {
    const { client } = renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Edit Managed connect' }))
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'typed locally' } })
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [{ ...profile, revision: 4, description: 'saved remotely' }] })
    await act(async () => { await client.fetchQuery({ queryKey: ['scanner-profiles', true], queryFn: () => listScannerProfiles(true), staleTime: 0 }) })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Load theirs' })).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Load theirs' }))

    expect(screen.getByLabelText('Description')).toHaveValue('saved remotely')
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('asks before unsaved changes are lost, but not after they were undone', async () => {
    const other = { ...profile, id: 'profile-2', name: 'Second profile' }
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [profile, other] })
    renderWithProviders(<><ScannerProfiles /><Link to="/jobs">Leave</Link></>)
    fireEvent.click(await screen.findByRole('button', { name: 'Edit Managed connect' }))
    const name = () => screen.getByLabelText('Name')
    const dialog = () => screen.queryByRole('dialog', { name: 'Discard unsaved changes?' })

    // Each way to lose the draft asks, and Cancel keeps it.
    fireEvent.change(name(), { target: { value: 'Renamed' } })
    for (const [leave, text] of [
      [() => fireEvent.click(screen.getByRole('link', { name: 'Leave' })), 'Leave this page and discard them?'],
      [() => fireEvent.click(screen.getByRole('button', { name: 'Edit Second profile' })), 'open “Second profile”?'],
      [() => fireEvent.click(screen.getByRole('button', { name: 'New profile' })), 'start a new profile?'],
    ] as const) {
      leave()
      expect(dialog()).toHaveTextContent(text)
      fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
      expect(dialog()).not.toBeInTheDocument()
      expect(name()).toHaveValue('Renamed')
    }

    // The same settings in another order, and a tick that was taken back, are
    // no changes.
    fireEvent.change(name(), { target: { value: profile.name } })
    fireEvent.click(screen.getByRole('checkbox', { name: /^workers/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /^workers/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /^rate/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /^rate/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Edit Second profile' }))
    expect(dialog()).not.toBeInTheDocument()
    expect(name()).toHaveValue('Second profile')

    // A changed range counts.
    fireEvent.change(screen.getByLabelText('Maximum rate'), { target: { value: '500' } })
    fireEvent.click(screen.getByRole('button', { name: 'New profile' }))
    expect(dialog()).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }))
    await waitFor(() => expect(name()).toHaveValue(''))
    expect(dialog()).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Create profile' })).toBeInTheDocument()
  })

  it('does not ask after the changes were saved', async () => {
    renderWithProviders(<><ScannerProfiles /><Link to="/jobs">Leave</Link></>)
    fireEvent.click(await screen.findByRole('button', { name: 'Edit Managed connect' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Renamed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save revision' }))
    await waitFor(() => expect(screen.getByText('Scanner profile saved. Jobs keep their pinned revision until explicitly upgraded.')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'New profile' }))
    fireEvent.click(screen.getByRole('link', { name: 'Leave' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('surfaces validation and save failures while retaining the editor', async () => {
    vi.mocked(validateScannerProfile).mockRejectedValue(new Error('unsafe template'))
    vi.mocked(createScannerProfile).mockRejectedValue(new APIError('profile rejected', 'validation'))
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'New profile' }))
    fireEvent.click(screen.getByRole('button', { name: 'Validate & preview' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('unsafe template'))
    fireEvent.change(screen.getByLabelText('Password confirmation'), { target: { value: 'administrator-password' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create profile' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('profile rejected'))
    expect(screen.getByRole('heading', { name: 'Create profile' })).toBeInTheDocument()
  })

  it('does not show a command preview when server validation rejects a profile', async () => {
    vi.mocked(validateScannerProfile).mockResolvedValue({ valid: false, preview: [] })
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'New profile' }))
    fireEvent.click(screen.getByRole('button', { name: 'Validate & preview' }))
    expect(await screen.findByText('Profile is invalid.')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Effective command preview' })).not.toBeInTheDocument()
  })

  it('recovers the profile list after a transient load failure', async () => {
    vi.mocked(listScannerProfiles).mockRejectedValueOnce(new Error('profile service unavailable'))
    const { client } = renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Could not load scanner profiles.'))
    await waitFor(() => expect(client.getQueryState(['scanner-profiles', true])?.status).toBe('error'))

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    expect(listScannerProfiles).toHaveBeenCalledTimes(2)
  })

  it('explains an empty catalog without presenting stale profile controls', async () => {
    vi.mocked(listScannerProfiles).mockResolvedValue({ profiles: [] })
    renderWithProviders(<ScannerProfiles />)

    expect(await screen.findByText('No valid scanner profiles are configured.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit Managed connect' })).not.toBeInTheDocument()
  })

  it('quotes unsafe argument values in the documentation-only preview', async () => {
    vi.mocked(validateScannerProfile).mockResolvedValue({ valid: true, preview: [{ executable: '/usr/bin/nmap', args: ['-p', '22, 80', '--script-args', 'mode=brief;'] }] })
    renderWithProviders(<ScannerProfiles />)
    await waitFor(() => expect(screen.getByText('Managed connect')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'Validate & preview' }))

    const preview = await screen.findByRole('region', { name: 'Effective command preview' })
    expect(preview.querySelector('code')).toHaveTextContent('/usr/bin/nmap -p "22, 80" --script-args "mode=brief;"')
  })
})
