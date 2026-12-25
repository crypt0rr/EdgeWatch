import { FormEvent, useEffect, useRef, useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Bell, Check, History, KeyRound, LockKeyhole, Pencil, Plug, RefreshCw, Send, ShieldCheck, Trash2 } from 'lucide-react'
import {
  APIError,
  createNotificationDestination,
  deleteNotificationDestination,
  listNotificationDestinations,
  listTerminalDeliveries,
  redeliverTerminalDeliveries,
  NotificationDestination,
  type NotificationDestinationsResponse,
  type NotificationProviderConfig,
  type IncidentReminderCadence,
  type NotificationUpdateRouting,
  testNotificationDestination,
  toggleNotificationSecurityAlert,
  toggleNotificationUpdateAlert,
  updateNotificationDestination,
  updateIncidentReminders,
  getSession,
} from '../api'
import { ActionDialog } from '../components/ActionDialog'
import { ErrorNotice } from '../components/ErrorNotice'
import { credentialsFromNotificationDraft, NotificationDestinationConfig, type NotificationConfigDraft } from '../components/NotificationDestinationConfig'
import { NotificationDestinationCreateForm } from '../components/NotificationDestinationCreateForm'
import { NotificationFailedAlerts, type FailedAlertsSource } from '../components/NotificationFailedAlerts'
import { formatDateTime } from '../format'
import { useServerDraft, type ServerDraftSnapshot } from '../hooks/useServerDraft'
import { deliveryFailureLabel } from '../status'

type EditDraft = {
  name: string
  configuration: NotificationConfigDraft
  enabled: boolean
  /** Keep the alerts queued for the previous credentials when they are replaced. */
  keepPending: boolean
}

type EditState = { id: string; snapshot: ServerDraftSnapshot<EditDraft, number> | null }

type PasswordPromptState = {
  title: string
  description: string
  confirmLabel: string
  resolve: (password: string | null) => void
}

type DestinationFeedback = { message?: string; error?: string }

/**
 * An opt-in alert routing that each web-managed destination turns on or off,
 * such as the security alerts. Every such routing starts with no
 * destination, so its alerts are off until one is selected.
 */
export type AlertRouting = {
  /** The key of the routing in the destination list. */
  field: 'security_routing' | 'health_routing'
  /** The toggle's label, such as "Security alerts". */
  label: string
  /** What the alerts are, for the confirmation and its feedback. */
  description: string
  toggle: (destinationID: string, enabled: boolean, password: string) => Promise<NotificationUpdateRouting>
}

/**
 * Where a notifications page reads and changes its destinations: a unit's
 * own, or the platform's. Either way a destination's URL is write-only: it is
 * sent when it is created or replaced and never read back.
 */
export type NotificationScope = {
  queryKey: readonly unknown[]
  list: () => Promise<NotificationDestinationsResponse>
  create: (name: string, credentials: string | NotificationProviderConfig, password: string, enabled: boolean) => Promise<NotificationDestination>
  update: (id: string, revision: number, name: string, password: string, options: { url?: string; config?: NotificationProviderConfig; enabled?: boolean; keep_pending?: boolean }) => Promise<unknown>
  remove: (id: string, revision: number, password: string) => Promise<unknown>
  /** Sends a test message; the platform's destinations have none. */
  test?: (id: string) => Promise<unknown>
  /** Lists and redelivers a destination's failed alerts; the platform's destinations have none. */
  failedAlerts?: FailedAlertsSource
  /** Whether replacing credentials can keep the alerts queued for the previous ones. */
  keepPendingOnReplace?: boolean
  toggleRouting: (destinationID: string, enabled: boolean, password: string) => Promise<NotificationUpdateRouting>
  /** The opt-in alert routings of web-managed destinations, besides the update alerts. */
  alertRoutings?: AlertRouting[]
  /** Whether unsaved legacy routing selects all existing destinations. */
  routingDefaultsToAllDestinations: boolean
  /** Whether the page reports the import of config.yaml notification URLs. */
  configImport: boolean
  eyebrow: string
  description: ReactNode
  listDescription: ReactNode
  /** Only business units have job incidents; the platform has no reminder setting. */
  incidentReminders?: (settings: { enabled?: boolean; cadence?: IncidentReminderCadence }, password: string) => Promise<{ enabled: boolean; cadence: IncidentReminderCadence }>
}

// A unit's own destinations, including the deployment URLs of the default
// unit's config.yaml.
const unitNotifications: NotificationScope = {
  queryKey: ['notifications'],
  list: () => listNotificationDestinations(),
  create: (name, url, password, enabled) => createNotificationDestination(name, url, password, enabled),
  update: (id, revision, name, password, options) => updateNotificationDestination(id, revision, name, password, options),
  remove: (id, revision, password) => deleteNotificationDestination(id, revision, password),
  test: id => testNotificationDestination(id),
  failedAlerts: { list: (id, before) => listTerminalDeliveries(id, before), redeliver: (id, deliveryIDs) => redeliverTerminalDeliveries(id, deliveryIDs) },
  keepPendingOnReplace: true,
  toggleRouting: (destinationID, enabled, password) => toggleNotificationUpdateAlert(destinationID, enabled, password),
  alertRoutings: [{ field: 'security_routing', label: 'Security alerts', description: 'rate-limited sign-ins, account-wide wrong-password bursts for known enabled accounts (without client addresses), second-factor lockouts, recovery-code sign-ins, and platform administrator actions on this unit’s accounts', toggle: (destinationID, enabled, password) => toggleNotificationSecurityAlert(destinationID, enabled, password) }],
  routingDefaultsToAllDestinations: true,
  configImport: true,
  eyebrow: 'Delivery',
  description: 'Manage named Shoutrrr destinations without exposing their credentials.',
  listDescription: 'Deployment-managed URLs remain read-only here. Web-managed URLs are identified by name and provider. Use each destination’s Update alerts toggle to control release and upgrade notifications, and its Security alerts toggle to receive this unit’s security alerts, which are off until you select a destination.',
  incidentReminders: (settings, password) => updateIncidentReminders(settings, password),
}

export function Notifications() {
  const session = useQuery({ queryKey: ['session'], queryFn: getSession })
  const canManage = session.data?.permissions.includes('notifications.manage') ?? false
  return <NotificationsView scope={unitNotifications} canManage={canManage} />
}

export function NotificationsView({ scope, canManage }: { scope: NotificationScope; canManage: boolean }) {
  const client = useQueryClient()
  const destinations = useQuery({ queryKey: scope.queryKey, queryFn: scope.list, refetchInterval: 30_000 })
  const [edit, setEdit] = useState<EditState | null>(null)
  const [passwordPrompt, setPasswordPrompt] = useState<PasswordPromptState | null>(null)
  const [reminderError, setReminderError] = useState('')
  const [reminderFeedback, setReminderFeedback] = useState('')
  const [busy, setBusy] = useState('')
  const [rowFeedback, setRowFeedback] = useState<Record<string, DestinationFeedback>>({})
  const [listFeedback, setListFeedback] = useState('')
  const editingDestination = edit ? destinations.data?.destinations.find(value => value.id === edit.id) : undefined
  const editServer = { name: editingDestination?.name ?? '', enabled: editingDestination?.enabled ?? false }
  const editRevision = editingDestination?.revision ?? edit?.snapshot?.baseRevision ?? 0
  const unavailableEditDestination = edit && destinations.data
    ? destinations.data.destinations.find(value => value.id === edit.id)
    : undefined
  const editUnavailable = !!edit && !!destinations.data && (!unavailableEditDestination || unavailableEditDestination.locked || unavailableEditDestination.read_only || unavailableEditDestination.source === 'deployment')
  const editState = useServerDraft<typeof editServer, EditDraft, number, EditDraft>(editServer, editRevision, {
    createDraft: server => ({ ...server, configuration: { provider: 'url', fields: {} }, keepPending: false }),
    mergeDraft: (_server, draft) => draft,
    controlled: {
      snapshot: edit?.snapshot,
      onChange: snapshot => setEdit(current => current ? { ...current, snapshot } : current),
    },
  })
  const editing = edit ? editState.draft : null

  function clearRowFeedback(id: string) {
    setRowFeedback(current => {
      if (!current[id]) return current
      const next = { ...current }
      delete next[id]
      return next
    })
  }

  function reportRowError(id: string, err: unknown, fallback: string) {
    setRowFeedback(current => ({ ...current, [id]: { error: destinationErrorText(err, fallback) } }))
  }

  function reportRowMessage(id: string, text: string) {
    setRowFeedback(current => ({ ...current, [id]: { message: text } }))
  }

  function destinationErrorText(err: unknown, fallback: string) {
    if (err instanceof APIError && err.details) {
      const details = Object.values(err.details).filter(value => typeof value === 'string')
      if (details.length > 0) return details.join(' ')
    }
    return err instanceof Error ? err.message : fallback
  }

  function beginEdit(destination: NotificationDestination) {
    clearRowFeedback(destination.id)
    setEdit({ id: destination.id, snapshot: { value: { name: destination.name, configuration: { provider: 'url', fields: {} }, enabled: destination.enabled, keepPending: false }, baseRevision: destination.revision ?? 0 } })
  }

  function askPassword(title: string, description: string, confirmLabel: string) {
    return new Promise<string | null>(resolve => {
      setPasswordPrompt({ title, description, confirmLabel, resolve })
    })
  }

  function resolvePassword(password: string | null) {
    const pending = passwordPrompt
    setPasswordPrompt(null)
    pending?.resolve(password)
  }

  async function saveEdit(event: FormEvent) {
    event.preventDefault()
    if (!edit || !editing) return
    clearRowFeedback(edit.id)
    if (editState.remoteChanged) {
      reportRowError(edit.id, new Error('This destination changed. Choose whether to keep your edits or load the latest values.'), 'This destination changed. Choose whether to keep your edits or load the latest values.')
      return
    }
    const confirmation = await askPassword('Confirm destination changes', 'Enter your account password to save this destination.', 'Save changes')
    if (confirmation === null) return
    setBusy(edit.id)
    try {
      const options: { url?: string; config?: NotificationProviderConfig; enabled?: boolean; keep_pending?: boolean } = { enabled: editing.enabled }
      const credentials = credentialsFromNotificationDraft(editing.configuration)
      if (credentials) {
        if ('url' in credentials) options.url = credentials.url
        else options.config = credentials.config
        if (scope.keepPendingOnReplace && editing.keepPending) options.keep_pending = true
      }
      await scope.update(edit.id, editState.baseRevision, editing.name.trim(), confirmation, options)
      setEdit(null)
      // Only replacement credentials discard queued alerts, unless the
      // administrator chose to keep them; a rename or a pause keeps them.
      reportRowMessage(edit.id, !credentials ? 'Notification destination updated.' : options.keep_pending ? 'Notification destination updated. Alerts queued for the previous credentials will be sent with the new ones.' : 'Notification destination updated. Alerts queued for the previous credentials were discarded.')
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      if (err instanceof APIError && err.code === 'conflict') {
        try {
          const latestData = await scope.list()
          client.setQueryData<NotificationDestinationsResponse>(scope.queryKey, latestData)
          const latest = latestData.destinations.find(value => value.id === edit.id)
          if (latest && !latest.locked && !latest.read_only && latest.source !== 'deployment') {
            const conflictMessage = `This destination changed in another session. Your draft still uses revision ${editState.baseRevision}; keep your edits or load the latest values.`
            reportRowError(edit.id, new Error(conflictMessage), conflictMessage)
          }
        } catch {
          const conflictMessage = 'This destination changed in another session. The latest values could not be loaded; refresh before trying again.'
          reportRowError(edit.id, new Error(conflictMessage), conflictMessage)
        }
      } else {
        reportRowError(edit.id, err, 'Could not update notification destination.')
      }
    } finally {
      setBusy('')
    }
  }

  async function toggle(destination: NotificationDestination) {
    if (destination.locked || destination.revision === undefined) return
    clearRowFeedback(destination.id)
    const action = destination.enabled ? 'pause' : 'enable'
    const confirmation = await askPassword(`Confirm ${action}`, `Enter your account password to ${action} this destination.`, destination.enabled ? 'Pause destination' : 'Enable destination')
    if (confirmation === null) return
    setBusy(destination.id)
    try {
      await scope.update(destination.id, destination.revision, destination.name, confirmation, { enabled: !destination.enabled })
      reportRowMessage(destination.id, destination.enabled ? 'Destination paused.' : 'Destination enabled.')
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      reportRowError(destination.id, err, 'Could not change destination state.')
    } finally {
      setBusy('')
    }
  }

  async function remove(destination: NotificationDestination) {
    if (destination.revision === undefined) return
    clearRowFeedback(destination.id)
    setListFeedback('')
    const confirmation = await askPassword('Confirm removal', 'Enter your account password to remove this destination.', 'Remove destination')
    if (confirmation === null) return
    setBusy(destination.id)
    try {
      await scope.remove(destination.id, destination.revision, confirmation)
      setListFeedback(`Notification destination ${destination.name} removed.`)
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      reportRowError(destination.id, err, 'Could not remove notification destination.')
    } finally {
      setBusy('')
    }
  }

  async function test(destination: NotificationDestination) {
    if (destination.locked || !scope.test) return
    clearRowFeedback(destination.id)
    setBusy(`test:${destination.id}`)
    try {
      await scope.test(destination.id)
      reportRowMessage(destination.id, `Test send completed for ${destination.name}. Check that the message arrived.`)
    } catch (err) {
      if (err instanceof APIError && err.code === 'notification_timeout') {
        const text = `${destination.name} did not answer in time. The test message may still arrive; check the recipient before testing again.`
        reportRowError(destination.id, new Error(text), text)
      } else {
        reportRowError(destination.id, err, 'Notification test failed.')
      }
    } finally {
      setBusy('')
    }
  }

  async function toggleUpdateRouting(destination: NotificationDestination, checked: boolean) {
    if (!destinations.data || busy.startsWith('update-routing:') || passwordPrompt) return
    clearRowFeedback(destination.id)
    const confirmation = await askPassword(`Confirm update alerts for ${destination.name}`, `Enter your account password to ${checked ? 'send' : 'stop sending'} release and upgrade alerts through this destination.`, checked ? 'Enable update alerts' : 'Disable update alerts')
    if (confirmation === null) return
    setBusy(`update-routing:${destination.id}`)
    try {
      // This endpoint toggles just one selector against the latest persisted
      // state, so a change made in another session while the prompt was open
      // is preserved.
      const result = await scope.toggleRouting(destination.id, checked, confirmation)
      client.setQueryData<NotificationDestinationsResponse>(scope.queryKey, current => current && { ...current, update_routing: result })
      reportRowMessage(destination.id, `Application update alerts ${checked ? 'enabled' : 'disabled'} for ${destination.name}.`)
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      reportRowError(destination.id, err, 'Could not change application update notification routing.')
    } finally {
      setBusy('')
    }
  }

  async function toggleAlertRouting(routing: AlertRouting, destination: NotificationDestination, checked: boolean) {
    if (!destinations.data || busy.startsWith('alert-routing:') || passwordPrompt) return
    clearRowFeedback(destination.id)
    const label = routing.label.toLowerCase()
    const confirmation = await askPassword(`Confirm ${label} for ${destination.name}`, `Enter your account password to ${checked ? 'send' : 'stop sending'} ${routing.description} through this destination.`, checked ? `Enable ${label}` : `Disable ${label}`)
    if (confirmation === null) return
    setBusy(`alert-routing:${routing.field}:${destination.id}`)
    try {
      // Like the update alerts, this toggles one selector against the latest
      // saved routing, so a change from another session is kept.
      const result = await routing.toggle(destination.id, checked, confirmation)
      client.setQueryData<NotificationDestinationsResponse>(scope.queryKey, current => current && { ...current, [routing.field]: result })
      reportRowMessage(destination.id, `${routing.label} ${checked ? 'enabled' : 'disabled'} for ${destination.name}.`)
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      reportRowError(destination.id, err, `Could not change the ${label} routing.`)
    } finally {
      setBusy('')
    }
  }

  async function toggleIncidentReminders(checked: boolean) {
    if (!scope.incidentReminders || busy || passwordPrompt) return
    await saveIncidentReminderSettings(
      { enabled: checked },
      'Confirm incident reminders',
      `Enter your account password to ${checked ? 'enable' : 'disable'} reminders for incidents that remain open after a successful scan.`,
      checked ? 'Enable reminders' : 'Disable reminders',
    )
  }

  async function changeIncidentReminderCadence(cadence: IncidentReminderCadence) {
    if (!scope.incidentReminders || busy || passwordPrompt) return
    await saveIncidentReminderSettings(
      { cadence },
      'Confirm reminder cadence',
      `Enter your account password to limit reminders for persistent incidents to ${incidentReminderCadenceLabel(cadence).toLowerCase()}.`,
      'Save cadence',
    )
  }

  async function saveIncidentReminderSettings(settings: { enabled?: boolean; cadence?: IncidentReminderCadence }, title: string, description: string, confirmLabel: string) {
    if (!scope.incidentReminders) return
    setReminderError('')
    setReminderFeedback('')
    const confirmation = await askPassword(title, description, confirmLabel)
    if (confirmation === null) return
    setBusy('incident-reminders')
    try {
      const result = await scope.incidentReminders(settings, confirmation)
      client.setQueryData<NotificationDestinationsResponse>(scope.queryKey, current => current && { ...current, incident_reminders_enabled: result.enabled, incident_reminder_cadence: result.cadence })
      setReminderFeedback(settings.enabled !== undefined
        ? `Incident reminders ${result.enabled ? 'enabled' : 'disabled'}.`
        : `Incident reminder cadence set to ${incidentReminderCadenceLabel(result.cadence)}.`)
      await client.invalidateQueries({ queryKey: scope.queryKey })
    } catch (err) {
      setReminderError(destinationErrorText(err, 'Could not change incident reminders.'))
    } finally {
      setBusy('')
    }
  }

  const status = destinations.data?.status
  const selectedUpdateDestinations = selectedUpdateDestinationIds(destinations.data, scope.routingDefaultsToAllDestinations)
  const updateRoutingBusy = busy.startsWith('update-routing:') || passwordPrompt !== null
  const alertRoutingBusy = busy.startsWith('alert-routing:') || passwordPrompt !== null
  const alertRoutings = (scope.alertRoutings ?? []).map(routing => ({ routing, selected: destinations.data?.[routing.field]?.destinations ?? [] }))
  return <section className="page narrow notifications-page">
    <div className="page-heading"><div><p className="eyebrow">{scope.eyebrow}</p><h1>Notifications</h1><p className="muted">{scope.description}</p></div><Bell className="muted-icon" size={24} /></div>
    {status && <div className={status.key_state === 'ready' || status.key_state === 'not_required' ? 'notice notification-status' : 'notice warning notification-status'}><KeyRound size={17} /><span><strong>{status.key_state === 'ready' ? 'Encrypted destinations are available.' : status.key_state === 'not_required' ? 'No web-managed destinations yet.' : 'Managed destination key needs attention.'}</strong> {status.locked ? `${status.locked} destination${status.locked === 1 ? '' : 's'} locked; deployment URLs continue independently.` : 'Credentials are write-only and encrypted at rest.'}</span><button className="icon-button" type="button" onClick={() => destinations.refetch()} aria-label="Refresh notification status"><RefreshCw size={15} /></button></div>}
    {scope.configImport && status?.config_import === 'imported' && <div className="notice warning notification-config-import" role="status"><AlertTriangle size={17} /><span><strong>Notification URLs in config.yaml were imported.</strong> They are now web-managed destinations below and are no longer read from config.yaml. Remove <code>notifications.urls</code> and <code>notifications.urls_file</code> from config.yaml; a later release refuses to start while they are set.</span></div>}
    {scope.configImport && status?.config_import === 'failed' && <div className="notice warning notification-config-import" role="status"><AlertTriangle size={17} /><span><strong>Notification URLs in config.yaml could not be imported.</strong> EdgeWatch still delivers to them from config.yaml. Check the daemon log or <code>edgewatch health</code>, fix the cause, and restart EdgeWatch.</span></div>}

    {scope.incidentReminders && <div className="panel notification-reminder-settings">
      <div className="panel-heading">
        <div>
          <h2>Incident reminders</h2>
          <p className="muted">Send reminders when successful scans continue to confirm open incidents. Choose a minimum interval between reminders; initial incident alerts are unaffected.</p>
        </div>
        <Bell className="muted-icon" size={20} />
      </div>
      <label className="switch-row notification-check">
        <input type="checkbox" checked={destinations.data?.incident_reminders_enabled ?? true} disabled={!canManage || destinations.isLoading || !!destinations.error || !!busy || passwordPrompt !== null} onChange={event => toggleIncidentReminders(event.currentTarget.checked)} aria-label="Send reminders for incidents that remain open" />
        <span><strong>{destinations.data?.incident_reminders_enabled === false ? 'Reminders off' : 'Reminders on'}</strong><small>The first successful follow-up may remind immediately; cadence limits later reminders. Incomplete, failed, canceled, and timed-out scans do not send reminders.</small></span>
      </label>
      <label className="notification-reminder-cadence">Reminder cadence
        <select aria-label="Reminder cadence" value={destinations.data?.incident_reminder_cadence ?? 'hourly'} disabled={!canManage || destinations.isLoading || !!destinations.error || !!busy || passwordPrompt !== null} onChange={event => changeIncidentReminderCadence(event.currentTarget.value as IncidentReminderCadence)}>
          <option value="every_scan">Every successful scan</option>
          <option value="hourly">No more than once per hour (default)</option>
          <option value="every_6_hours">No more than once every 6 hours</option>
          <option value="daily">No more than once per day</option>
        </select>
        <small>Cadence is tracked separately for each job and survives restarts.</small>
      </label>
      {reminderError && <div className="form-error save-feedback" role="alert"><AlertTriangle size={17} />{reminderError}</div>}
      {reminderFeedback && <div className="success-banner notification-panel-feedback" role="status"><Check size={17} />{reminderFeedback}</div>}
    </div>}

    {canManage && <div className="panel notification-create">
      <div className="panel-heading"><div><h2>Add destination</h2><p className="muted">Choose a notification service and enter its connection details. Credentials are never returned by the API.</p></div><ShieldCheck className="green-icon" size={20} /></div>
      <NotificationDestinationCreateForm create={scope.create} onCreated={() => client.invalidateQueries({ queryKey: scope.queryKey })} onTest={scope.test ? destination => scope.test!(destination.id) : undefined} />
    </div>}

    <div className="panel notification-list-panel">
      <div className="panel-heading"><div><h2>Configured destinations</h2><p className="muted">{scope.listDescription}</p></div><span className="pill blue">{status?.active ?? 0} active</span></div>
      {listFeedback && <div className="success-banner notification-panel-feedback" role="status"><Check size={17} />{listFeedback}</div>}
      {editUnavailable && <div className="notice warning notification-panel-feedback" role="status"><AlertTriangle size={16} /><span>{unavailableEditDestination ? 'This destination is no longer available for editing.' : 'This destination was removed in another session.'} Your draft is still here, but it cannot be saved. Choose Discard draft to remove it.</span><button type="button" className="text-button" onClick={() => setEdit(null)}>Discard draft</button></div>}
      {!canManage && <div className="notice notification-read-only" role="status"><LockKeyhole size={16} /><span>Notification destinations are managed by an administrator. You can review their availability and select them for jobs where permitted.</span></div>}
      {destinations.isLoading ? <div className="loading"><span className="spinner" />Loading destinations…</div> : destinations.error ? <ErrorNotice message="Could not load notification destinations." onRetry={() => destinations.refetch()} /> : destinations.data?.destinations.length ? <div className="notification-list">{destinations.data.destinations.map(destination => <DestinationRow key={destination.id} destination={destination} editing={canManage && !editUnavailable && edit?.id === destination.id ? editing : null} remoteChanged={!editUnavailable && edit?.id === destination.id && editState.remoteChanged} baseRevision={editState.baseRevision} busy={busy} canManage={canManage} scope={scope} onRedeliver={() => clearRowFeedback(destination.id)} onRedelivered={message => { reportRowMessage(destination.id, message); return client.invalidateQueries({ queryKey: scope.queryKey }) }} updateAlertSelected={selectedUpdateDestinations.includes(destination.id)} updateAlertsBusy={updateRoutingBusy} alertRoutings={alertRoutings} alertRoutingsBusy={alertRoutingBusy} onToggleAlertRouting={toggleAlertRouting} feedback={rowFeedback[destination.id]} onToggleUpdateAlerts={toggleUpdateRouting} onEdit={beginEdit} onCancel={() => setEdit(null)} onSave={saveEdit} onChange={editState.setDraft} onKeep={() => { editState.rebase(destination.revision ?? 0); clearRowFeedback(destination.id) }} onLoad={() => { editState.adopt(); clearRowFeedback(destination.id) }} onToggle={toggle} onDelete={remove} onTest={scope.test ? test : undefined} />)}</div> : <div className="inline-empty">No notification destinations are configured.</div>}
    </div>
    <p className="helper notification-footnote"><LockKeyhole size={13} /><span>URLs containing credentials are encrypted with the local notification key. Back up <code>notification.key</code> with <code>edgewatch.db</code>; losing it locks web-managed destinations until the key is restored (or a destination is deleted and recreated).</span></p>
    {passwordPrompt && <ActionDialog title={passwordPrompt.title} description={passwordPrompt.description} confirmLabel={passwordPrompt.confirmLabel} valueLabel="Account password" valueType="password" valueRequired autoComplete="current-password" onConfirm={value => resolvePassword(value)} onCancel={() => resolvePassword(null)} />}
  </section>
}

function incidentReminderCadenceLabel(cadence: IncidentReminderCadence) {
  switch (cadence) {
    case 'hourly': return 'once per hour'
    case 'every_6_hours': return 'once every 6 hours'
    case 'daily': return 'once per day'
    default: return 'every successful scan'
  }
}

// The update-alert checkboxes always follow the latest fetched routing, so a
// change saved in another session appears after the next refetch. A unit's
// routing that was never saved selects every existing destination; paused
// destinations remain selected and resume delivery if enabled later. The
// platform's selects none.
function selectedUpdateDestinationIds(data: NotificationDestinationsResponse | undefined, defaultsToAllDestinations: boolean) {
  if (!data) return []
  const routing = data.update_routing
  if (!routing?.configured) return defaultsToAllDestinations ? data.destinations.map(destination => destination.id) : []
  const available = new Set(data.destinations.map(destination => destination.id))
  return routing.destinations.filter(id => available.has(id))
}

function DestinationRow({ destination, editing, remoteChanged, baseRevision, busy, canManage, scope, onRedeliver, onRedelivered, updateAlertSelected, updateAlertsBusy, alertRoutings, alertRoutingsBusy, onToggleAlertRouting, feedback, onToggleUpdateAlerts, onEdit, onCancel, onSave, onChange, onKeep, onLoad, onToggle, onDelete, onTest }: { destination: NotificationDestination; editing: EditDraft | null; remoteChanged: boolean; baseRevision: number; busy: string; canManage: boolean; scope: NotificationScope; onRedeliver: () => void; onRedelivered: (message: string) => Promise<void>; updateAlertSelected: boolean; updateAlertsBusy: boolean; alertRoutings: { routing: AlertRouting; selected: string[] }[]; alertRoutingsBusy: boolean; onToggleAlertRouting: (routing: AlertRouting, destination: NotificationDestination, checked: boolean) => void; feedback?: DestinationFeedback; onToggleUpdateAlerts: (destination: NotificationDestination, checked: boolean) => void; onEdit: (destination: NotificationDestination) => void; onCancel: () => void; onSave: (event: FormEvent) => void; onChange: React.Dispatch<React.SetStateAction<EditDraft>>; onKeep: () => void; onLoad: () => void; onToggle: (destination: NotificationDestination) => void; onDelete: (destination: NotificationDestination) => void; onTest?: (destination: NotificationDestination) => void }) {
  const deployment = destination.read_only || destination.source === 'deployment'
  const [failedAlertsOpen, setFailedAlertsOpen] = useState(false)
  const rowRef = useRef<HTMLDivElement>(null)
  const messageRef = useRef<HTMLDivElement>(null)
  const focusMessage = useRef(false)
  // The failed alerts close with the last redelivery, and the pressed button
  // with them. Continue on the result, unless the user already moved on.
  useEffect(() => {
    if (!focusMessage.current || !feedback?.message) return
    focusMessage.current = false
    const active = document.activeElement
    if (!active || active === document.body || rowRef.current?.contains(active)) messageRef.current?.focus()
  }, [feedback])
  const failedAlerts = canManage && !deployment && scope.failedAlerts && (destination.terminal_failures ?? 0) > 0 ? scope.failedAlerts : undefined
  const replacingCredentials = editing ? credentialsFromNotificationDraft(editing.configuration) !== null : false
  return <div ref={rowRef} className={destination.locked ? 'notification-row locked' : 'notification-row'}>
    <div className="notification-row-main"><span className={deployment ? 'notification-icon deployment' : 'notification-icon'}>{deployment ? <Plug size={16} /> : <Send size={16} />}</span><div className="notification-meta"><strong title={destination.name}>{destination.name}</strong><span>{destination.provider || 'unknown provider'} · {deployment ? 'deployment configuration' : `revision ${destination.revision}`}</span></div>{canManage && <label className="notification-update-toggle"><input type="checkbox" checked={updateAlertSelected} disabled={updateAlertsBusy} onChange={event => onToggleUpdateAlerts(destination, event.currentTarget.checked)} aria-label={`${updateAlertSelected ? 'Disable' : 'Enable'} update alerts for ${destination.name}`} /><span><strong>Update alerts</strong><small title={`Release and upgrade alerts ${updateAlertSelected ? 'on' : 'off'}`}>{updateAlertSelected ? 'Alerts on' : 'Alerts off'}</small></span></label>}<div className="notification-state">{destination.locked ? <span className="pill amber"><LockKeyhole size={11} /> Locked</span> : deployment ? <span className="pill gray">Read-only</span> : <span className={destination.enabled ? 'pill green' : 'pill gray'}>{destination.enabled ? 'Enabled' : 'Paused'}</span>}</div></div>
    {canManage && !deployment && alertRoutings.length > 0 && <div className="notification-alert-toggles">{alertRoutings.map(({ routing, selected }) => {
      const on = selected.includes(destination.id)
      return <label key={routing.field} className="notification-alert-toggle"><input type="checkbox" checked={on} disabled={alertRoutingsBusy} onChange={event => onToggleAlertRouting(routing, destination, event.currentTarget.checked)} aria-label={`${on ? 'Disable' : 'Enable'} ${routing.label.toLowerCase()} for ${destination.name}`} /><span><strong>{routing.label}</strong><small title={`${routing.label} ${on ? 'on' : 'off'}`}>{on ? 'Alerts on' : 'Alerts off'}</small></span></label>
    })}</div>}
    {destination.locked && <div className="notification-lock"><AlertTriangle size={14} /> Credentials cannot be decrypted ({destination.error_code ?? 'key unavailable'}). Restore the key before editing or enabling it; if it cannot be recovered, remove and recreate this destination.</div>}
    <DeliveryHealth destination={destination} />
    {!deployment && editing && <form className="notification-edit" onSubmit={onSave}>
      {remoteChanged && <div className="notice warning"><AlertTriangle size={14} /><span role="status"><strong>This destination changed in another session.</strong> Your edits still use revision {baseRevision}; the latest values are revision {destination.revision}. The entered credentials stay in this form and are not read back from the server. Choose how to continue.</span><button type="button" className="text-button" onClick={onKeep}>Keep my edits</button><button type="button" className="text-button" onClick={onLoad}>Load theirs</button></div>}
      <label>Name<input value={editing.name} onChange={event => onChange({ ...editing, name: event.target.value })} maxLength={100} required /></label>
      <NotificationDestinationConfig idPrefix={`edit-${destination.id}`} draft={editing.configuration} onChange={configuration => onChange({ ...editing, configuration })} allowBlankURL />
      <p className="helper">Leave the advanced URL blank to keep the encrypted credentials. Choosing a provider and filling its fields replaces them completely.</p>
      {scope.keepPendingOnReplace && replacingCredentials && <label className="switch-row notification-check"><input type="checkbox" checked={editing.keepPending} onChange={event => onChange({ ...editing, keepPending: event.target.checked })} /><span><strong>Keep queued alerts</strong><small>Send the alerts queued or failed for the previous credentials with the new ones. Use this to repair a broken URL, not to change the recipient.</small></span></label>}
      <label className="switch-row notification-check"><input type="checkbox" checked={editing.enabled} onChange={event => onChange({ ...editing, enabled: event.target.checked })} /><span><strong>{editing.enabled ? 'Enabled' : 'Paused'}</strong><small>Saving creates a new destination revision.</small></span></label>
      <div className="notification-edit-actions"><button className="button primary" type="submit" disabled={busy === destination.id || remoteChanged}>Save changes</button><button className="button ghost" type="button" onClick={onCancel}>Cancel</button></div>
    </form>}
    {canManage && !deployment && !editing && <div className="notification-actions">{onTest && <button className="button ghost" type="button" onClick={() => onTest(destination)} disabled={destination.locked || busy === `test:${destination.id}`}><Send size={14} />{busy === `test:${destination.id}` ? 'Sending…' : 'Test'}</button>}<button className="button ghost" type="button" onClick={() => onToggle(destination)} disabled={destination.locked || busy === destination.id}>{destination.enabled ? 'Pause' : 'Enable'}</button><button className="button ghost" type="button" onClick={() => onEdit(destination)} disabled={destination.locked || busy === destination.id}><Pencil size={14} />Edit</button>{failedAlerts && <button className="button ghost" type="button" onClick={() => setFailedAlertsOpen(open => !open)} aria-expanded={failedAlertsOpen}><History size={14} />{failedAlertsOpen ? 'Hide failed alerts' : 'Failed alerts'}</button>}<button className="button ghost danger-text" type="button" onClick={() => onDelete(destination)} disabled={busy === destination.id}><Trash2 size={14} />Remove</button></div>}
    {failedAlerts && failedAlertsOpen && !editing && <NotificationFailedAlerts destinationID={destination.id} destinationName={destination.name} source={failedAlerts} queryKey={scope.queryKey} onRedeliver={onRedeliver} onRedelivered={message => { focusMessage.current = true; return onRedelivered(message) }} />}
    {feedback?.message && <div ref={messageRef} tabIndex={-1} className="success-banner destination-feedback save-feedback" role="status">{feedback.message}</div>}
    {feedback?.error && <div className="form-error destination-feedback save-feedback" role="alert">{feedback.error}</div>}
  </div>
}

function DeliveryHealth({ destination }: { destination: NotificationDestination }) {
  const pending = destination.pending ?? 0
  const retrying = destination.retrying ?? 0
  const deferrals = destination.deferrals ?? 0
  const terminal = destination.terminal_failures ?? 0
  const lastSuccess = destination.last_success_at ? formatDeliveryTime(destination.last_success_at) : ''
  const lastFailure = destination.last_failure_at ? formatDeliveryTime(destination.last_failure_at) : ''
  const failure = deliveryFailureLabel(destination)
  if (!pending && !retrying && !deferrals && !terminal && !lastSuccess && !lastFailure) return null
  return <div className="notification-health" role="status"><span className="notification-health-label">Delivery health</span>{pending > 0 && <span className="pill blue">{pending} pending</span>}{retrying > 0 && <span className="pill amber">{retrying} retrying</span>}{deferrals > 0 && <span className="pill amber">{deferrals} deferred</span>}{terminal > 0 && <span className="pill red">{terminal} terminal failure{terminal === 1 ? '' : 's'}</span>}{lastSuccess && <span className="notification-health-detail">Last success {lastSuccess}</span>}{lastFailure && <span className="notification-health-detail">Last failure {lastFailure}{failure ? ` · ${failure}` : ''}</span>}</div>
}

function formatDeliveryTime(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'unknown time' : formatDateTime(date)
}
