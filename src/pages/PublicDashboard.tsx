import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Globe2, LockKeyhole, ShieldCheck } from 'lucide-react'
import { APIError, getPublicDashboard, getPublicDashboardConfig, listHosts, listJobs, savePublicDashboardConfig } from '../api'
import type { PublicDashboardConfig } from '../api'
import { ActionDialog } from '../components/ActionDialog'
import { Pagination } from '../components/Pagination'
import { ErrorNotice } from '../components/ErrorNotice'
import { formatDateTime } from '../format'
import { hostSearchValidationMessage } from '../hostSearch'
import { useDraftNavigation } from '../hooks/useDraftNavigation'
import { useServerDraft } from '../hooks/useServerDraft'
import { useDebouncedValue } from '../useDebouncedValue'

const PUBLIC_TITLE_MAX_LENGTH = 120
const PUBLIC_INTRODUCTION_MAX_LENGTH = 500
// A longer list of selected hosts starts folded, so that the host search stays
// in reach.
const PUBLIC_SELECTION_OPEN_MAX = 20

export function limitUnicode(value: string, maximum: number) {
  return Array.from(value).slice(0, maximum).join('')
}

// The public page shows the introduction as one paragraph and the API rejects
// line breaks, so typed or pasted line breaks become spaces.
export function singleLine(value: string) {
  return value.replace(/[\r\n]+/g, ' ')
}

/**
 * The administrators' public status settings. `publicSlug` is the unit's slug
 * when several business units exist: the unit's page is then at
 * /public/<slug>. Without it the preview opens the legacy /public page.
 */
export function PublicDashboardAdmin({ publicSlug }: { publicSlug?: string } = {}) {
  const client = useQueryClient()
  const [hostOffset, setHostOffset] = useState(0)
  const [hostSearch, setHostSearch] = useState('')
  const hostSearchInputRef = useRef<HTMLInputElement>(null)
  const debouncedHostSearch = useDebouncedValue(hostSearch)
  const query = debouncedHostSearch.trim()
  const searchMessage = hostSearchValidationMessage(hostSearch)
  const searchSettled = hostSearch === debouncedHostSearch
  const showHostResults = searchSettled && !searchMessage
  const config = useQuery({ queryKey: ['public-dashboard-config'], queryFn: getPublicDashboardConfig })
  const hosts = useQuery({
    queryKey: ['hosts', 'public-picker', query, hostOffset],
    queryFn: () => listHosts({ limit: 100, offset: hostOffset, q: query || undefined }),
    enabled: showHostResults,
  })
  // The inventory names a host's job only on the row it shows for the address,
  // so the names of the selected jobs come from the job list.
  const jobs = useQuery({ queryKey: ['jobs', true], queryFn: () => listJobs(true) })
  const jobsByID: PublicJobs = new Map(jobs.data?.jobs.map(job => [job.id, { name: job.job.name, archived: job.archived }]))
  const fallback: PublicDraft = { enabled: false, title: 'EdgeWatch public status', introduction: '', hosts: [], updated_at: '' }
  const server = config.data ? { enabled: config.data.enabled, title: config.data.title, introduction: config.data.introduction, hosts: config.data.hosts, updated_at: config.data.updated_at } : fallback
  const { draft, setDraft, baseRevision, hasDraft, remoteChanged, rebase, adopt, markSaved } = useServerDraft<PublicDraft, PublicDraft, string>(server, server.updated_at)
  const feedbackRef = useRef<HTMLDivElement>(null)
  const hostPickerStatus = searchMessage
    ? searchMessage
    : !searchSettled
      ? 'Searching hosts…'
      : hosts.isLoading
        ? 'Loading hosts…'
        : hosts.error
          ? 'Host search results could not be loaded.'
          : hosts.data
            ? `${hosts.data.pagination.total} host${hosts.data.pagination.total === 1 ? '' : 's'} ${query ? `${hosts.data.pagination.total === 1 ? 'matches' : 'match'} “${query}”` : 'in the inventory'} · ${draft.hosts.length} selected for publication.`
            : 'Loading hosts…'
  function clearHostSearch() {
    setHostSearch('')
    setHostOffset(0)
    hostSearchInputRef.current?.focus()
  }
  // A stale save keeps its pinned revision and draft. The GET after a 409
  // supplies the current revision; administrators can then rebase or adopt.
  const save = useMutation({ mutationFn: () => savePublicDashboardConfig({ ...draft, updated_at: baseRevision, hosts: draft.hosts.map(({ job_id, address }) => ({ job_id, address })) }), onSuccess: value => { client.setQueryData(['public-dashboard-config'], value); markSaved(); void client.invalidateQueries({ queryKey: ['public-dashboard-config'] }) }, onError: async error => { if (isConflict(error)) await client.invalidateQueries({ queryKey: ['public-dashboard-config'] }) } })
  const { discardNavigation, confirmDiscard, cancelDiscard } = useDraftNavigation({
    dirty: hasDraft && !samePublicSettings(draft, server),
    saving: save.isPending,
    allowDestination: discardsPublicDraft,
  })
  useEffect(() => {
    if (save.isSuccess || save.error) feedbackRef.current?.scrollIntoView?.({ block: 'nearest' })
  }, [save.isSuccess, save.error])
  if (config.isLoading) return <div className="loading"><span className="spinner" />Loading public view…</div>
  if (config.error || !config.data) return <section className="page"><div className="page-heading"><div><p className="eyebrow">Administration</p><h1>Public status</h1><p className="muted">Publish a small, unauthenticated highlights page for explicitly selected hosts.</p></div><Globe2 className="muted-icon" size={24} /></div><ErrorNotice message="Could not load the public-status configuration. Nothing was changed." onRetry={() => config.refetch()} /></section>
  const pickerHosts = showHostResults ? hosts.data?.hosts ?? [] : []
  const activeHosts = pickerHosts.filter(host => !host.archived)
  const archivedHosts = pickerHosts.filter(host => host.archived)
  return <section className="page"><div className="page-heading"><div><p className="eyebrow">Administration</p><h1>Public status</h1><p className="muted">Publish a small, unauthenticated highlights page for explicitly selected hosts.</p></div><Globe2 className="muted-icon" size={24} /></div>{remoteChanged && <div className="notice warning public-status-conflict" role="status"><span><strong>Another administrator saved the public view while you were editing.</strong> Your draft remains in the form. Review the latest saved settings before choosing which version to keep.</span><PublicStatusConflictReview config={config.data} jobs={jobsByID} /><div className="heading-actions"><button type="button" className="button secondary" disabled={save.isPending} onClick={() => rebase()}>Keep my edits and use the latest revision</button><button type="button" className="text-button" disabled={save.isPending} onClick={adopt}>Load theirs</button></div></div>}{hasDraft && remoteChanged && isConflict(save.error) && <p className="notice" role="status">Your save was refused because the settings changed. Your edits are still here; choose whether to keep them or load the current version.</p>}<div className="legacy-banner"><LockKeyhole size={17} /><span><strong>Exposure warning.</strong> Published ports and ownership metadata are visible without a login. Private addresses never trigger an external registry lookup.</span></div><div className="panel"><div className="settings-form"><label className="checkbox-label" htmlFor="public-status-enabled"><input id="public-status-enabled" type="checkbox" checked={draft.enabled} onChange={event => setDraft(value => ({ ...value, enabled: event.target.checked }))} /><span>Enable public status page</span></label><label>Title<input value={draft.title} onChange={event => setDraft(value => ({ ...value, title: limitUnicode(event.target.value, PUBLIC_TITLE_MAX_LENGTH) }))} /></label><label>Introduction<textarea value={draft.introduction} onChange={event => setDraft(value => ({ ...value, introduction: limitUnicode(singleLine(event.target.value), PUBLIC_INTRODUCTION_MAX_LENGTH) }))} rows={3} /><small>Shown as one paragraph. Line breaks are not allowed and become spaces.</small></label></div></div><div className="panel"><div className="panel-heading"><div><h2>Published hosts</h2><p className="muted">The search only filters the inventory. Check individual hosts; selections on other pages stay in your draft until you save.</p></div><ShieldCheck className="muted-icon" size={20} /></div><PublicSelectedHosts hosts={draft.hosts} jobs={jobsByID} onRemove={removed => setDraft(value => ({ ...value, hosts: value.hosts.filter(item => !isSamePublicHost(item, removed)) }))} /><div className="public-picker-search"><label htmlFor="public-host-search">Search hosts by address, DNS name, target, job, service, product, or port</label><div className="public-picker-search-control"><input ref={hostSearchInputRef} id="public-host-search" type="search" value={hostSearch} onChange={event => { setHostSearch(event.target.value); setHostOffset(0) }} aria-describedby="public-host-search-help" placeholder="Address, DNS name, target, job, service, product, or port" />{hostSearch && <button type="button" className="button secondary" onClick={clearHostSearch}>Clear search</button>}</div><p id="public-host-search-help" className="muted public-picker-search-help">Type at least 3 characters to search. Searching never selects or saves hosts.</p></div><p className="public-picker-count" role="status" aria-live="polite" aria-atomic="true">{hostPickerStatus}</p>{searchMessage ? null : !searchSettled ? <div className="loading" aria-hidden="true"><span className="spinner" />Searching hosts…</div> : hosts.isLoading ? <div className="loading" aria-hidden="true"><span className="spinner" />Loading hosts…</div> : hosts.error ? <ErrorNotice message="Could not load scanned hosts." onRetry={() => hosts.refetch()} /> : hosts.data?.pagination.total === 0 ? <div className="inline-empty public-picker-empty"><p>{query ? `No hosts match “${query}”.` : 'No hosts have been scanned yet.'}</p>{query && <button type="button" className="button secondary" onClick={clearHostSearch}>Clear search</button>}</div> : <>{pickerHosts.length ? <>{activeHosts.length ? <PublicHostPickerGroup title="Active jobs" description="Hosts from scheduled, paused, or newly configured jobs." hosts={activeHosts} jobs={jobsByID} draft={draft} onChange={setDraft} /> : <div className="inline-empty">No hosts from active jobs.</div>}{archivedHosts.length ? <PublicHostPickerGroup title="Archived jobs" description="Historical host results retained from archived jobs." hosts={archivedHosts} jobs={jobsByID} draft={draft} onChange={setDraft} /> : null}</> : <div className="inline-empty public-picker-empty">No hosts on this page. Use Previous to return to earlier results.</div>}<Pagination page={hosts.data?.pagination} label="Host search results pagination" onChange={setHostOffset} /></>}</div><div className="public-save-controls"><div className="heading-actions"><button type="button" className="button primary" disabled={save.isPending || (remoteChanged && isConflict(save.error))} onClick={() => save.mutate()}>{save.isPending ? 'Saving…' : 'Save public view'}</button><a className="button secondary" href={publicSlug ? `/public/${encodeURIComponent(publicSlug)}` : '/public'} target="_blank" rel="noreferrer">Preview public page ↗</a></div>{save.isSuccess && <div ref={feedbackRef} className="success-banner save-feedback" role="status" tabIndex={-1}>Public view saved.</div>}{save.error && <div ref={feedbackRef} className="save-feedback" tabIndex={-1}><ErrorNotice message={isConflict(save.error) ? 'The current settings changed. Review them above, then keep your edits or load theirs.' : save.error instanceof Error ? save.error.message : 'Could not save public view.'} retryLabel="Try again" onRetry={() => save.mutate()} /></div>}</div>
    {discardNavigation && <ActionDialog title="Discard unsaved changes?" description="Your changes to the public status page are not saved. Leave this page and discard them?" confirmLabel="Discard changes" destructive onConfirm={confirmDiscard} onCancel={cancelDiscard} />}
  </section>
}

type PublicHostSelection = PublicDashboardConfig['hosts'][number]
type PublicJobs = Map<string, { name: string; archived: boolean }>

function isSamePublicHost(left: PublicHostSelection, right: PublicHostSelection) {
  return left.job_id === right.job_id && left.address === right.address
}

/** Every way out of the page loses its draft. */
function discardsPublicDraft() {
  return false
}

/** Hosts are a set: selecting a host again after removing it changes only their order. */
function samePublicSettings(left: PublicDraft, right: PublicDraft) {
  if (left.enabled !== right.enabled || left.title !== right.title || left.introduction !== right.introduction || left.hosts.length !== right.hosts.length) return false
  const key = (host: PublicHostSelection) => `${host.job_id} ${host.address}`
  const hosts = new Set(right.hosts.map(key))
  return left.hosts.every(host => hosts.has(key(host)))
}

function publicJobLabel(jobs: PublicJobs, jobID: string) {
  return jobs.get(jobID)?.name ?? (jobID ? `job ${jobID}` : 'Legacy scan')
}

/**
 * Every host in the draft, with its job. The inventory below shows an address
 * once, with the job that saw it last, and only while scans of it are retained:
 * a selection can therefore have no row there, and is removed here.
 */
function PublicSelectedHosts({ hosts, jobs, onRemove }: { hosts: PublicHostSelection[]; jobs: PublicJobs; onRemove: (host: PublicHostSelection) => void }) {
  const [open, setOpen] = useState(hosts.length <= PUBLIC_SELECTION_OPEN_MAX)
  const listRef = useRef<HTMLUListElement>(null)
  const summaryRef = useRef<HTMLElement>(null)
  const removedIndexRef = useRef<number | null>(null)
  // The button that had the focus leaves with its row: continue on the row that
  // took its place, or on the summary after the last one.
  useEffect(() => {
    if (removedIndexRef.current === null) return
    const buttons = listRef.current?.querySelectorAll('button') ?? []
    const target = buttons[Math.min(removedIndexRef.current, buttons.length - 1)] ?? summaryRef.current
    removedIndexRef.current = null
    target?.focus()
  }, [hosts])
  return <details className="public-selected-hosts" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary ref={summaryRef}>Selected for publication ({hosts.length})</summary>
    {hosts.length
      ? <ul ref={listRef}>{hosts.map((host, index) => {
          const job = publicJobLabel(jobs, host.job_id)
          return <li key={`${host.job_id}-${host.address}`}>
            <span><strong>{host.address}</strong>{jobs.get(host.job_id)?.archived && <span className="pill gray public-picker-archived">Archived</span>}<small>{job}</small></span>
            <button type="button" className="text-button" aria-label={`Remove ${host.address} of ${job}`} onClick={() => { removedIndexRef.current = index; onRemove(host) }}>Remove</button>
          </li>
        })}</ul>
      : <p className="muted">No hosts are selected.</p>}
  </details>
}

function PublicStatusConflictReview({ config, jobs }: { config: PublicDashboardConfig; jobs: PublicJobs }) {
  return <details className="public-status-current-settings">
    <summary>Review latest saved settings</summary>
    <div className="public-status-current-settings-body">
      <p>The editable fields still contain your draft.</p>
      <dl>
        <div><dt>Public page</dt><dd>{config.enabled ? 'Enabled' : 'Disabled'}</dd></div>
        <div><dt>Title</dt><dd>{config.title || 'No title'}</dd></div>
        <div><dt>Introduction</dt><dd>{config.introduction || 'None'}</dd></div>
      </dl>
      <div>
        <strong>Published hosts ({config.hosts.length})</strong>
        {config.hosts.length
          ? <ul>{config.hosts.map(host => <li key={`${host.job_id}-${host.address}`}>{host.address} · {publicJobLabel(jobs, host.job_id)}</li>)}</ul>
          : <p>None</p>}
      </div>
    </div>
  </details>
}

function PublicHostPickerGroup({ title, description, hosts, jobs, draft, onChange }: { title: string; description: string; hosts: Awaited<ReturnType<typeof listHosts>>['hosts']; jobs: PublicJobs; draft: PublicDraft; onChange: React.Dispatch<React.SetStateAction<PublicDraft>> }) {
  return <section className="public-picker-group" aria-labelledby={`public-picker-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`}><div className="public-picker-heading"><div><h3 id={`public-picker-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`}>{title}</h3><p className="muted">{description}</p></div><span className="pill gray">{hosts.length} host{hosts.length === 1 ? '' : 's'}</span></div><div className="public-picker">{hosts.map((host, index) => { const selected = draft.hosts.some(item => item.job_id === host.job_id && item.address === host.address); const otherJobs = draft.hosts.filter(item => item.address === host.address && item.job_id !== (host.job_id ?? '')).map(item => publicJobLabel(jobs, item.job_id)); const selectable = Boolean(host.job_id) && (!host.archived || selected); const checkboxID = `public-host-${host.job_id ?? 'legacy'}-${host.address}-${index}`; return <label className={selectable ? 'public-picker-row' : 'public-picker-row disabled'} htmlFor={checkboxID} key={`${host.job_id ?? 'legacy'}-${host.address}`}><input id={checkboxID} type="checkbox" checked={selected} disabled={!selectable} onChange={event => onChange(value => ({ ...value, hosts: event.target.checked ? [...value.hosts, { job_id: host.job_id!, address: host.address }] : value.hosts.filter(item => !(item.job_id === host.job_id && item.address === host.address)) }))} /><span><strong>{host.address}</strong>{host.archived && <span className="pill gray public-picker-archived">Archived</span>}<small>{host.job || 'Legacy scan'} · {host.open_ports} open · scanned {formatDateTime(host.scanned_at)}{!host.job_id ? ' · recreate this host in a web-managed job to publish it' : host.archived ? ' · unarchive the job to publish this host again' : ''}{otherJobs.length ? ` · already selected for ${otherJobs.join(', ')}` : ''}</small></span></label> })}</div></section>
}

type PublicDraft = { enabled: boolean; title: string; introduction: string; hosts: Awaited<ReturnType<typeof getPublicDashboardConfig>>['hosts']; updated_at: string }

function isConflict(error: unknown) {
  return error instanceof APIError && error.code === 'conflict'
}

/** `slug` selects a business unit's page (/public/<slug>); without it the default unit's page is shown. */
export function PublicDashboard({ slug }: { slug?: string } = {}) {
  const dashboard = useQuery({ queryKey: ['public-dashboard', slug ?? ''], queryFn: () => getPublicDashboard(slug), retry: false })
  if (dashboard.isLoading) return <div className="public-page loading"><span className="spinner" />Loading public status…</div>
  if (dashboard.error || !dashboard.data) {
    const message = dashboard.error instanceof APIError && dashboard.error.code === 'rate_limited'
      ? 'Public status is temporarily rate limited. Please try again shortly.'
      : dashboard.error instanceof APIError && dashboard.error.code === 'public_disabled'
        ? 'This status page is not enabled by the administrator.'
        : 'The public status page could not be loaded. Please try again shortly.'
    return <main className="public-page"><div className="public-empty"><h1>Public status unavailable</h1><p>{message}</p><a className="button secondary" href="/login">Administrator sign in</a></div></main>
  }
  const value = dashboard.data
  return <main className="public-page"><div className="public-header"><div><p className="eyebrow">EdgeWatch</p><h1>{value.title}</h1>{value.introduction && <p className="muted">{value.introduction}</p>}</div><span className="public-updated">Updated {formatDateTime(value.updated_at)}</span></div><div className="public-host-grid">{value.hosts.map(host => <article className="public-host-card" key={`${host.job}-${host.address}`}><div className="public-host-heading"><div><h2 title={host.address}>{host.address}</h2><p title={host.job}>{host.job}</p></div><span className={host.public ? 'pill blue' : 'pill gray'}>{host.public ? 'Public IP' : 'Private IP'}</span></div>{host.last_successful_scan && <small className="muted">Last successful scan {formatDateTime(host.last_successful_scan)}</small>}<div className="public-port-summary"><strong>{host.open_ports?.length ?? 0}</strong><span>confirmed open ports</span><strong>{host.open_filtered_ports?.length ?? 0}</strong><span>open|filtered</span></div>{host.open_ports?.length ? <div className="public-port-list">{host.open_ports.map(port => <span key={`${port.protocol}-${port.port}`}><code>{port.port}/{port.protocol}</code>{port.service || ''}</span>)}</div> : <p className="muted">No confirmed open ports in the latest successful scan.</p>}{host.rdap && <div className="public-rdap"><Globe2 size={15} /><span>{host.rdap.network_name || host.rdap.organizations?.join(', ') || host.rdap.country || host.rdap.status}</span></div>}</article>)}</div>{!value.hosts.length && <div className="public-empty"><h2>No hosts published</h2><p>The administrator has not selected any hosts for public display.</p></div>}<footer>EdgeWatch · monitoring highlights only · <a href="/login">Admin sign in</a></footer></main>
}
