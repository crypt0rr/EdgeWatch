export type BaselineStatusInfo = {
  status: string
  samples?: number
  incomplete_attempts?: number
  /** Why a `stalled` baseline does not form: `incomplete` or `not_converged`. */
  stalled_reason?: string
}

export type BaselinePresentation = {
  /** `complete` means an active baseline, including one whose scope is updating. */
  status: 'complete' | 'stalled' | 'learning'
  label: 'Ready' | 'Ready (updating scope)' | 'Stalled' | 'Not converging' | 'Learning'
  tone: 'green' | 'red' | 'amber'
  marker: '●' | '⚠' | '◌'
}

/**
 * Complete scans keep differing, so no baseline forms although learning
 * continues. Any other stalled baseline misses coverage; a server that does
 * not report a reason only knows that kind.
 */
export function baselineNotConverging(baseline: BaselineStatusInfo) {
  return baseline.status === 'stalled' && baseline.stalled_reason === 'not_converged'
}

/** Keep baseline state labels and emphasis consistent across the application. */
export function baselinePresentation(baseline: BaselineStatusInfo): BaselinePresentation {
  if (baseline.status === 'complete') return { status: 'complete', label: 'Ready', tone: 'green', marker: '●' }
  // The API reports "updating" while an existing baseline is still keyed to an
  // older spelling of the job's scope (for example ports "443,80"). It stays
  // fully in effect until the next finalized scan or job save re-keys it.
  if (baseline.status === 'updating') return { status: 'complete', label: 'Ready (updating scope)', tone: 'green', marker: '●' }
  if (baselineNotConverging(baseline)) return { status: 'stalled', label: 'Not converging', tone: 'red', marker: '⚠' }
  if (baseline.status === 'stalled') return { status: 'stalled', label: 'Stalled', tone: 'red', marker: '⚠' }
  return { status: 'learning', label: 'Learning', tone: 'amber', marker: '◌' }
}
