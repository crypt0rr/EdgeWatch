import { describe, expect, it } from 'vitest'
import { baselineNotConverging, baselinePresentation } from './baseline'

describe('baseline presentation', () => {
  it('distinguishes ready, stalled, and learning states', () => {
    expect(baselinePresentation({ status: 'complete' })).toMatchObject({ status: 'complete', label: 'Ready', tone: 'green', marker: '●' })
    expect(baselinePresentation({ status: 'stalled', incomplete_attempts: 2 })).toMatchObject({ status: 'stalled', label: 'Stalled', tone: 'red', marker: '⚠' })
    expect(baselinePresentation({ status: 'learning', samples: 1 })).toMatchObject({ status: 'learning', label: 'Learning', tone: 'amber', marker: '◌' })
  })

  it('names a stalled baseline by its reason and keeps the older label without one', () => {
    expect(baselinePresentation({ status: 'stalled', stalled_reason: 'not_converged' })).toMatchObject({ status: 'stalled', label: 'Not converging', tone: 'red', marker: '⚠' })
    expect(baselinePresentation({ status: 'stalled', stalled_reason: 'incomplete' })).toMatchObject({ status: 'stalled', label: 'Stalled' })
    expect(baselineNotConverging({ status: 'stalled', stalled_reason: 'not_converged' })).toBe(true)
    expect(baselineNotConverging({ status: 'stalled', stalled_reason: 'incomplete' })).toBe(false)
    expect(baselineNotConverging({ status: 'stalled' })).toBe(false)
    expect(baselineNotConverging({ status: 'collecting' })).toBe(false)
  })

  it('presents a baseline whose stored scope is being updated as active', () => {
    // The API reports "updating" while an existing baseline is still keyed to
    // a legacy spelling of the job's scope. The baseline is fully in effect.
    expect(baselinePresentation({ status: 'updating', samples: 0 })).toMatchObject({ status: 'complete', label: 'Ready (updating scope)', tone: 'green', marker: '●' })
  })
})
