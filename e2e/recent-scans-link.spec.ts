import { expect, test, type Page } from '@playwright/test'
import type { Job } from '../src/types'
import type { ScanSummary, Unit } from '../src/generated/api-types'
import { mockConsole } from './mock-console'

const monitoredJob: Job = {
  id: 'job-1', revision: 1, enabled: true, archived: false, security_hash: 'fixture-security-hash',
  created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z',
  job: { name: 'Flapping monitor', schedule: '0 * * * *', timezone: 'UTC', targets: ['192.0.2.10'], max_expanded_hosts: 256, tcp: { ports: '443,8443', mode: 'connect', service_detection: false, engine: 'nmap' }, timing: 'balanced', timeout: '1h', baseline_samples: 2, change_confirmations: 1 },
  baseline: { status: 'stalled', stalled_reason: 'not_converged', samples: 1, attempts: 24, incomplete_attempts: 0 },
  scan_budget: { exceeded: false },
  scan_cycle: null,
  monitoring: {
    availability: 'available', history_available: true, activity: 'none', schedule_state: 'scheduled', next_run_at: null, timezone: 'UTC',
    latest_attempt: null, latest_successful_scan: null, cycle_in_progress: false, cycle_completed_units: 0, cycle_total_units: 0,
    attention_reason: 'baseline_not_converged',
  },
}
const scans: ScanSummary[] = Array.from({ length: 24 }, (_, index) => ({
  id: `scan-${index + 1}`, job_id: 'job-1', job: 'Flapping monitor', status: 'success', config_hash: 'fixture-security-hash',
  started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:00:01Z',
}))
const latestResults: Unit[] = Array.from({ length: 10 }, (_, index) => ({
  target: `192.0.2.${index + 1}`, protocol: 'tcp', addresses: [`192.0.2.${index + 1}`], ports: [{ port: 443, state: 'open' }],
}))

/** Serve the job. The latest scan's results wait for resultsGate. */
async function mockFlappingJob(page: Page, resultsGate: Promise<void> = Promise.resolve()) {
  await mockConsole(page, 'administrator')
  await page.route('**/api/v1/jobs**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '')
    if (route.request().method() !== 'GET') return route.fallback()
    if (path === '/jobs') return route.fulfill({ json: { jobs: [monitoredJob] } })
    if (path === '/jobs/job-1') return route.fulfill({ json: monitoredJob })
    if (path === '/jobs/job-1/scans') return route.fulfill({ json: { scans, pagination: { limit: 50, offset: 0, total: scans.length, has_more: false, next_offset: null } } })
    if (path === '/jobs/job-1/scans/scan-1/results') {
      await resultsGate
      return route.fulfill({ json: { results: latestResults, pagination: { limit: 10, offset: 0, total: latestResults.length, has_more: false, next_offset: null } } })
    }
    return route.fallback()
  })
}

const recentScans = (page: Page) => page.getByRole('region', { name: 'Recent scans' })

/** A host in the latest scan's results, which are listed above the panel. */
const resultOf = (page: Page, address: string) => page.locator('.overview-results').getByText(address, { exact: true }).first()

/** The panel has focus and starts at the top of the viewport. */
async function expectAtRecentScans(page: Page) {
  await expect(recentScans(page)).toBeFocused()
  await expect.poll(async () => Math.abs((await recentScans(page).boundingBox())!.y), { message: 'distance of the panel from the top of the viewport' }).toBeLessThanOrEqual(2)
}

test('Review recent scan evidence moves to the Recent scans panel on the same page (#1920)', async ({ page }) => {
  await mockFlappingJob(page)
  await page.goto('/jobs?filter=attention')
  await expect(page.getByText('Needs attention · Consecutive scans differ')).toBeVisible()
  await page.getByRole('link', { name: 'Flapping monitor' }).click()

  await expect(page.getByText('Consecutive scans differ, so no baseline has formed yet.')).toBeVisible()
  await expect(resultOf(page, '192.0.2.10')).toBeVisible()
  const link = page.getByRole('link', { name: 'Review recent scan evidence →' })
  await expect(recentScans(page)).not.toBeInViewport()
  await link.click()
  await expect(page).toHaveURL(/\/jobs\/job-1#recent-scans$/)
  await expectAtRecentScans(page)

  // The address already names the panel when the link is followed again.
  await link.focus()
  await page.keyboard.press('Enter')
  await expectAtRecentScans(page)

  // Tab continues with the panel's own controls.
  await page.keyboard.press('Tab')
  await expect(recentScans(page).getByRole('button').first()).toBeFocused()

  // The link keeps the job list's filter for the way back.
  await page.getByRole('link', { name: '← Jobs' }).click()
  await expect(page).toHaveURL(/\/jobs\?filter=attention$/)
})

test('a #recent-scans address moves to the panel when the page opens (#1920)', async ({ page }) => {
  let releaseResults!: () => void
  await mockFlappingJob(page, new Promise(resolve => { releaseResults = resolve }))
  await page.goto('/jobs/job-1#recent-scans')
  await expectAtRecentScans(page)

  // The results above the panel arrive later and make the page longer.
  await expect(resultOf(page, '192.0.2.7')).toHaveCount(0)
  releaseResults()
  await expect(resultOf(page, '192.0.2.7')).toBeVisible()
  await expectAtRecentScans(page)

  // Returning from another page finds the job in the cache, so the panel is
  // there at once, together with the console's own focus move.
  await page.getByRole('link', { name: '← Jobs' }).click()
  await expect(page.getByRole('heading', { name: 'Jobs', exact: true })).toBeVisible()
  await page.goBack()
  await expect(page).toHaveURL(/\/jobs\/job-1#recent-scans$/)
  await expectAtRecentScans(page)
})
