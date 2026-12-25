import { expect, test } from '@playwright/test'
import { mockConsole } from './mock-console'

test.describe('load and save error recovery (#982)', () => {
  test.beforeEach(async ({}, testInfo) => {
    test.skip(testInfo.project.name !== 'desktop', 'These checks control their own viewport sizes.')
  })

  test('the hosts load error appears quickly, is styled, and can be retried', async ({ page }) => {
    await mockConsole(page)
    let requests = 0
    await page.route('**/api/v1/hosts**', async route => {
      if (route.request().method() !== 'GET') return route.fallback()
      requests += 1
      if (requests === 1) {
        await route.fulfill({ status: 503, json: { error: { code: 'unavailable', message: 'temporarily unavailable' } } })
        return
      }
      await route.fulfill({ json: { hosts: [], pagination: { limit: 50, offset: 0, total: 0, has_more: false, next_offset: null } } })
    })

    await page.goto('/hosts')
    const alert = page.getByRole('alert')
    await expect(alert).toContainText('Could not load scanned hosts.')
    expect(requests).toBe(1)
    await expect(alert).toHaveCSS('border-top-width', '1px')
    await expect(alert).not.toHaveCSS('background-color', 'rgba(0, 0, 0, 0)')
    await alert.getByRole('button', { name: 'Retry' }).click()
    await expect(page.getByRole('heading', { name: 'Scanned hosts' })).toBeVisible()
    expect(requests).toBe(2)
  })

  test('save failures remain visible by the scanner-profile controls', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 })
    const mock = await mockConsole(page)
    mock.failNext('profile-create')
    await page.goto('/scanner-profiles')
    await page.getByLabel('Name').fill('review-feedback-profile')
    await page.getByLabel('Password confirmation').fill('fixture-password')
    await page.getByRole('button', { name: 'Create profile' }).click()
    const alert = page.getByRole('alert').filter({ hasText: 'fixture profile-create failed' })
    await expect(alert).toBeVisible()
    await expect(alert).toBeInViewport()
  })

  test('save failures remain visible by the scanner-profile controls on a phone', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    const mock = await mockConsole(page)
    mock.failNext('profile-create')
    await page.goto('/scanner-profiles')
    await page.getByLabel('Name').fill('review-feedback-profile')
    await page.getByLabel('Password confirmation').fill('fixture-password')
    await page.getByRole('button', { name: 'Create profile' }).click()
    const alert = page.getByRole('alert').filter({ hasText: 'fixture profile-create failed' })
    await expect(alert).toBeVisible()
    await expect(alert).toBeInViewport()
  })

  test('public-status save feedback is visible next to its action', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    const mock = await mockConsole(page)
    mock.failNext('public-dashboard')
    await page.goto('/public-dashboard')
    await page.getByRole('button', { name: 'Save public view' }).click()
    const alert = page.getByRole('alert').filter({ hasText: 'fixture public-dashboard failed' })
    await expect(alert).toBeVisible()
    await expect(alert).toBeInViewport()
  })

  test('public-status save feedback is visible next to its action on desktop', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 })
    const mock = await mockConsole(page)
    mock.failNext('public-dashboard')
    await page.goto('/public-dashboard')
    await page.getByRole('button', { name: 'Save public view' }).click()
    const alert = page.getByRole('alert').filter({ hasText: 'fixture public-dashboard failed' })
    await expect(alert).toBeVisible()
    await expect(alert).toBeInViewport()
  })

  test('the startup connection screen retries automatically when service status returns', async ({ page }) => {
    await mockConsole(page)
    let statusRequests = 0
    let available = false
    await page.route('**/api/v1/setup/status', async route => {
      statusRequests += 1
      if (!available) {
        await route.fulfill({ status: 503, json: { error: { code: 'unavailable', message: 'temporarily unavailable' } } })
        return
      }
      await route.fallback()
    })

    await page.goto('/login')
    await expect(page.getByRole('heading', { name: 'EdgeWatch is not responding' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Reload status' })).toBeVisible()
    available = true
    await expect(page.getByRole('heading', { name: 'Good day, administrator' })).toBeVisible({ timeout: 20_000 })
    expect(statusRequests).toBeGreaterThanOrEqual(2)
  })

  test('the startup screen names a request limit and opens automatically after it', async ({ page }) => {
    // The test skips the minute of Retry-After, so a slow run has time to see
    // the notice before the page opens.
    await page.clock.install()
    await mockConsole(page)
    let statusRequests = 0
    await page.route('**/api/v1/setup/status', async route => {
      statusRequests += 1
      if (statusRequests === 1) {
        await route.fulfill({ status: 429, headers: { 'Retry-After': '60' }, json: { error: { code: 'rate_limited', message: 'setup status requests are temporarily rate limited' } } })
        return
      }
      await route.fallback()
    })

    await page.goto('/login')
    await expect(page.getByRole('heading', { name: 'Too many requests' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible()
    await expect(page.getByText('EdgeWatch is not responding')).toHaveCount(0)
    await page.clock.fastForward(61_000)
    await expect(page.getByRole('heading', { name: 'Good day, administrator' })).toBeVisible({ timeout: 20_000 })
    expect(statusRequests).toBeGreaterThanOrEqual(2)
  })

  test('a transient first session request recovers to the requested page', async ({ page }) => {
    await mockConsole(page)
    let sessionRequests = 0
    await page.route('**/api/v1/auth/session', async route => {
      sessionRequests += 1
      if (sessionRequests === 1) {
        await route.fulfill({ status: 503, json: { error: { code: 'unavailable', message: 'temporarily unavailable' } } })
        return
      }
      await route.fallback()
    })

    await page.goto('/jobs')
    await expect(page.getByRole('heading', { name: 'Jobs', level: 1 })).toBeVisible({ timeout: 10_000 })
    await expect(page.locator('#primary-navigation')).toBeVisible()
    expect(sessionRequests).toBeGreaterThanOrEqual(2)
    await expect(page).toHaveURL(/\/jobs$/)
  })

  test('a page render failure leaves navigation available and offers recovery', async ({ page }) => {
    await mockConsole(page)
    // Keep the malformed list response local to this boundary regression. The
    // shared mock returns a proper single-host detail for every valid host URL.
    await page.route('**/api/v1/scans/scan-1/hosts/192.0.2.10', async route => {
      await route.fulfill({
        json: {
          job_id: 'job-1',
          job: 'fixture-job',
          scan: { id: 'scan-1', job_id: 'job-1', job: 'fixture-job', status: 'success' },
          data_quality: 'detailed',
          hosts: [{ address: '192.0.2.10', protocols: [] }],
          pagination: { limit: 50, offset: 0, total: 1, has_more: false, next_offset: null },
        },
      })
    })
    await page.goto('/scans/scan-1/hosts/192.0.2.10')

    // This route intentionally returns the host-list envelope where the
    // single-host page expects a host detail. It reproduces a malformed or
    // incompatible response that previously blanked the entire console.
    const alert = page.getByRole('alert').filter({ hasText: 'This page could not be displayed.' })
    await expect(alert).toBeVisible()
    await expect(alert.getByRole('button', { name: 'Reload page' })).toBeVisible()
    await expect(alert.getByRole('link', { name: 'Go to Overview' })).toBeVisible()
    await expect(page.locator('#primary-navigation')).toBeVisible()
    await expect(page.getByRole('link', { name: 'Jobs' })).toBeVisible()

    await page.getByRole('link', { name: 'Jobs' }).click()
    await expect(page.getByRole('heading', { name: 'Jobs', level: 1 })).toBeVisible()
  })
})
