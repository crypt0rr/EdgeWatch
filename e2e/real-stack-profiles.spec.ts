import { expect, test, type Page } from '@playwright/test'
import { bootstrapAdministrator, callAPI, createHarness, password, type Harness } from './real-stack-harness'

test.beforeEach(({}, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop', 'The controlled real-stack profile journeys run once on desktop.')
  test.setTimeout(150_000)
})

async function withAdministrator(page: Page, journey: (harness: Harness, csrf: string) => Promise<void>) {
  const harness = await createHarness()
  try {
    await journey(harness, await bootstrapAdministrator(page, harness))
  } finally {
    await harness.close()
  }
}

async function saveProfile(page: Page, button: 'Create profile' | 'Save revision') {
  await page.getByLabel('Password confirmation').fill(password)
  await page.getByRole('button', { name: button }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Scanner profile saved.' })).toBeVisible()
}

test('a job is tuned within the range of the profile revision it pins', async ({ page }) => {
  await withAdministrator(page, async (harness, csrf) => {
    // The administrator allows a small range in the console.
    await page.goto(`${harness.url}/scanner-profiles`)
    await page.getByLabel('Name', { exact: true }).fill('Branch offices')
    await page.getByLabel('Engine').selectOption('naabu_nmap')
    await page.getByLabel('Rate', { exact: true }).fill('500')
    await page.getByRole('checkbox', { name: /^rate/ }).check()
    await page.getByLabel('Minimum rate').fill('100')
    await page.getByLabel('Maximum rate').fill('2000')
    await saveProfile(page, 'Create profile')
    const listed = await callAPI(page, '/scanner-profiles', 'GET', csrf)
    const profile = listed.body.profiles.find((item: { name: string }) => item.name === 'Branch offices')
    expect(profile.definition).toMatchObject({ operator_adjustable: ['rate'], operator_bounds: { rate: { min: 100, max: 2000 } } })
    const created = await callAPI(page, '/jobs', 'POST', csrf, {
      name: 'pinned-job', schedule: '0 0 * * *', timezone: 'UTC', targets: ['127.0.0.1'], timeout: '1h', timing: 'balanced',
      tcp: { ports: '1-65535', mode: 'connect', engine: 'naabu_nmap', profile_id: profile.id, profile_revision: 1 },
      baseline_samples: 1, change_confirmations: 1, max_expanded_hosts: 256,
    })
    expect(created.status).toBe(201)
    const savedTCP = async () => (await callAPI(page, `/jobs/${created.body.id}`, 'GET', csrf)).body.job.tcp
    expect(await savedTCP()).toMatchObject({ profile_revision: 1, naabu: { rate: 500 } })

    // Revision 2 fixes the rate, but the job keeps revision 1.
    await page.getByRole('button', { name: 'Edit Branch offices' }).click()
    await expect(page.getByLabel('Minimum rate')).toHaveValue('100')
    await expect(page.getByLabel('Maximum rate')).toHaveValue('2000')
    await page.getByRole('checkbox', { name: /^rate/ }).uncheck()
    await saveProfile(page, 'Save revision')
    await page.goto(`${harness.url}/jobs/${created.body.id}/edit`)
    const rate = page.getByRole('spinbutton', { name: /^Rate/ })
    await expect(rate).toBeEnabled()
    await expect(page.getByText('100–2000')).toBeVisible()
    await rate.fill('200')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page).toHaveURL(`${harness.url}/jobs/${created.body.id}`)
    expect(await savedTCP()).toMatchObject({ profile_revision: 1, naabu: { rate: 200 } })

    // A blank rate is the rate of the profile, not EdgeWatch's default.
    await page.goto(`${harness.url}/jobs/${created.body.id}/edit`)
    await expect(rate).toBeEnabled()
    await expect(rate).toHaveValue('200')
    await rate.fill('')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page).toHaveURL(`${harness.url}/jobs/${created.body.id}`)
    expect(await savedTCP()).toMatchObject({ profile_revision: 1, naabu: { rate: 500 } })

    // The job moves to revision 2, whose rate stays fixed when revision 3
    // allows a range again, until the job takes revision 3.
    await page.goto(`${harness.url}/jobs/${created.body.id}/edit`)
    await page.getByRole('button', { name: 'Apply latest profile' }).click()
    await expect(rate).toBeDisabled()
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page).toHaveURL(`${harness.url}/jobs/${created.body.id}`)
    expect(await savedTCP()).toMatchObject({ profile_revision: 2, naabu: { rate: 500 } })
    const third = await callAPI(page, `/scanner-profiles/${profile.id}`, 'PUT', csrf, { name: 'Branch offices', ...profile.definition, revision: 2, password })
    expect(third.status).toBe(200)
    await page.goto(`${harness.url}/jobs/${created.body.id}/edit`)
    await expect(page.getByText('Revision r2 of the scanner profile fixes every discovery setting.')).toBeVisible()
    await expect(rate).toBeDisabled()
    await page.getByRole('button', { name: 'Apply latest profile' }).click()
    await expect(rate).toBeEnabled()
    await rate.fill('300')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page).toHaveURL(`${harness.url}/jobs/${created.body.id}`)
    expect(await savedTCP()).toMatchObject({ profile_revision: 3, naabu: { rate: 300 } })

    // An archived profile stays the job's own.
    const archived = await callAPI(page, `/scanner-profiles/${profile.id}`, 'DELETE', csrf, { revision: 3, password })
    expect(archived.status).toBe(204)
    await page.goto(`${harness.url}/jobs/${created.body.id}/edit`)
    await expect(page.getByRole('combobox', { name: /^Scanner profile/ }).locator('option:checked')).toHaveText('Branch offices (r3, archived)')
    await expect(rate).toBeEnabled()
    await expect(rate).toHaveValue('300')
  })
})

test('a profile with an NSE script does not block the guided setup of selected ports', async ({ page }) => {
  await withAdministrator(page, async (harness, csrf) => {
    await page.goto(`${harness.url}/scanner-profiles`)
    await page.getByLabel('Name', { exact: true }).fill('Discovery with banners')
    await page.getByLabel('Engine').selectOption('naabu_nmap')
    await page.getByLabel('NSE profile').selectOption('banner')
    await page.getByLabel('NSE arguments').fill('banner.timeout 5s')
    await page.getByRole('button', { name: 'Validate & preview' }).click()
    await expect(page.getByRole('alert')).toHaveText('NSE arguments, line 1: “banner.timeout 5s” is not key=value.')
    await page.getByLabel('NSE arguments').fill('banner.timeout=5s')
    await page.getByRole('button', { name: 'Validate & preview' }).click()
    await expect(page.getByRole('region', { name: 'Effective command preview' })).toContainText('--script-args banner.timeout=example')
    await saveProfile(page, 'Create profile')

    await page.goto(`${harness.url}/jobs/new`)
    await page.getByLabel('Monitor name').fill('selected-after-profile')
    await page.getByLabel('Target 1').fill('127.0.0.1')
    await page.getByRole('link', { name: 'Open full editor' }).click()
    await page.getByRole('combobox', { name: /^Scanner profile/ }).selectOption({ label: 'Discovery with banners (r1)' })
    await page.getByRole('link', { name: 'Back to guided setup' }).click()
    await page.getByRole('button', { name: 'Continue to coverage' }).click()
    await page.getByRole('radio', { name: /Selected TCP ports/ }).check()
    await page.getByRole('radio', { name: /Full TCP range/ }).check()
    await expect(page.getByText('Using Discovery with banners; revision 1 is pinned.')).toBeVisible()
    await page.getByRole('radio', { name: /Selected TCP ports/ }).check()
    await page.getByRole('button', { name: 'Continue to schedule' }).click()
    await page.getByRole('button', { name: 'Use no alerts' }).click()
    await page.getByRole('button', { name: 'Review monitor' }).click()
    await page.getByRole('button', { name: 'Create without starting' }).click()
    await expect(page.getByRole('heading', { name: 'selected-after-profile' })).toBeVisible()
    const jobID = new URL(page.url()).pathname.split('/').pop()
    const saved = await callAPI(page, `/jobs/${jobID}`, 'GET', csrf)
    expect(saved.body.job.tcp).toMatchObject({ ports: '22,443', engine: 'nmap' })
    expect(saved.body.job.tcp).not.toHaveProperty('nse_profile')
  })
})
