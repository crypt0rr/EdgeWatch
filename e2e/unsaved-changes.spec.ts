import { expect, test, type Page } from '@playwright/test'
import { mockConsole } from './mock-console'

const pages: { path: string; title: string; text: string; change: (page: Page, value?: string) => Promise<void>; field: (page: Page) => ReturnType<Page['getByLabel']> }[] = [
  {
    path: '/incidents',
    title: 'incident reviews',
    text: 'The review of an incident has changes that are not saved.',
    field: page => page.getByLabel('Shared reviewer note'),
    change: async (page, value = 'Seen on the test host') => {
      const note = page.getByLabel('Shared reviewer note')
      if (!await note.isVisible()) await page.getByRole('button', { name: 'Review evidence' }).first().click()
      await note.fill(value)
    },
  },
  {
    path: '/public-dashboard',
    title: 'public status settings',
    text: 'Your changes to the public status page are not saved.',
    field: page => page.getByLabel('Title'),
    change: async (page, value = 'Changed title') => page.getByLabel('Title').fill(value),
  },
  {
    path: '/scanner-profiles',
    title: 'scanner profile settings',
    text: 'Your changes to the scanner profile are not saved.',
    field: page => page.getByLabel('Name', { exact: true }),
    change: async (page, value = 'Careful scan') => page.getByLabel('Name', { exact: true }).fill(value),
  },
]

test.describe('unsaved changes (#1982)', () => {
  test.beforeEach(async ({}, testInfo) => {
    test.skip(testInfo.project.name !== 'desktop', 'The question before unsaved changes are lost is checked once on desktop.')
  })

  for (const { path, title, text, change, field } of pages) {
    test(`a menu link and browser Back ask before unsaved ${title} are lost`, async ({ page }) => {
      await mockConsole(page)
      const menu = page.getByRole('complementary', { name: 'Primary navigation' })
      const dialog = page.getByRole('dialog', { name: 'Discard unsaved changes?' })
      await page.goto('/hosts')
      await menu.locator(`a[href="${path}"]`).click()
      await expect(page).toHaveURL(new RegExp(`${path}(\\?|$)`))

      await change(page)
      const saved = await field(page).inputValue()
      await menu.locator('a[href="/jobs"]').click()
      await expect(dialog).toContainText(text)
      await dialog.getByRole('button', { name: 'Cancel' }).click()
      await expect(field(page)).toHaveValue(saved)

      // Entries of the page itself, such as a selected incident, keep the
      // draft. Back asks as soon as it would leave the page.
      await expect(async () => {
        if (!await dialog.isVisible()) await page.goBack()
        await expect(dialog).toBeVisible({ timeout: 1_000 })
      }).toPass()
      await dialog.getByRole('button', { name: 'Discard changes' }).click()
      await expect(page).toHaveURL(/\/hosts$/)
      await expect(dialog).toHaveCount(0)
    })
  }
})
