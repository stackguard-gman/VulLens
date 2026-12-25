import AxeBuilder from '@axe-core/playwright';
import { expect, type Page, test } from '@playwright/test';

async function assertNoBlockingA11yViolations(page: Page, viewLabel: string) {
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  const blocking = results.violations.filter(
    (v) => v.impact === 'serious' || v.impact === 'critical'
  );
  expect(
    blocking.map(
      (v) =>
        `[${viewLabel}] ${v.id} (${v.impact}): ${v.nodes.length} node(s) [${v.nodes.map((n) => n.target.join(' ')).join('; ')}] — ${v.help}`
    )
  ).toEqual([]);
}

test.describe('WCAG 2.1 A/AA Accessibility Gates', () => {
  test.beforeEach(async ({ page }) => {
    // Keep external intelligence calls deterministic and offline-safe
    await page.route('https://api.osv.dev/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ results: [] }),
      })
    );
    await page.route('https://api.github.com/advisories**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      })
    );
    await page.route('https://services.nvd.nist.gov/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ vulnerabilities: [] }),
      })
    );
    await page.route('https://api.first.org/**', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ data: [] }),
      })
    );
  });

  test('Home landing view has no serious or critical WCAG A/AA violations', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle(/VulnLens/i);
    await assertNoBlockingA11yViolations(page, 'Home');
  });

  test('Repo Queue, Finding Detail Drawer, and Upload & Settings have no serious or critical WCAG A/AA violations', async ({
    page,
  }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    await assertNoBlockingA11yViolations(page, 'Repo Queue');

    // Open Finding Detail Drawer
    await page.getByText(/CVE-2021-44228/i).first().click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await assertNoBlockingA11yViolations(page, 'Finding Detail Drawer');

    // Close drawer and audit Upload & Settings view
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toBeHidden();
    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await expect(page.getByRole('tab', { name: /Privacy & Air-Gap Audit/i })).toBeVisible();
    await assertNoBlockingA11yViolations(page, 'Upload & Settings');
  });
});
