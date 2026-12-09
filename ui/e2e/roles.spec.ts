import type { Page } from '@playwright/test';
import { expect, expectAccessible, test } from './fixtures';
import { OLGA, PAYMENTS, SHOP, VICTOR } from './seed-data';

/**
 * Plan 5B (rbac-audit.md §1.3, §17): the four roles, the Members screen and the Access tab on the
 * community e2e server, with no licence (`server/scripts/e2e/seed.ts` `seedRoles`). The tests of
 * this file run in order on one server: the org admin's grant is what the viewer sees next.
 */

async function signIn(page: Page, user: { username: string; password: string }): Promise<void> {
  await page.goto('/login');
  await page.getByLabel('Username').fill(user.username);
  await page.getByLabel('Password').fill(user.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).toHaveURL(/\/projects$/);
}

test.describe('as people other than the instance admin', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('an org admin grants a role on a project', async ({ page }) => {
    await signIn(page, OLGA);
    await page.getByRole('link', { name: PAYMENTS.name }).click();
    await page.getByRole('link', { name: 'Access' }).click();
    await expect(page).toHaveURL(/\/access$/);
    await expect(page).toHaveTitle('Access · Qualor');
    await expect(page.getByText('Organization roles apply on top of these.')).toBeVisible();
    await expect(page.getByText('No one has a role on this project alone yet.')).toBeVisible();
    await expect(page.getByText(/enterprise licence/)).toHaveCount(0);

    const inherited = page.getByRole('region', { name: 'Inherited access' });
    await expect(inherited).toBeVisible();
    const adminRow = inherited.getByRole('row', { name: /^admin\b/ });
    await expect(adminRow).toHaveCount(1);
    await expect(adminRow.getByRole('cell', { name: 'Instance admin', exact: true })).toBeVisible();
    await expect(adminRow.getByRole('cell', { name: 'Instance', exact: true })).toBeVisible();
    const olgaRow = inherited.getByRole('row', { name: /olga/ });
    await expect(
      olgaRow.getByRole('cell', { name: 'Organization admin', exact: true }),
    ).toBeVisible();
    await expect(olgaRow.getByRole('cell', { name: 'Organization', exact: true })).toBeVisible();
    const patRow = inherited.getByRole('row', { name: /pat/ });
    await expect(patRow.getByRole('cell', { name: 'Project admin', exact: true })).toBeVisible();
    await expect(patRow.getByRole('cell', { name: 'Organization', exact: true })).toBeVisible();
    await expect(inherited.getByRole('combobox')).toHaveCount(0);
    await expect(inherited.getByRole('link', { name: 'Settings → Members' })).toBeVisible();
    await expect(inherited.getByRole('link', { name: 'Settings → Users' })).toHaveCount(0);

    // The add form is in the "Add member" dialog (step 5), which starts on the user name.
    await page.getByRole('button', { name: 'Add member' }).click();
    const add = page.getByRole('dialog', { name: 'Give someone a role on this project' });
    await expect(add.getByLabel('User name')).toBeFocused();
    await expectAccessible(page);
    // The four-role select of the organization is not offered here: a grant is never admin.
    const role = add.getByLabel('Role', { exact: true });
    await expect(role.locator('option')).toHaveText(['Project admin', 'Maintainer', 'Viewer']);
    await expect(role).toHaveValue('viewer');
    // The name field suggests people as one types: victor is in no organization, yet a grant
    // may go to him. Two characters are the least an organization admin's search takes.
    const name = add.getByRole('combobox', { name: 'User name' });
    await name.pressSequentially('v');
    await expect(add.getByText('Type at least 2 characters to see suggestions.')).toBeVisible();
    await name.pressSequentially('ic');
    const suggestions = add.getByRole('listbox', { name: 'Suggestions' });
    await expect(suggestions.getByRole('option')).toHaveText(['victor — Victor Hale']);
    await expect(name).toHaveAttribute('aria-expanded', 'true');
    await expectAccessible(page);
    await name.press('ArrowDown');
    await expect(name).toHaveAttribute(
      'aria-activedescendant',
      (await suggestions.getByRole('option').first().getAttribute('id')) ?? '',
    );
    await name.press('Enter');
    await expect(name).toHaveValue(VICTOR.username);
    await expect(name).toHaveAttribute('aria-expanded', 'false');
    // Enter picked the suggestion; it did not submit the form.
    await expect(add).toBeVisible();
    await page.getByRole('button', { name: 'Give the role' }).click();
    await expect(page.getByRole('status')).toHaveText(
      'victor now has the role Viewer on this project.',
    );
    await expect(
      page.getByRole('row', { name: /victor/ }).getByLabel('Role of victor on this project'),
    ).toHaveValue('viewer');
    await expectAccessible(page);
  });

  test('a viewer reads the project and its issues but cannot change them', async ({ page }) => {
    await signIn(page, VICTOR);
    // Only the projects of the grants: Web Shop (seeded) and Payments API (the test above).
    await expect(page.getByRole('link', { name: PAYMENTS.name })).toBeVisible();
    await expect(page.getByRole('link', { name: SHOP.name })).toBeVisible();
    await expect(page.getByRole('link', { name: 'Legacy Billing' })).toHaveCount(0);
    await page.getByRole('link', { name: PAYMENTS.name }).click();
    await expect(page.getByRole('link', { name: 'Access' })).toHaveCount(0);
    await page.getByRole('link', { name: 'All open issues' }).click();
    await expect(page.locator('tbody tr').first()).toBeVisible();
    await page.locator('tbody a').first().click();
    await expect(page.getByRole('region', { name: 'History' })).toBeVisible();
    await expect(
      page.getByText('Your role lets you read this issue, not change its status or severity.'),
    ).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Change' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Resolve' })).toHaveCount(0);
    await expectAccessible(page);
  });

  test('an org admin changes a role to Viewer', async ({ page }) => {
    await signIn(page, OLGA);
    await page.goto('/settings/members');
    await expect(page).toHaveTitle('Members · Qualor');
    // Every edition offers the four roles, with no licence note.
    await expect(page.getByLabel('Role', { exact: true }).locator('option')).toHaveText([
      'Organization admin',
      'Project admin',
      'Maintainer',
      'Viewer',
    ]);
    await expect(page.getByText(/enterprise licence/)).toHaveCount(0);
    const pat = page.getByRole('row', { name: /pat/ });
    await expect(pat.getByLabel('Role of pat')).toHaveValue('project_admin');
    await pat.getByLabel('Role of pat').selectOption({ label: 'Viewer' });
    // The page's own dialog asks (a browser confirm() would fail the guard of fixtures.ts).
    await pat.getByRole('button', { name: 'Change role' }).click();
    const ask = page.getByRole('dialog', { name: 'Change the role' });
    await expect(ask).toContainText('Change the role of pat in Default to Viewer?');
    await ask.getByRole('button', { name: 'Change role' }).click();
    await expect(page.getByRole('status')).toHaveText('pat is now Viewer.');
    await expect(pat.getByLabel('Role of pat')).toHaveValue('viewer');
    await expectAccessible(page);
  });
});
