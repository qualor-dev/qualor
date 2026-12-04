import type { APIRequestContext } from '@playwright/test';
import { expect, expectAccessible, test } from './fixtures';
import { LEGACY, PAYMENTS, SHOP } from './seed-data';

async function csrf(request: APIRequestContext): Promise<Record<string, string>> {
  const me = (await (await request.get('/api/v0/auth/me')).json()) as { csrfToken: string };
  return { 'x-qualor-csrf': me.csrfToken };
}

async function listOrganizations(
  request: APIRequestContext,
): Promise<{ id: string; key: string; name: string }[]> {
  const listed = (await (await request.get('/api/v0/organizations?limit=100')).json()) as {
    items: { id: string; key: string; name: string }[];
  };
  return listed.items;
}

test('the projects list shows each project with its gate and main-branch measures', async ({
  page,
}) => {
  await page.goto('/projects');
  await expect(page).toHaveTitle('Projects · Qualor');
  const row = (name: string) => page.getByRole('row').filter({ hasText: name });
  await expect(row(PAYMENTS.name)).toContainText('Failed');
  await expect(row(PAYMENTS.name)).toContainText('65.7 %');
  await expect(row(SHOP.name)).toContainText('Passed');
  await expect(row(LEGACY.name)).toContainText('Not analyzed');
  await expectAccessible(page);
});

test('the list is usable with the keyboard alone', async ({ page }) => {
  await page.goto('/projects');
  await expect(page.getByRole('link', { name: PAYMENTS.name })).toBeVisible();
  const search = page.getByRole('searchbox', { name: 'Search projects' });
  await search.focus();
  await page.keyboard.type('web');
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/\/projects\?q=web$/);
  await expect(page.getByRole('link', { name: SHOP.name })).toBeVisible();
  await expect(page.getByRole('link', { name: PAYMENTS.name })).toHaveCount(0);
  await expect(search).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Search' })).toBeFocused();
  // The admin's "New project" and "Add repositories" follow the search in the band, then the list.
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'New project' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: 'Add repositories' })).toBeFocused();
  // The scrolling table is a stop of its own, so a keyboard user can scroll it sideways.
  await page.keyboard.press('Tab');
  await expect(page.getByRole('group', { name: 'Projects with their quality gate' })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', { name: SHOP.name })).toBeFocused();
});

test('search narrows the list and lives in the URL', async ({ page }) => {
  await page.goto('/projects');
  await page.getByRole('searchbox', { name: 'Search projects' }).fill('shop');
  await page.getByRole('button', { name: 'Search' }).click();
  await expect(page).toHaveURL(/\/projects\?q=shop$/);
  await expect(page.getByRole('link', { name: SHOP.name })).toBeVisible();
  await expect(page.getByRole('link', { name: PAYMENTS.name })).toHaveCount(0);
});

test('an expired session sends the next request to the login page', async ({ page, guard }) => {
  // The search after the cookies are gone answers 401, which the browser logs.
  guard.allowFailedLoad('/api/v0/projects', 401);
  // The setup checklist loads when the browser is idle and then asks for its state. Wait for that
  // answer too: a request still to come when the cookie goes would get the 401 before the search
  // does (a race of the test, not of the app).
  const checklist = page.waitForResponse((r) => r.url().endsWith('/setup-checklist'));
  await page.goto('/projects');
  await expect(page.getByRole('link', { name: PAYMENTS.name })).toBeVisible();
  await checklist;
  await page.context().clearCookies();
  await page.getByRole('searchbox', { name: 'Search projects' }).fill('pay');
  await page.getByRole('button', { name: 'Search' }).click();
  await expect(page).toHaveURL(/\/login\?returnUrl=%2Fprojects%3Fq%3Dpay$/);
});

test('an organization admin creates a project', async ({ page }) => {
  await page.goto('/projects');
  await page.getByRole('button', { name: 'New project' }).click();
  await expect(page.getByRole('dialog', { name: 'New project' })).toBeVisible();
  await page.getByLabel('Key').fill('acme/new-service');
  await page.getByLabel('Name').fill('New Service');
  await page.getByRole('button', { name: 'Create project' }).click();
  await expect(page).toHaveURL(/\/projects\/[0-9a-f-]{36}$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('New Service');
  await expect(page.locator('.branch-name')).toHaveText('main');
  await expect(page.getByRole('region', { name: 'Quality gate' })).toContainText(
    'This branch has no analysis yet. Run qualor scan in its CI pipeline.',
  );
});

test("the summary's note on a partial list adds no second hairline, at any width", async ({
  page,
}) => {
  // More projects than one page: the answer says so here (the seed has three).
  await page.route(/\/api\/v0\/projects\?/, async (route) => {
    const response = await route.fetch();
    const body = (await response.json()) as { items: unknown[]; nextCursor: string | null };
    return route.fulfill({ response, json: { ...body, nextCursor: 'e2e-more' } });
  });
  await page.goto('/projects');
  await expect(page.locator('.portfolio-note')).toBeVisible();
  const borders = () =>
    page.locator('.portfolio .kpi').evaluateAll((kpis) =>
      kpis.map((kpi) => {
        const style = getComputedStyle(kpi);
        return `${style.borderRightWidth} ${style.borderBottomWidth}`;
      }),
    );
  // Four columns: hairlines between them only; the note draws its own line above it.
  await page.setViewportSize({ width: 1440, height: 900 });
  expect(await borders()).toEqual(['1px 0px', '1px 0px', '1px 0px', '0px 0px']);
  // Two columns: a line under the first row only.
  await page.setViewportSize({ width: 1000, height: 900 });
  expect((await borders()).map((b) => b.split(' ')[1])).toEqual(['1px', '1px', '0px', '0px']);
  // One column: a line under each but the last.
  await page.setViewportSize({ width: 390, height: 900 });
  expect((await borders()).map((b) => b.split(' ')[1])).toEqual(['1px', '1px', '1px', '0px']);
});

test('multi-organization users can view All organizations, search across orgs, and switch back via org-switch', async ({
  page,
  request,
}) => {
  const run = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const secondOrg = { key: `e2e-allorgs-${run}`, name: `Second Org ${run}` };
  const secondProject = { key: `e2e-second/payments-api-${run}`, name: PAYMENTS.name };

  const headers = await csrf(request);
  const existingOrgs = await listOrganizations(request);
  const defaultOrg = existingOrgs[0];
  expect(defaultOrg).toBeDefined();

  let secondOrgId: string | null = null;
  try {
    const createdOrg = await request.post('/api/v0/organizations', {
      headers,
      data: secondOrg,
    });
    expect(createdOrg.status()).toBe(201);
    secondOrgId = ((await createdOrg.json()) as { id: string }).id;

    const createdProject = await request.post('/api/v0/projects', {
      headers,
      data: { organizationId: secondOrgId, ...secondProject },
    });
    expect(createdProject.status()).toBe(201);
    const secondProjectId = ((await createdProject.json()) as { id: string }).id;

    await page.goto('/projects');
    const orgSwitch = page.locator('#org-switch');
    await expect(orgSwitch).toBeVisible();
    if ((await orgSwitch.inputValue()) !== defaultOrg!.id) {
      await orgSwitch.selectOption(defaultOrg!.id);
    }

    const thisOrgButton = page.getByRole('button', { name: 'This organization' });
    const allOrgsButton = page.getByRole('button', { name: 'All organizations' });
    await expect(thisOrgButton).toHaveAttribute('aria-pressed', 'true');
    await expect(allOrgsButton).toHaveAttribute('aria-pressed', 'false');
    await expect(page.getByRole('row').filter({ hasText: PAYMENTS.key })).toBeVisible();
    await expect(page.getByRole('row').filter({ hasText: secondProject.key })).toHaveCount(0);

    await allOrgsButton.click();
    await expect(page).toHaveURL(/\/projects\?scope=all$/);
    await expect(allOrgsButton).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByRole('button', { name: 'New project' })).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Add repositories' })).toHaveCount(0);

    const defaultRow = page.getByRole('row').filter({ hasText: PAYMENTS.key });
    const secondRow = page.getByRole('row').filter({ hasText: secondProject.key });
    await expect(defaultRow).toBeVisible();
    await expect(defaultRow).toContainText(defaultOrg!.name);
    await expect(secondRow).toBeVisible();
    await expect(secondRow).toContainText(secondOrg.name);
    await expectAccessible(page);

    await page.getByRole('searchbox', { name: 'Search projects' }).fill(PAYMENTS.name);
    await page.getByRole('button', { name: 'Search' }).click();
    await expect(page).toHaveURL(
      (url) =>
        url.pathname === '/projects' &&
        url.searchParams.get('scope') === 'all' &&
        url.searchParams.get('q') === PAYMENTS.name,
    );
    await expect(defaultRow).toBeVisible();
    await expect(secondRow).toBeVisible();

    await secondRow.getByRole('link', { name: PAYMENTS.name }).click();
    await expect(page).toHaveURL(new RegExp(`/projects/${secondProjectId}$`));
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(PAYMENTS.name);

    await page.goto('/projects?scope=all');
    await expect(allOrgsButton).toHaveAttribute('aria-pressed', 'true');
    await expect(defaultRow).toBeVisible();
    await expect(secondRow).toBeVisible();

    await orgSwitch.selectOption(secondOrgId);
    await expect(page).toHaveURL(/\/projects$/);
    await expect(thisOrgButton).toHaveAttribute('aria-pressed', 'true');
    await expect(secondRow).toBeVisible();
    await expect(defaultRow).toHaveCount(0);
  } finally {
    try {
      await page.evaluate(() => localStorage.removeItem('qualor.organizationId'));
    } catch {
      // Ignore if page is no longer on an origin.
    }
    if (secondOrgId) {
      const cleanupHeaders = await csrf(request);
      await request.delete(`/api/v0/organizations/${secondOrgId}?confirm=${secondOrg.key}`, {
        headers: cleanupHeaders,
      });
      await expect
        .poll(
          async () => {
            const orgs = await listOrganizations(request);
            return orgs.find((o) => o.id === secondOrgId) ?? null;
          },
          { timeout: 30_000 },
        )
        .toBeNull();
    }
  }
});
