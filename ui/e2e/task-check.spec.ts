import { expect, expectAccessible, test } from './fixtures';
import { MERGE_REQUEST, PAYMENTS, TASK_CHECK } from './seed-data';

/**
 * The Task check card on merge request !42 of Payments API, on the community e2e server. A check
 * needs a worker, a repository snapshot and a model, so the seed (`seedTaskCheck`) stores the done
 * check a finished one leaves, in the shapes the server reads.
 */

test('the merge request page shows the seeded Task check and a row expands', async ({ page }) => {
  await page.goto('/projects');
  await page.getByRole('link', { name: PAYMENTS.name }).click();
  await page.getByRole('link', { name: 'Branches and merge requests' }).click();
  await page
    .getByRole('group', { name: 'Show' })
    .getByRole('button', { name: 'Merge requests' })
    .click();
  await page
    .getByRole('link', { name: `!${MERGE_REQUEST.id} ${MERGE_REQUEST.source} → main` })
    .click();

  const card = page.getByRole('region', { name: 'Task check' });
  await test.step('the card shows the task, the headline and the five requirements', async () => {
    await expect(card.getByRole('heading', { name: 'Task check', level: 2 })).toBeVisible();
    await expect(card.locator('.task-line').first()).toContainText(
      `${TASK_CHECK.key} · ${TASK_CHECK.title}`,
    );
    await expect(card.locator('.headline-main')).toHaveText(TASK_CHECK.headline);
    await expect(card.locator('.headline-rest')).toHaveText(TASK_CHECK.rest);
    const rows = card.locator('tbody tr[data-row]');
    await expect(rows).toHaveCount(TASK_CHECK.rowTexts.length);
    for (const [index, text] of TASK_CHECK.rowTexts.entries()) {
      await expect(rows.nth(index).locator('.req-text')).toHaveText(text);
    }
    // A claimed "done without a test" carries no note the verifier would not write (F6).
    await expect(rows.nth(1).locator('.measured')).toHaveText('Lines not covered');
    await expect(card.locator('.outside li')).toContainText(TASK_CHECK.outside);
    // The seed leaves Task check off for acme (U32), so the page shows no Check again button.
    await expectAccessible(page);
  });

  await test.step('a row expands to its quote, its code and its reason', async () => {
    const open = TASK_CHECK.open;
    const row = card.locator(`tr[data-row="${open.id}"]`);
    await expect(row).toContainText(open.status);
    const toggle = row.getByRole('button', { name: /^Details/ });
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const details = card.locator('.details-row');
    await expect(details.locator('.quote')).toContainText(open.quote);
    await expect(details).toContainText(open.place);
    await expect(details.locator('.snippet-line.uncovered .ln')).toHaveText(open.uncoveredLines);
    await expect(details).toContainText(open.reason);
    await expectAccessible(page);
  });
});
