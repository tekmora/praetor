// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { mkdir } from 'node:fs/promises';
import { expect, test, type Page } from '@playwright/test';
import { TABS, type Tab } from '../src/lib/view/state.svelte.ts';
import { scan } from './axe';
import { traverse } from './keyboard';

async function ready(page: Page, tab: Tab): Promise<void> {
	await page.goto(`/?tab=${tab}`);
	await expect(page.locator(`#tab-${tab}`)).toHaveAttribute('aria-selected', 'true');
	await expect(page.locator('.live')).toContainText('updated');
	await expect(page.getByTestId('skeleton')).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);
}

for (const tab of TABS) {
	test(`${tab}: no overflow at 360px`, async ({ page }, info) => {
		test.skip(!info.project.name.endsWith('-phone'), 'Phone viewport check');
		await page.setViewportSize({ width: 360, height: 900 });
		await ready(page, tab);
		// Each click flips aria-expanded, so iterate the stable set and skip open ones.
		for (const toggle of await page.locator('button.toggle').all()) {
			if ((await toggle.getAttribute('aria-expanded')) === 'false') await toggle.click();
		}
		await page.locator('details').evaluateAll((items) => {
			for (const item of items) (item as HTMLDetailsElement).open = true;
		});
		await page.evaluate(
			() =>
				new Promise<void>((resolve) =>
					requestAnimationFrame(() => requestAnimationFrame(() => resolve()))
				)
		);
		const result = await page.evaluate(() => {
			const root = document.documentElement;
			const limit = root.clientWidth + 0.5;
			// A clipping ancestor hides overflow from scrollWidth, so read each element's right edge;
			// content inside an intentional horizontal scroller is exempt.
			const scrolls = (el: Element) => {
				for (let p = el.parentElement; p; p = p.parentElement) {
					const x = getComputedStyle(p).overflowX;
					if (x === 'auto' || x === 'scroll') return true;
				}
				return false;
			};
			const past = [...document.querySelectorAll('body *')]
				.filter((el) => {
					const r = el.getBoundingClientRect();
					return r.width > 0 && r.right > limit && !scrolls(el);
				})
				.slice(0, 5)
				.map(
					(el) =>
						`${el.tagName}.${el.getAttribute('class') ?? ''} right=${Math.round(el.getBoundingClientRect().right)}`
				);
			return { scroll: root.scrollWidth, client: root.clientWidth, past };
		});
		expect(
			result.scroll,
			`${tab}: scrollWidth ${result.scroll}, clientWidth ${result.client}`
		).toBeLessThanOrEqual(result.client);
		expect(result.past, `${tab}: elements past the ${result.client}px viewport`).toEqual([]);
	});
}

for (const tab of TABS) {
	test(`${tab}: WCAG 2.2 AA, contrast and fixture screenshot`, async ({ page, browser }, info) => {
		const errors: string[] = [];
		page.on('pageerror', (error) => errors.push(error.message));
		await ready(page, tab);
		// Exercise expanded card content as well as the default surface.
		if (tab === 'now') await page.locator('.toggle').first().click();
		const results = await scan(page);
		await info.attach('axe-results', {
			body: JSON.stringify(results),
			contentType: 'application/json'
		});
		process.stdout.write(
			`${info.project.name}/${tab}: ${results.violations.length} violations; Chromium ${browser.version()}\n`
		);
		expect(results.violations).toEqual([]);
		expect(errors).toEqual([]);
		await expect(page.locator('html')).toHaveClass(
			info.project.use.colorScheme === 'dark' ? /dark/ : /^(?!.*dark)/
		);
		expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
			true
		);
		if (tab === 'now') await page.locator('.toggle').first().click();
		await mkdir('screenshots', { recursive: true });
		await page.screenshot({ path: `screenshots/${tab}-${info.project.name}.png`, fullPage: false });
	});
}

test('keyboard: every tab and control, palette opens, navigates and closes', async ({ page }) => {
	await ready(page, 'now');
	for (const tab of TABS) {
		await page.locator(`#tab-${tab}`).focus();
		await page.keyboard.press('Enter');
		await expect(page.locator(`#tab-${tab}`)).toHaveAttribute('aria-selected', 'true');
		await traverse(page);
	}
	await page.locator('#tab-history').focus();
	for (const tab of TABS) {
		await page.keyboard.press('ArrowRight');
		await expect(page.locator(`#tab-${tab}`)).toBeFocused();
		await expect(page.locator(`#tab-${tab}`)).toHaveAttribute('aria-selected', 'true');
	}
	await page.keyboard.press('Control+k');
	await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeVisible();
	await expect(page.getByRole('combobox')).toBeFocused();
	await page.keyboard.press('Tab');
	await expect(page.getByRole('combobox')).toBeFocused();
	await page.keyboard.press('Shift+Tab');
	await expect(page.getByRole('combobox')).toBeFocused();
	await page.getByRole('combobox').fill('Go to Graph');
	await page.keyboard.press('Enter');
	await expect(page.locator('#tab-graph')).toHaveAttribute('aria-selected', 'true');
	await page.keyboard.press('Control+k');
	const results = await scan(page);
	expect(results.violations).toEqual([]);
	await page.keyboard.press('Escape');
	await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('reduced motion: loading, all tabs and palette have no animation or transition', async ({
	page
}) => {
	await page.emulateMedia({ reducedMotion: 'reduce' });
	await page.route(/\/(cards|graph|status)\.json$/, (route) =>
		route.fulfill({ path: `fixtures/${route.request().url().split('/').pop()}` })
	);
	for (const tab of TABS) {
		await ready(page, tab);
		await assertNoMotion(page);
	}
	await page.keyboard.press('Control+k');
	await expect(page.getByRole('dialog')).toBeVisible();
	await assertNoMotion(page);
	await page.unrouteAll();
	await page.route(/\/(cards|graph|status)\.json$/, () => {
		/* Keep skeleton visible until the context closes. */
	});
	await page.goto('/');
	await expect(page.getByTestId('skeleton')).toBeVisible();
	await assertNoMotion(page);
});

async function assertNoMotion(page: Page): Promise<void> {
	const moving = await page.evaluate(() =>
		[...document.querySelectorAll('*')].flatMap((el) =>
			[null, '::before', '::after'].flatMap((pseudo) => {
				const style = getComputedStyle(el, pseudo);
				const durations = [style.animationDuration, style.transitionDuration];
				return durations.some((value) => value.split(',').some((time) => parseFloat(time) > 0))
					? [el.tagName]
					: [];
			})
		)
	);
	expect(moving).toEqual([]);
}

/** Serve a synthetic runner and record request methods and paths for browser assertions. */
async function mockActionService(page: Page) {
	const id = '0199f000-0000-7000-8000-000000000001';
	const sha256 = 'a'.repeat(64);
	const spec = { title: 'Check service', sha256, inputs: {}, secret_targets: [] };
	const calls: string[] = [];
	await page.route('**/api/v1/**', async (route) => {
		const request = route.request();
		const path = new URL(request.url()).pathname;
		calls.push(`${request.method()} ${path}`);
		const data = { id, action: 'check', runner: 'workstation', sha256, phase: 'dry-run' };
		if (path.endsWith('/runners'))
			return route.fulfill({
				json: [
					{
						name: 'workstation',
						accepted: true,
						manifest: {
							runner: 'workstation',
							actions: { check: spec, private: { ...spec, secret_targets: ['credential'] } }
						}
					},
					{
						name: 'other',
						accepted: false,
						manifest: { runner: 'other', actions: { check: spec } }
					}
				]
			});
		if (path.endsWith('/requests')) {
			expect(request.postDataJSON()).toEqual({
				runner: 'workstation',
				action: 'check',
				inputs: {},
				sealed: {}
			});
			return route.fulfill({ status: 201, json: { ...data, state: 'queued' } });
		}
		if (path.endsWith(`/${id}`))
			return route.fulfill({
				json: {
					...data,
					state: 'dry-run-done',
					dry_run_result: { status: 'ok', exit_code: 0, output_tail: 'service healthy' }
				}
			});
		return route.abort();
	});
	return { id, calls };
}

test('Now previews a registered action and reads back its result before offering apply', async ({
	page
}) => {
	const { id, calls } = await mockActionService(page);
	await ready(page, 'now');
	expect(calls).toEqual([]);
	await page.getByRole('button', { name: 'Show available actions' }).click();
	await expect(page.getByRole('button', { name: /^Preview / })).toHaveCount(1);
	await page.getByRole('button', { name: 'Preview Check service' }).click();
	await expect(page.getByText(id)).toBeVisible();
	await expect(page.getByRole('button', { name: /^Apply / })).toHaveCount(0);
	await page.locator('#tab-fleet').click();
	await expect(page.getByRole('button', { name: 'Refresh request' })).toHaveCount(0);
	await page.locator('#tab-now').click();
	await expect(page.getByText(id)).toBeVisible();
	await page.getByRole('button', { name: 'Refresh request' }).click();
	await expect(page.getByText('service healthy')).toBeVisible();
	await expect(
		page.getByRole('button', { name: 'Apply Check service with passkey' })
	).toBeVisible();
	expect(calls).toEqual([
		'GET /api/v1/runners',
		'POST /api/v1/requests',
		`GET /api/v1/requests/${id}`
	]);
});
