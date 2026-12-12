// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { afterEach, expect, test, vi } from 'vitest';
import {
	listActions,
	listRecentRequests,
	queuePreview,
	refreshPreview,
	confirmAction
} from './action-requests.ts';

const action = { runner: 'test-runner', action: 'status', title: 'Status', sha256: 'b'.repeat(64) };
const id = '0199f000-0000-7000-8000-000000000001';
const current = {
	...action,
	id,
	phase: 'dry-run',
	state: 'queued',
	canApply: false,
	output: '',
	status: ''
};
afterEach(() => {
	vi.unstubAllGlobals();
});

test('a static deployment or expired operator session reports availability on demand', async () => {
	const call = vi
		.fn()
		.mockResolvedValueOnce(new Response(null, { status: 404 }))
		.mockResolvedValueOnce(new Response(null, { status: 403 }));
	vi.stubGlobal('fetch', call);
	await expect(listActions()).rejects.toThrow('unavailable');
	await expect(listRecentRequests()).rejects.toThrow('Sign in');
	expect(call).toHaveBeenCalledTimes(2);
});

test('a changed script or a mismatched request cannot become an actionable preview', async () => {
	const response = (extra: object) => Response.json({ ...current, ...extra });
	const call = vi
		.fn()
		.mockResolvedValueOnce(response({ sha256: 'c'.repeat(64) }))
		.mockResolvedValueOnce(response({ id: '0199f000-0000-7000-8000-000000000002' }));
	vi.stubGlobal('fetch', call);
	await expect(queuePreview(action)).rejects.toThrow('different or invalid');
	await expect(refreshPreview(current)).rejects.toThrow('different or invalid');
	expect(call).toHaveBeenCalledTimes(2);
});

test('a failed signed preview keeps apply unavailable', async () => {
	const call = vi.fn(async () =>
		Response.json({
			...current,
			state: 'dry-run-done',
			dry_run_result: { status: 'failed', exit_code: 1, output_tail: 'service unavailable' }
		})
	);
	vi.stubGlobal('fetch', call);
	const failed = await refreshPreview(current);
	expect(failed.canApply).toBe(false);
	await expect(confirmAction(failed)).rejects.toThrow('successful preview');
	expect(call).toHaveBeenCalledTimes(1);
});

test('missing or malformed manifest declarations cannot enable actions', async () => {
	vi.stubGlobal(
		'fetch',
		vi.fn(async () =>
			Response.json([
				{
					name: 'test-runner',
					accepted: true,
					manifest: {
						runner: 'test-runner',
						actions: {
							missing: { sha256: action.sha256 },
							unsafe: { sha256: action.sha256, inputs: [], secret_targets: [] }
						}
					}
				}
			])
		)
	);
	expect(await listActions()).toEqual([]);
});
