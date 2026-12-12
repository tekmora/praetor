// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { expect, test, vi } from 'vitest';
import { RunnerSession } from './runner-session.svelte.ts';

test('a pending operation blocks submissions only in its own session', async () => {
	const session = new RunnerSession();
	const otherSession = new RunnerSession();
	const { promise: pending, reject } = Promise.withResolvers<void>();
	const submit = vi.fn(() => Promise.resolve());

	const activeRun = session.run(() => pending);
	expect(session.busy).toBe(true);
	await session.run(submit);
	expect(submit).not.toHaveBeenCalled();

	expect(otherSession.busy).toBe(false);
	await otherSession.run(submit);
	expect(submit).toHaveBeenCalledTimes(1);
	expect(otherSession.busy).toBe(false);
	expect(session.busy).toBe(true);

	const error = new Error('Runner rejected the request');
	reject(error);
	await activeRun;
	expect(session.busy).toBe(false);
	expect(session.problem).toBe(error.message);
	expect(otherSession.problem).toBe('');

	await session.run(submit);
	expect(submit).toHaveBeenCalledTimes(2);
	expect(session.busy).toBe(false);
	expect(session.problem).toBe('');
});
