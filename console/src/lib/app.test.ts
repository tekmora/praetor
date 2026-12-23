// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { stubFetch } from '../test/fixtures.ts';
import { ConsoleApp } from './app.svelte.ts';
import { safeStorage } from './view/storage.ts';

const question = {
	id: 'synthetic-q',
	revision: 'rev-1',
	text: 'Select synthetic window',
	choices: [{ id: 'a', label: 'Alpha' }]
};

let stop: (() => void) | undefined;

beforeEach(() => {
	vi.useFakeTimers();
	vi.stubGlobal('scrollTo', vi.fn());
});

afterEach(() => {
	stop?.();
	stop = undefined;
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

/** A question list, or a 404 for a service that is not there. */
function reply(questions: unknown[] | undefined): Response {
	return questions
		? new Response(JSON.stringify({ questions }), { status: 200 })
		: new Response('', { status: 404 });
}

/** Start the application with public fixtures and question reads decided by the test. */
function startApp(
	read: (init?: RequestInit) => Promise<Response>,
	refreshSeconds?: string
): ConsoleApp {
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const app = new ConsoleApp({
		refreshSeconds,
		storage: safeStorage(() => null),
		fetchImpl: async (input, init) =>
			String(input) === '/api/v1/questions' ? read(init) : base(input, init)
	});
	stop = app.start(new URLSearchParams());
	return app;
}

test('polls during a slow read leave it running and read once more after it', async () => {
	const gates: PromiseWithResolvers<Response>[] = [];
	const signals: (AbortSignal | null | undefined)[] = [];
	const app = startApp((init) => {
		const gate = Promise.withResolvers<Response>();
		gates.push(gate);
		signals.push(init?.signal);
		return gate.promise;
	}, '5');
	await vi.advanceTimersByTimeAsync(11_000);
	expect(gates).toHaveLength(1);
	expect(signals[0]?.aborted).toBe(false);
	gates[0]?.resolve(reply([]));
	await vi.advanceTimersByTimeAsync(10);
	expect(gates).toHaveLength(2);
	gates[1]?.resolve(reply([question]));
	await vi.advanceTimersByTimeAsync(10);
	expect(gates).toHaveLength(2);
	expect(app.questions.items).toHaveLength(1);
});

test('a withdrawn service is still read, at most once in five minutes', async () => {
	let listed: unknown[] | undefined = [question];
	let reads = 0;
	const app = startApp(async () => {
		reads++;
		return reply(listed);
	});
	await vi.advanceTimersByTimeAsync(10);
	expect(app.questions.items).toHaveLength(1);
	listed = undefined;
	await vi.advanceTimersByTimeAsync(60_000);
	const before = reads;
	await vi.advanceTimersByTimeAsync(30 * 60_000);
	expect(reads - before).toBeGreaterThanOrEqual(5);
	expect(reads - before).toBeLessThanOrEqual(7);
	expect(app.questions.absent).toBe(false);
	expect(app.questions.error?.message).toContain('HTTP 404');
	listed = [question];
	await vi.advanceTimersByTimeAsync(6 * 60_000);
	expect(app.questions.items).toHaveLength(1);
	expect(app.questions.error).toBeUndefined();
});

test('a sign-out that a public file shows first takes the private questions along', async () => {
	let signedOut = false;
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const app = new ConsoleApp({
		storage: safeStorage(() => null),
		fetchImpl: async (input, init) => {
			if (String(input) === '/api/v1/questions') return reply([question]);
			if (signedOut && String(input).includes('cards')) return new Response('', { status: 401 });
			return base(input, init);
		}
	});
	stop = app.start(new URLSearchParams());
	await vi.advanceTimersByTimeAsync(10);
	expect(app.questions.items).toHaveLength(1);
	signedOut = true;
	await app.readFiles(['cards']);
	expect(app.signinRequired).toBe(true);
	expect(app.questions.items).toHaveLength(0);
	expect(app.questions.authenticated).toBe(false);
});

test('a static install is read once and stays silent', async () => {
	let reads = 0;
	const app = startApp(async () => {
		reads++;
		return reply(undefined);
	});
	await vi.advanceTimersByTimeAsync(10 * 60_000);
	expect(reads).toBe(1);
	expect(app.questions.absent).toBe(true);
	expect(app.questions.error).toBeUndefined();
});
