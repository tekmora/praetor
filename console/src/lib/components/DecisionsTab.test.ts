// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { cleanup, fireEvent, render, waitFor, within } from '@testing-library/svelte';
import axe from 'axe-core';
import { flushSync } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { fixture, stubFetch } from '../../test/fixtures.ts';
import { QuestionsStore } from '../data/questions.svelte.ts';
import type { Question } from '../data/questions.ts';
import { FileSlot } from '../data/store.svelte.ts';
import { ViewState } from '../view/state.svelte.ts';
import { safeStorage, type SafeStorage } from '../view/storage.ts';
import DecisionsTab from './DecisionsTab.svelte';

afterEach(cleanup);

const qAlpha: Question = {
	id: 'synthetic-q-alpha',
	revision: 'rev-alpha-1',
	text: 'Select synthetic maintenance window',
	rationale: 'Option Alpha keeps synthetic verification continuous.',
	choices: [
		{
			id: 'choice-alpha-1',
			label: 'Alpha Morning',
			description: 'Runs after synthetic overnight gate.',
			recommended: true
		},
		{
			id: 'choice-alpha-2',
			label: 'Alpha Evening',
			description: 'Defers rollout by twelve hours.'
		}
	]
};

const qBeta: Question = {
	id: 'synthetic-q-beta',
	revision: 10,
	text: 'Select synthetic canary percentage',
	rationale: 'Ten percent bounds synthetic blast radius.',
	choices: [
		{ id: 'choice-beta-10', label: '10 percent', recommended: true },
		{ id: 'choice-beta-50', label: '50 percent' }
	]
};

interface MemoryRecorder {
	storage: SafeStorage;
	entries: Map<string, string>;
	urls: string[];
}

/** Retain the history of storage writes for the privacy assertions. */
function createRecorder(): MemoryRecorder {
	const entries = new Map<string, string>();
	const urls: string[] = [];
	const storage: SafeStorage = {
		get: (k) => entries.get(k) ?? null,
		/** Capture writes so later removal cannot conceal a storage leak. */
		set: (k, v) => {
			entries.set(k, v);
			return true;
		}
	};
	return { storage, entries, urls };
}

/** Report private markers that escaped into persistent browser state. */
function findPrivateLeaks(recorder: MemoryRecorder, secrets: readonly string[]): string[] {
	const surfaces: [string, string][] = [
		['url', `${location.search}${location.hash}`],
		['urls-written', recorder.urls.join('\n')],
		['memory-storage', [...recorder.entries.entries()].map(([k, v]) => `${k}=${v}`).join('\n')],
		['localStorage', JSON.stringify(window.localStorage)],
		['sessionStorage', JSON.stringify(window.sessionStorage)],
		['fixtures-cards', JSON.stringify(fixture('cards'))],
		['fixtures-graph', JSON.stringify(fixture('graph'))],
		['fixtures-status', JSON.stringify(fixture('status'))]
	];
	const hits: string[] = [];
	for (const [name, content] of surfaces) {
		for (const secret of secrets) {
			if (secret && content.includes(secret)) hits.push(`${name}:${secret}`);
		}
	}
	return hits;
}

/** Return JSON with the same content type as the authenticated endpoint. */
function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

/** Prepare the public status data independently of private question loading. */
async function setupStatusSlot() {
	const slot = new FileSlot('status');
	await slot.refresh({ fetchImpl: stubFetch({ status: {} }) });
	return slot;
}

test('a 404 on /api/v1/questions leaves static public decisions usable without any alert', async () => {
	const slot = await setupStatusSlot();
	const questions = new QuestionsStore({
		fetchImpl: async () => new Response('', { status: 404 })
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { getByText, queryByRole, container } = render(DecisionsTab, { slot, view, questions });

	expect(questions.absent).toBe(true);
	expect(queryByRole('alert')).toBeNull();
	expect(container.querySelectorAll('[data-question-id]')).toHaveLength(0);
	expect(getByText('4 of 4 open, oldest first')).toBeTruthy();
	expect(getByText('example-decision-1')).toBeTruthy();
});

test('recommended option and rationale render accessibly without silent selection or implicit Enter submit', async () => {
	const slot = await setupStatusSlot();
	const submitSpy = vi.fn(async () =>
		jsonResponse({ state: 'answered', choiceId: 'choice-alpha-2', revision: 'rev-alpha-1' })
	);
	const questions = new QuestionsStore({
		fetchImpl: async (_input, init) =>
			init?.method === 'POST' ? submitSpy() : jsonResponse({ questions: [qAlpha] })
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });

	const article = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]');
	if (!article) throw new Error('missing question row');
	const radios = within(article).getAllByRole('radio') as HTMLInputElement[];
	expect(radios).toHaveLength(2);
	expect(radios.every((r) => !r.checked)).toBe(true);

	const submitBtn = within(article).getByRole('button', {
		name: 'Submit answer'
	}) as HTMLButtonElement;
	expect(submitBtn.disabled).toBe(true);
	expect(within(article).getByText(qAlpha.rationale!)).toBeTruthy();
	expect(within(article).getByText('Recommended')).toBeTruthy();
	expect(within(article).getByText('Runs after synthetic overnight gate.')).toBeTruthy();

	const firstDesc = radios[0]?.getAttribute('aria-describedby') ?? '';
	expect(firstDesc.split(' ')).toHaveLength(2);

	await fireEvent.click(radios[1]!);
	expect(submitSpy).not.toHaveBeenCalled();
	expect(submitBtn.disabled).toBe(false);

	const enterEvent = new KeyboardEvent('keydown', {
		key: 'Enter',
		bubbles: true,
		cancelable: true
	});
	radios[1]!.dispatchEvent(enterEvent);
	expect(enterEvent.defaultPrevented).toBe(true);
	expect(submitSpy).not.toHaveBeenCalled();

	await fireEvent.click(submitBtn);
	await waitFor(() =>
		expect(within(article).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Evening.'
		)
	);
	expect(within(article).getByText(qAlpha.rationale!)).toBeTruthy();
	expect(within(article).getByText('Recommended')).toBeTruthy();
	expect(within(article).queryByRole('button', { name: /Submit|Retry/ })).toBeNull();
});

test('while one submission is pending, other questions stay interactive and focus is never stolen', async () => {
	const slot = await setupStatusSlot();
	let resolveAlpha!: (res: Response) => void;
	const alphaGate = new Promise<Response>((r) => (resolveAlpha = r));
	const questions = new QuestionsStore({
		/** Hold one submission open while the other row remains interactive. */
		fetchImpl: async (input, init) => {
			if (init?.method !== 'POST') return jsonResponse({ questions: [qAlpha, qBeta] });
			if (String(input).includes('synthetic-q-alpha')) return alphaGate;
			return jsonResponse({ state: 'answered', choiceId: 'choice-beta-50', revision: 10 });
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });

	const rowAlpha = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	const rowBeta = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-beta"]')!;

	await fireEvent.click(within(rowAlpha).getAllByRole('radio')[0]!);
	await fireEvent.click(within(rowAlpha).getByRole('button', { name: 'Submit answer' }));

	expect(rowAlpha.getAttribute('aria-busy')).toBe('true');
	expect(
		within(rowAlpha).getByRole('button', { name: 'Submitting…' }).getAttribute('aria-disabled')
	).toBe('true');

	const betaRadios = within(rowBeta).getAllByRole('radio') as HTMLInputElement[];
	expect(betaRadios[1]!.disabled).toBe(false);
	betaRadios[1]!.focus();
	await fireEvent.click(betaRadios[1]!);
	expect(document.activeElement).toBe(betaRadios[1]);

	resolveAlpha(
		jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: 'rev-alpha-1' })
	);
	await waitFor(() =>
		expect(within(rowAlpha).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Morning.'
		)
	);
	expect(document.activeElement).toBe(betaRadios[1]);

	await fireEvent.click(within(rowBeta).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() =>
		expect(within(rowBeta).getByRole('status').textContent).toContain(
			'Answer recorded: 50 percent.'
		)
	);
});

test('401 on submit preserves selection, locks rows, and recovers when re-authenticated', async () => {
	const slot = await setupStatusSlot();
	let authed = false;
	const questions = new QuestionsStore({
		/** Simulate session expiry during a write rather than the initial load. */
		fetchImpl: async (_input, init) => {
			if (init?.method === 'POST') {
				return authed
					? jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: 'rev-alpha-1' })
					: new Response('', { status: 401 });
			}
			return jsonResponse({ questions: [qAlpha, qBeta] });
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });

	const rowAlpha = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	const rowBeta = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-beta"]')!;
	const alphaRadio = within(rowAlpha).getAllByRole('radio')[0] as HTMLInputElement;

	await fireEvent.click(alphaRadio);
	await fireEvent.click(within(rowAlpha).getByRole('button', { name: 'Submit answer' }));

	await waitFor(() => expect(questions.signinRequired).toBe(true));
	await waitFor(() =>
		expect(within(rowAlpha).getByRole('status').textContent).toContain('Your session has ended.')
	);
	expect(alphaRadio.checked).toBe(true);
	expect(rowAlpha.querySelector('fieldset')?.disabled).toBe(true);
	expect(within(rowBeta).getAllByRole('radio')[0]?.matches(':disabled')).toBe(true);
	expect(within(rowBeta).getByRole('status').textContent).toContain(
		'Sign in to answer this question.'
	);

	authed = true;
	await questions.refresh();
	flushSync();
	expect(questions.signinRequired).toBe(false);
	expect(alphaRadio.checked).toBe(true);
	const submitBtn = within(rowAlpha).getByRole('button', {
		name: 'Submit answer'
	}) as HTMLButtonElement;
	expect(submitBtn.disabled).toBe(false);

	await fireEvent.click(submitBtn);
	await waitFor(() =>
		expect(within(rowAlpha).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Morning.'
		)
	);
});

test('409 conflict with fresh revision reloads choices, clears selection and submits new revision', async () => {
	const slot = await setupStatusSlot();
	let version = 1;
	const freshAlpha: Question = {
		...qAlpha,
		revision: 'rev-alpha-2',
		choices: [
			{ id: 'choice-alpha-1', label: 'Alpha Morning (v2)', recommended: true },
			{ id: 'choice-alpha-3', label: 'Alpha Midnight (v2)' }
		]
	};
	const postedBodies: unknown[] = [];
	const questions = new QuestionsStore({
		/** Replace the stale question with the revision returned by the server. */
		fetchImpl: async (_input, init) => {
			if (init?.method === 'POST') {
				const body = JSON.parse(String(init.body)) as { revision: string; choiceId: string };
				postedBodies.push(body);
				if (body.revision === 'rev-alpha-1') {
					version = 2;
					return jsonResponse({ state: 'revised', revision: 'rev-alpha-2' }, 409);
				}
				return jsonResponse({
					state: 'answered',
					choiceId: body.choiceId,
					revision: 'rev-alpha-2'
				});
			}
			return jsonResponse({ questions: [version === 1 ? qAlpha : freshAlpha] });
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });

	const row = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	await fireEvent.click(within(row).getAllByRole('radio')[1]!);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));

	await waitFor(() => expect(within(row).getByText('Alpha Midnight (v2)')).toBeTruthy());
	const updatedRadios = within(row).getAllByRole('radio') as HTMLInputElement[];
	expect(updatedRadios.every((r) => !r.checked)).toBe(true);
	expect(within(row).getByRole('status').textContent).toContain(
		'This question was updated. Review the options and choose again.'
	);

	await fireEvent.click(updatedRadios[1]!);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() =>
		expect(within(row).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Midnight (v2).'
		)
	);
	expect(postedBodies).toEqual([
		{ questionId: 'synthetic-q-alpha', revision: 'rev-alpha-1', choiceId: 'choice-alpha-2' },
		{ questionId: 'synthetic-q-alpha', revision: 'rev-alpha-2', choiceId: 'choice-alpha-3' }
	]);
});

test('offline and 503 failures keep public decisions usable and allow retry without premature confirmation', async () => {
	const slot = await setupStatusSlot();
	let online = false;
	const questions = new QuestionsStore({
		isOnline: () => online,
		/** Exercise retry after a transient failure without recording an answer. */
		fetchImpl: async (_input, init) => {
			if (!online) throw new TypeError('Failed to fetch');
			if (init?.method === 'POST') return new Response('unavailable', { status: 503 });
			return jsonResponse({ questions: [qAlpha] });
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { getByTestId, getByText, container } = render(DecisionsTab, { slot, view, questions });

	expect(getByTestId('questions-error').textContent).toContain('Offline:');
	expect(getByText('example-decision-1')).toBeTruthy();

	online = true;
	await fireEvent.click(
		within(getByTestId('questions-error')).getByRole('button', { name: 'Retry' })
	);
	await waitFor(() =>
		expect(container.querySelector('[data-question-id="synthetic-q-alpha"]')).toBeTruthy()
	);

	const row = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	const firstRadio = within(row).getAllByRole('radio')[0] as HTMLInputElement;
	await fireEvent.click(firstRadio);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));

	await waitFor(() =>
		expect(within(row).getByRole('status').textContent).toContain('Could not confirm your answer.')
	);
	expect(firstRadio.checked).toBe(true);
	expect(within(row).getByRole('button', { name: 'Retry' })).toBeTruthy();
});

test('planted private leak check catches storage, URL and fixture leaks', () => {
	const recorder = createRecorder();
	recorder.entries.set('planted', 'synthetic-q-alpha');
	recorder.urls.push('tab=decisions&secret=choice-alpha-1');
	expect(findPrivateLeaks(recorder, ['synthetic-q-alpha', 'choice-alpha-1'])).toEqual([
		'urls-written:choice-alpha-1',
		'memory-storage:synthetic-q-alpha'
	]);
});

/** Keep confirmed choices across remounts to model server persistence. */
function createStatefulQuestionsBackend(): typeof fetch {
	let answered = false;
	return async (_input, init) => {
		if (init?.method === 'POST') {
			answered = true;
			return jsonResponse({
				state: 'answered',
				choiceId: 'choice-alpha-1',
				revision: 'rev-alpha-1'
			});
		}
		const item = answered
			? {
					...qAlpha,
					outcome: {
						state: 'answered' as const,
						choiceId: 'choice-alpha-1',
						revision: 'rev-alpha-1'
					}
				}
			: qAlpha;
		return jsonResponse({ questions: [item] });
	};
}

test('reload retains server-confirmed answer status with zero private leaks', async () => {
	window.localStorage.clear();
	window.sessionStorage.clear();
	const recorder = createRecorder();
	const backendFetch = createStatefulQuestionsBackend();

	const slot1 = await setupStatusSlot();
	const questions1 = new QuestionsStore({ fetchImpl: backendFetch });
	await questions1.refresh();
	const view1 = new ViewState({
		storage: recorder.storage,
		writeUrl: (u) => recorder.urls.push(u)
	});
	view1.setTab('decisions');
	const firstMount = render(DecisionsTab, { slot: slot1, view: view1, questions: questions1 });
	const row1 = firstMount.container.querySelector<HTMLElement>(
		'[data-question-id="synthetic-q-alpha"]'
	)!;
	await fireEvent.click(within(row1).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row1).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() =>
		expect(within(row1).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Morning.'
		)
	);
	firstMount.unmount();

	const slot2 = await setupStatusSlot();
	const questions2 = new QuestionsStore({ fetchImpl: backendFetch });
	await questions2.refresh();
	const view2 = new ViewState({
		storage: recorder.storage,
		writeUrl: (u) => recorder.urls.push(u)
	});
	view2.restore(new URLSearchParams('tab=decisions'));
	const secondMount = render(DecisionsTab, { slot: slot2, view: view2, questions: questions2 });
	const row2 = secondMount.container.querySelector<HTMLElement>(
		'[data-question-id="synthetic-q-alpha"]'
	)!;
	expect(within(row2).getByRole('status').textContent).toContain('Answer recorded: Alpha Morning.');
	expect((within(row2).getAllByRole('radio')[0] as HTMLInputElement).checked).toBe(true);
	expect(within(row2).getAllByRole('radio')[0]?.matches(':disabled')).toBe(true);

	const secrets = [
		qAlpha.id,
		String(qAlpha.revision),
		qAlpha.text,
		qAlpha.rationale!,
		...qAlpha.choices.flatMap((c) => [c.id, c.label, c.description ?? ''])
	];
	expect(findPrivateLeaks(recorder, secrets)).toEqual([]);
});

test('unmounting during in-flight submit aborts the request without unhandled errors', async () => {
	const slot = await setupStatusSlot();
	let postSignal: AbortSignal | undefined;
	const questions = new QuestionsStore({
		/** Observe the abort signal when the row disappears during submission. */
		fetchImpl: (_input, init) => {
			if (init?.method !== 'POST') return Promise.resolve(jsonResponse({ questions: [qAlpha] }));
			postSignal = init.signal ?? undefined;
			return new Promise((_, reject) => {
				init.signal?.addEventListener('abort', () =>
					reject(new DOMException('aborted', 'AbortError'))
				);
			});
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const mounted = render(DecisionsTab, { slot, view, questions });

	const row = mounted.container.querySelector<HTMLElement>(
		'[data-question-id="synthetic-q-alpha"]'
	)!;
	await fireEvent.click(within(row).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));
	expect(postSignal?.aborted).toBe(false);

	mounted.unmount();
	expect(postSignal?.aborted).toBe(true);
});

test('DecisionsTab passes axe WCAG checks with open and answered private questions', async () => {
	const slot = await setupStatusSlot();
	const questions = new QuestionsStore({
		fetchImpl: async () =>
			jsonResponse({
				questions: [
					qAlpha,
					{
						...qBeta,
						outcome: { state: 'answered', choiceId: 'choice-beta-10', revision: 10 }
					}
				]
			})
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });
	const results = await axe.run(container);
	expect(results.violations).toEqual([]);
});

test('a late answer for an earlier revision cannot lock the refreshed question', async () => {
	const slot = await setupStatusSlot();
	let displayed = qAlpha;
	let finish!: (response: Response) => void;
	const reply = new Promise<Response>((resolve) => (finish = resolve));
	const questions = new QuestionsStore({
		fetchImpl: async (_input, init) =>
			init?.method === 'POST' ? reply : jsonResponse({ questions: [displayed] })
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });
	const row = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	await fireEvent.click(within(row).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));
	displayed = { ...qAlpha, revision: 'rev-alpha-2' };
	await questions.refresh();
	await waitFor(() => expect(row.textContent).toContain('was updated'));
	finish(
		jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: qAlpha.revision })
	);
	await waitFor(() => expect(row.textContent).toContain('changed while submitting'));
	await waitFor(() => expect(row.getAttribute('aria-busy')).toBe('false'));
	expect(questions.outcomeFor(displayed)).toBeNull();
	expect(within(row).getAllByRole('radio')[0]!.matches(':disabled')).toBe(false);
});

test('a failed view update keeps a confirmed answer visible and offers a reload', async () => {
	const slot = await setupStatusSlot();
	const questions = new QuestionsStore({
		fetchImpl: async (_input, init) =>
			init?.method === 'POST'
				? jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: qAlpha.revision })
				: jsonResponse({ questions: [qAlpha] })
	});
	await questions.refresh();
	vi.spyOn(questions, 'recordOutcome').mockImplementation(() => {
		throw new Error('synthetic view failure');
	});
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container } = render(DecisionsTab, { slot, view, questions });
	const row = container.querySelector<HTMLElement>('[data-question-id="synthetic-q-alpha"]')!;
	await fireEvent.click(within(row).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() => expect(row.textContent).toContain('Answer recorded: Alpha Morning'));
	expect(row.textContent).toContain('Reload to refresh this view.');
	expect(within(row).getAllByRole('radio')[0]!.matches(':disabled')).toBe(true);
});

test('one question replaces its matching status row without hiding other senders', async () => {
	const slot = await setupStatusSlot();
	const questions = new QuestionsStore({
		fetchImpl: async () => jsonResponse({ questions: [{ ...qAlpha, id: 'example-decision-1' }] })
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	const { container, getByText } = render(DecisionsTab, { slot, view, questions });
	expect(container.querySelectorAll('[data-question-id]')).toHaveLength(1);
	expect(container.querySelectorAll('li.row')).toHaveLength(3);
	expect(getByText('example-decision-2')).toBeTruthy();
});
