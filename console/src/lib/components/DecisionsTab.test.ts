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
	const submitSpy = vi.fn(async () =>
		jsonResponse({ state: 'answered', choiceId: 'choice-alpha-2', revision: 'rev-alpha-1' })
	);
	const { container } = await mountQuestions(async (_input, init) =>
		init?.method === 'POST' ? submitSpy() : jsonResponse({ questions: [qAlpha] })
	);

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
	let resolveAlpha!: (res: Response) => void;
	const alphaGate = new Promise<Response>((r) => (resolveAlpha = r));
	/** Hold one submission open while the other row remains interactive. */
	const { container } = await mountQuestions(async (input, init) => {
		if (init?.method !== 'POST') return jsonResponse({ questions: [qAlpha, qBeta] });
		if (String(input).includes('synthetic-q-alpha')) return alphaGate;
		return jsonResponse({ state: 'answered', choiceId: 'choice-beta-50', revision: 10 });
	});

	const rowAlpha = rowOf(container);
	const rowBeta = rowOf(container, qBeta.id);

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

test('401 on submit clears private rows and requires a fresh selection after sign-in', async () => {
	let authed = false;
	let ended = false;
	/** Simulate session expiry during a write rather than the initial load. */
	const { container, questions } = await mountQuestions(async (_input, init) => {
		if (init?.method === 'POST') {
			ended = !authed;
			return authed
				? jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: 'rev-alpha-1' })
				: new Response('', { status: 401 });
		}
		if (ended && !authed) return new Response('', { status: 401 });
		return jsonResponse({ questions: [qAlpha, qBeta] });
	});

	const rowAlpha = rowOf(container);
	const alphaRadio = within(rowAlpha).getAllByRole('radio')[0] as HTMLInputElement;
	await fireEvent.click(alphaRadio);
	await fireEvent.click(within(rowAlpha).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() => expect(questions.signinRequired).toBe(true));
	expect(container.querySelector('[data-question-id]')).toBeNull();
	authed = true;
	await questions.refresh();
	flushSync();
	expect(questions.signinRequired).toBe(false);
	expect(container.textContent).toContain('An answer could not be confirmed');
	await fireEvent.click(within(container).getByRole('button', { name: 'Dismiss' }));
	expect(questions.rejected).toBe(false);
	const fresh = rowOf(container);
	const radio = within(fresh).getAllByRole('radio')[0] as HTMLInputElement;
	expect(radio.checked).toBe(false);
	await fireEvent.click(radio);
	await fireEvent.click(within(fresh).getByRole('button', { name: 'Submit answer' }));
	await waitFor(() =>
		expect(within(fresh).getByRole('status').textContent).toContain(
			'Answer recorded: Alpha Morning.'
		)
	);
});

test('409 conflict with fresh revision reloads choices, clears selection and submits new revision', async () => {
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
	/** Replace the stale question with the revision returned by the server. */
	const { container } = await mountQuestions(async (_input, init) => {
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
	});

	const row = rowOf(container);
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

	const row = rowOf(container);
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

test.each(['tab', 'search', 'empty poll', '404'])('a pending answer survives %s', async (mode) => {
	const slot = await setupStatusSlot();
	const reply = Promise.withResolvers<Response>();
	let signal: AbortSignal | undefined;
	let polling = false;
	let posts = 0;
	const questions = new QuestionsStore({
		/** Hold the POST while another view or poll replaces its row. */
		fetchImpl: async (_input, init) => {
			if (init?.method === 'POST') {
				posts++;
				signal = init.signal ?? undefined;
				return reply.promise;
			}
			if (polling && mode === '404') return new Response(null, { status: 404 });
			return jsonResponse({ questions: polling ? [] : [qAlpha] });
		}
	});
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	let mounted = render(DecisionsTab, { slot, view, questions });
	const row = () => rowOf(mounted.container);
	await fireEvent.click(within(row()).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row()).getByRole('button', { name: 'Submit answer' }));
	if (mode === 'tab') {
		mounted.unmount();
		mounted = render(DecisionsTab, { slot, view, questions });
	} else if (mode === 'search') {
		view.setFilter('q', 'absent-term');
		flushSync();
		expect(mounted.container.querySelector('[data-question-id]')).toBeNull();
		view.setFilter('q', '');
	} else {
		polling = true;
		await questions.refresh();
	}
	flushSync();
	expect(signal?.aborted).toBe(false);
	expect(row().getAttribute('aria-busy')).toBe('true');
	expect(within(row()).getAllByRole('radio')[0]!.matches(':disabled')).toBe(true);
	await expect(
		questions.submit({
			questionId: qAlpha.id,
			revision: qAlpha.revision,
			choiceId: 'choice-alpha-2'
		})
	).rejects.toThrow('already in flight');
	expect(posts).toBe(1);
	reply.resolve(
		jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: qAlpha.revision })
	);
	await waitFor(() => expect(row().textContent).toContain('Answer recorded: Alpha Morning'));
	expect(questions.unconfirmed).toBe(false);
});

test('DecisionsTab passes axe WCAG checks with open and answered private questions', async () => {
	const { container } = await mountQuestions(async () =>
		jsonResponse({
			questions: [
				qAlpha,
				{
					...qBeta,
					outcome: { state: 'answered', choiceId: 'choice-beta-10', revision: 10 }
				}
			]
		})
	);
	const results = await axe.run(container);
	expect(results.violations).toEqual([]);
});

test('a late answer for an earlier revision cannot lock the refreshed question', async () => {
	let displayed = qAlpha;
	let finish!: (response: Response) => void;
	const reply = new Promise<Response>((resolve) => (finish = resolve));
	const { container, questions } = await mountQuestions(async (_input, init) =>
		init?.method === 'POST' ? reply : jsonResponse({ questions: [displayed] })
	);
	const row = rowOf(container);
	await answerFirst(row);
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
	const { container, questions } = await mountQuestions(async (_input, init) =>
		init?.method === 'POST'
			? jsonResponse({ state: 'answered', choiceId: 'choice-alpha-1', revision: qAlpha.revision })
			: jsonResponse({ questions: [qAlpha] })
	);
	vi.spyOn(questions, 'recordOutcome').mockImplementation(() => {
		throw new Error('synthetic view failure');
	});
	const row = rowOf(container);
	await answerFirst(row);
	await waitFor(() => expect(row.textContent).toContain('Answer recorded: Alpha Morning'));
	expect(row.textContent).toContain('Reload to refresh this view.');
	expect(within(row).getAllByRole('radio')[0]!.matches(':disabled')).toBe(true);
});

test('one question replaces its matching status row without hiding other senders', async () => {
	const { container, getByText } = await mountQuestions(async () =>
		jsonResponse({ questions: [{ ...qAlpha, id: 'example-decision-1' }] })
	);
	expect(container.querySelectorAll('[data-question-id]')).toHaveLength(1);
	expect(container.querySelectorAll('li.row')).toHaveLength(3);
	expect(getByText('example-decision-2')).toBeTruthy();
});

const REFUSED = 'Your answer was not applied because the server state changed.';
const UNCONFIRMED = 'Waiting for answer confirmation.';
const RETRY_REFUSED =
	'Your retry was not applied because the server state changed. Whether your first answer was applied is unknown.';
const nativeRevision = '1'.repeat(64);
const laterRevision = '2'.repeat(64);

/** Mount the tab over a loaded store. */
async function mountQuestions(fetchImpl: typeof fetch) {
	const slot = await setupStatusSlot();
	const questions = new QuestionsStore({ fetchImpl });
	await questions.refresh();
	const view = new ViewState({ storage: safeStorage(() => null) });
	return { slot, view, questions, ...render(DecisionsTab, { slot, view, questions }) };
}

/** The row of one question, which must be on screen. */
function rowOf(container: HTMLElement, id: string = qAlpha.id): HTMLElement {
	const row = container.querySelector<HTMLElement>(`[data-question-id="${id}"]`);
	if (!row) throw new Error(`missing row ${id}`);
	return row;
}

/** Choose the first option of a row and press its button. */
async function answerFirst(row: HTMLElement): Promise<void> {
	await fireEvent.click(within(row).getAllByRole('radio')[0]!);
	await fireEvent.click(within(row).getByRole('button', { name: /Submit answer|Retry/ }));
}

/** Everything on screen as one line. */
function words(element: HTMLElement): string {
	return element.textContent?.replace(/\s+/g, ' ') ?? '';
}

/** The text of every alert on screen. */
function alerts(container: HTMLElement): string {
	return within(container).queryAllByRole('alert').map(words).join(' | ');
}

/** Serve a list that the test changes, and a write that the test decides. */
function scriptedService(initial: unknown[] = [qAlpha]) {
	const script = {
		listed: initial,
		readStatus: 200,
		posts: 0,
		/** The reply to the next write; rejecting loses it. */
		write: (): Promise<Response> => Promise.reject(new TypeError('lost'))
	};
	const fetchImpl: typeof fetch = async (_input, init) => {
		if (init?.method === 'POST') {
			script.posts++;
			return script.write();
		}
		if (script.readStatus !== 200) return new Response(null, { status: script.readStatus });
		return jsonResponse({ questions: script.listed });
	};
	return { script, fetchImpl };
}

/** Answer a question that the server has closed. */
async function answerClosed() {
	const { script, fetchImpl } = scriptedService();
	const mounted = await mountQuestions(fetchImpl);
	script.write = async () => jsonResponse({ state: 'closed' }, 409);
	await answerFirst(rowOf(mounted.container));
	return { ...mounted, script };
}

/** Close the tab while the first answer is under way. */
async function closeDuringSend() {
	const mounted = await holdWrite();
	await answerFirst(rowOf(mounted.container));
	mounted.unmount();
	return mounted;
}

/** Answer with the focus on the button, and return the button. */
async function answerByKeyboard(row: HTMLElement): Promise<HTMLElement> {
	await fireEvent.click(within(row).getAllByRole('radio')[0]!);
	const button = within(row).getByRole('button', { name: 'Submit answer' });
	button.focus();
	await fireEvent.click(button);
	return button;
}

/** No answer waits for a confirmation, in the store and on screen. */
function expectNothingWaits(container: HTMLElement, questions: QuestionsStore): void {
	expect(questions.unconfirmed).toBe(false);
	expect(words(container)).not.toContain(UNCONFIRMED);
	expect(words(container)).not.toContain('Could not confirm');
}

/** Lose the write and the read after it, so the answer stays unconfirmed. */
async function loseAnswer(initial: Question = qAlpha) {
	const service = scriptedService([initial]);
	const mounted = await mountQuestions(service.fetchImpl);
	service.script.readStatus = 503;
	await answerFirst(rowOf(mounted.container, initial.id));
	await waitFor(() => expect(words(mounted.container)).toContain('Could not confirm'));
	service.script.readStatus = 200;
	return { ...mounted, script: service.script };
}

const nativeAlpha = {
	...qAlpha,
	revision: nativeRevision,
	state: 'pending',
	row: { questionId: qAlpha.id, state: 'pending', currentRevision: nativeRevision }
};

const newerNativeAnswer = {
	outcome: 'conflict',
	status: {
		question_id: qAlpha.id,
		revision: laterRevision,
		state: 'answered',
		choice_id: 'choice-alpha-2',
		receipt_id: 'receipt-2'
	},
	receipt: {
		id: 'receipt-2',
		question_id: qAlpha.id,
		choice_id: 'choice-alpha-2',
		revision: laterRevision
	},
	row: {
		questionId: qAlpha.id,
		state: 'answered',
		currentRevision: laterRevision,
		confirmedChoiceId: 'choice-alpha-2',
		receiptId: 'receipt-2'
	}
};

test.each([
	[
		'answered at a newer revision',
		qAlpha,
		{ state: 'answered', choiceId: 'choice-alpha-2', revision: 'rev-alpha-2' },
		200
	],
	[
		'revised, with the next read failing',
		qAlpha,
		{ state: 'revised', revision: 'rev-alpha-2' },
		503
	],
	['native answer at a newer revision', nativeAlpha, newerNativeAnswer, 200]
])('a refusal shows in its row: %s', async (_name, listed, reply, laterReads) => {
	const { script, fetchImpl } = scriptedService([listed]);
	const { container } = await mountQuestions(fetchImpl);
	script.write = async () => {
		script.readStatus = laterReads;
		return jsonResponse(reply, 409);
	};
	await answerFirst(rowOf(container));
	const status = () => words(within(rowOf(container)).getByRole('status'));
	await waitFor(() => expect(status()).toContain(REFUSED));
	expect(status()).not.toContain('Answer recorded');
});

test.each([
	[
		'another choice is recorded',
		{ state: 'answered', choiceId: 'choice-alpha-2', revision: 'rev-alpha-1' }
	],
	['the question closed', { state: 'closed' }],
	[
		'the question was revised',
		{
			state: 'revised',
			revision: 'rev-alpha-2',
			question: { ...qAlpha, revision: 'rev-alpha-2' }
		}
	]
])('a refusal survives a row that closed during the send: %s', async (_name, reply) => {
	const { slot, view, questions, gate } = await closeDuringSend();
	gate.resolve(jsonResponse(reply, 409));
	await waitFor(() => expect(questions.writing(qAlpha.id)).toBe(false));
	const { container } = render(DecisionsTab, { slot, view, questions });
	expect(alerts(container)).toContain(REFUSED);
	expect(alerts(container)).toContain(qAlpha.text);
	expect(words(within(rowOf(container)).getByRole('status'))).toContain(REFUSED);
	await fireEvent.click(within(container).getByRole('button', { name: 'Dismiss' }));
	expect(words(container)).not.toContain(REFUSED);
});

test('the next answer for a question takes its refusal away', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	script.write = async () =>
		jsonResponse({ state: 'revised', revision: 'rev-alpha-2', question: qAlpha }, 409);
	await answerFirst(rowOf(container));
	await waitFor(() => expect(alerts(container)).toContain(REFUSED));
	await sendEnded(questions);
	script.write = () => new Promise<Response>(() => {});
	await answerFirst(rowOf(container));
	expect(script.posts).toBe(2);
	expect(words(container)).not.toContain(REFUSED);
});

/** The sample question as a list shows it once a choice is recorded. */
const answeredAlpha = (choiceId: string) => ({
	...qAlpha,
	outcome: { state: 'answered', choiceId, revision: 'rev-alpha-1' }
});

test.each([
	[
		'the sent choice is recorded',
		[answeredAlpha('choice-alpha-1')],
		['Answer recorded: Alpha Morning.'],
		''
	],
	[
		'another choice is recorded',
		[answeredAlpha('choice-alpha-2')],
		['Answer recorded: Alpha Evening.', REFUSED],
		REFUSED
	],
	['the row is gone', [], [], 'could not be confirmed: the question is no longer listed'],
	[
		'the question changed',
		[{ ...qAlpha, revision: 'rev-alpha-2' }],
		['This question was updated.'],
		'could not be confirmed: the question changed'
	],
	[
		'the question closed',
		[{ ...qAlpha, state: 'closed' }],
		['This question is no longer open.'],
		'could not be confirmed: the question is no longer open'
	]
])('a later read settles an unconfirmed answer: %s', async (_name, listed, shown, notice) => {
	const { container, questions, script } = await loseAnswer();
	script.listed = listed;
	await questions.refresh();
	flushSync();
	expectNothingWaits(container, questions);
	for (const text of shown) expect(words(container)).toContain(text);
	if (notice) expect(alerts(container)).toContain(notice);
	else expect(alerts(container)).toBe('');
});

test('a read that still shows the question open keeps the answer unconfirmed', async () => {
	const { container, questions } = await loseAnswer();
	await questions.refresh();
	flushSync();
	expect(questions.unconfirmed).toBe(true);
	expect(words(container)).toContain(UNCONFIRMED);
	expect(within(rowOf(container)).getByRole('button', { name: 'Retry' })).toBeTruthy();
});

test('an answer read during the send settles when the reply is lost', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	script.listed = [answeredAlpha('choice-alpha-1')];
	await questions.refresh();
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await waitFor(() => expect(questions.writing(qAlpha.id)).toBe(false));
	flushSync();
	expect(questions.unconfirmed).toBe(false);
	expect(words(container)).not.toContain(UNCONFIRMED);
	expect(words(container)).toContain('Answer recorded: Alpha Morning.');
});

test('a row that closed during a lost send comes back asking for a retry', async () => {
	const { slot, view, questions, gate } = await closeDuringSend();
	gate.reject(new TypeError('lost'));
	await waitFor(() => expect(questions.writing(qAlpha.id)).toBe(false));
	const { container } = render(DecisionsTab, { slot, view, questions });
	expect(words(rowOf(container))).toContain('Could not confirm your answer.');
	expect(within(rowOf(container)).getByRole('button', { name: 'Retry' })).toBeTruthy();
});

const coveredAlpha = { ...qAlpha, id: 'example-decision-1' };

test('a withdrawn service takes the private rows along and leaves a line', async () => {
	const { container, questions, script } = await loseAnswer(coveredAlpha);
	expect(container.querySelectorAll('li.row')).toHaveLength(3);
	script.readStatus = 404;
	for (let read = 0; read < 3; read++) {
		await questions.refresh();
		flushSync();
		expect(questions.absent).toBe(false);
		expect(container.querySelector('[data-question-id]')).toBeNull();
		expect(words(container)).not.toContain(qAlpha.text);
		expect(alerts(container)).toContain('Private questions service unavailable (HTTP 404).');
		expect(container.querySelectorAll('li.row')).toHaveLength(4);
	}
	script.readStatus = 200;
	script.listed = [
		{
			...coveredAlpha,
			outcome: { state: 'answered', choiceId: 'choice-alpha-1', revision: 'rev-alpha-1' }
		}
	];
	await questions.refresh();
	flushSync();
	expect(questions.unconfirmed).toBe(false);
	expect(words(container)).toContain('Answer recorded: Alpha Morning.');
});

test('a service withdrawn during a send drops the rows when the send fails', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	script.readStatus = 404;
	await questions.refresh();
	flushSync();
	expect(rowOf(container).getAttribute('aria-busy')).toBe('true');
	gate.reject(new TypeError('lost'));
	await waitFor(() => expect(container.querySelector('[data-question-id]')).toBeNull());
	expect(alerts(container)).toContain('HTTP 404');
	expect(words(container)).not.toContain(qAlpha.text);
});

test('a refusal keeps no question text once the private rows are dropped', async () => {
	const { container, questions } = await answerClosed();
	await waitFor(() => expect(alerts(container)).toContain(REFUSED));
	questions.requireSignin();
	flushSync();
	expect(alerts(container)).toContain(REFUSED);
	expect(words(container)).not.toContain(qAlpha.text);
});

test('two submits of one row send one answer and keep its progress line', async () => {
	const { script, fetchImpl } = scriptedService();
	script.write = () => new Promise<Response>(() => {});
	const { container, questions } = await mountQuestions(fetchImpl);
	const sent = vi.spyOn(questions, 'submit');
	await fireEvent.click(within(rowOf(container)).getAllByRole('radio')[0]!);
	const form = rowOf(container).querySelector('form')!;
	void fireEvent.submit(form);
	await fireEvent.submit(form);
	await new Promise((resolve) => setTimeout(resolve, 0));
	flushSync();
	expect(sent).toHaveBeenCalledTimes(1);
	expect(words(within(rowOf(container)).getByRole('status'))).toContain('Submitting your answer…');
	questions.abort();
});

test.each(['search', 'remount'])(
	'the waiting notice stays while the row is off screen: %s',
	async (mode) => {
		const mounted = await loseAnswer();
		const { slot, view, questions } = mounted;
		let container = mounted.container;
		if (mode === 'search') view.setFilter('q', 'absent-term');
		else {
			mounted.unmount();
			view.setFilter('q', 'absent-term');
			container = render(DecisionsTab, { slot, view, questions }).container;
		}
		flushSync();
		expect(container.querySelector('[data-question-id]')).toBeNull();
		expect(words(container)).toContain(UNCONFIRMED);
	}
);

test('an empty list speaks of matches only while a search is on', async () => {
	const covered = [1, 2, 3, 4].map((n) => ({ ...qAlpha, id: `example-decision-${n}` }));
	const { container, view } = await mountQuestions(scriptedService(covered).fetchImpl);
	expect(words(container)).toContain('No other request is open.');
	expect(words(container)).not.toContain('matches');
	view.setFilter('q', 'absent-term');
	flushSync();
	expect(words(container)).toContain('No open decision matches.');
});

test('a decision covered by a question keeps its jump target', async () => {
	const { container } = await mountQuestions(scriptedService([coveredAlpha]).fetchImpl);
	const targets = container.querySelectorAll('#decision-example-decision-1');
	expect(targets).toHaveLength(1);
	expect(targets[0]!.querySelector('[data-question-id="example-decision-1"]')).toBeTruthy();
});

test('the Retry button stays enabled while a poll reads again', async () => {
	const { script, fetchImpl } = scriptedService();
	script.readStatus = 503;
	let hang = false;
	const { container, questions } = await mountQuestions((input, init) =>
		hang ? new Promise<Response>(() => {}) : fetchImpl(input, init)
	);
	const retry = within(container).getByRole('button', { name: 'Retry' }) as HTMLButtonElement;
	hang = true;
	void questions.refresh();
	flushSync();
	expect(retry.disabled).toBe(false);
	expect(retry.getAttribute('aria-disabled')).toBe('true');
	questions.abort();
});

const answeredReply = {
	state: 'answered',
	choiceId: 'choice-alpha-1',
	revision: 'rev-alpha-1'
};
const replacement = {
	...qAlpha,
	revision: 'rev-alpha-2',
	text: 'Entirely different replacement wording'
};
const qGamma: Question = { ...qAlpha, id: 'synthetic-q-gamma', text: 'Third synthetic question' };

/** Mount over a service whose next write the test releases by hand. */
async function holdWrite(initial: unknown[] = [qAlpha]) {
	const gate = Promise.withResolvers<Response>();
	const service = scriptedService(initial);
	service.script.write = () => gate.promise;
	const mounted = await mountQuestions(service.fetchImpl);
	return { ...mounted, gate, script: service.script };
}

/** Wait until the store has taken the reply, or its loss, and the page shows it. */
async function sendEnded(questions: QuestionsStore, id: string = qAlpha.id): Promise<void> {
	await waitFor(() => expect(questions.writing(id)).toBe(false));
	await new Promise((resolve) => setTimeout(resolve, 0));
	flushSync();
}

test.each([
	['outcome', { outcome: { ...answeredReply } }],
	['answer', { answer: { choiceId: 'choice-alpha-1', revision: 'rev-alpha-1' } }]
])('a listed %s for another revision leaves the row open', async (_field, extra) => {
	const listed = { ...qAlpha, revision: 'rev-alpha-2', ...extra };
	const { container } = await mountQuestions(scriptedService([listed]).fetchImpl);
	expect(words(container)).not.toContain('Answer recorded');
	expect(within(rowOf(container)).getByRole('button', { name: 'Submit answer' })).toBeTruthy();
	expect(within(rowOf(container)).getAllByRole('radio')[0]!.matches(':disabled')).toBe(false);
});

test('a listed answer for another revision neither settles nor blocks a retry', async () => {
	const { container, questions, script } = await loseAnswer();
	script.listed = [{ ...qAlpha, outcome: { ...answeredReply, revision: 'rev-alpha-0' } }];
	await questions.refresh();
	flushSync();
	expect(questions.unconfirmed).toBe(true);
	expect(alerts(container)).toBe('');
	script.write = async () => jsonResponse(answeredReply);
	await answerFirst(rowOf(container));
	await sendEnded(questions);
	expect(script.posts).toBe(2);
	expect(words(container)).toContain('Answer recorded: Alpha Morning.');
});

test.each([
	['a confirmed answer', 200, answeredReply],
	['a closed question', 409, { state: 'closed' }],
	[
		'a refusal that keeps the button',
		409,
		{ state: 'answered', choiceId: 'choice-alpha-2', revision: 'rev-alpha-2' }
	],
	[
		'a replacement question',
		409,
		{ state: 'revised', revision: 'rev-alpha-2', question: replacement }
	]
])('the keyboard goes to the status line after %s', async (_name, status, body) => {
	const { container, questions, gate } = await holdWrite();
	const button = await answerByKeyboard(rowOf(container));
	expect(document.activeElement).toBe(button);
	gate.resolve(jsonResponse(body, status));
	await sendEnded(questions);
	expect(document.activeElement).toBe(within(rowOf(container)).getByRole('status'));
});

test('focus moved to another question during the send stays there', async () => {
	const { container, questions, gate } = await holdWrite([qAlpha, qBeta]);
	await answerByKeyboard(rowOf(container));
	const elsewhere = within(rowOf(container, qBeta.id)).getAllByRole('radio')[0]!;
	elsewhere.focus();
	gate.resolve(jsonResponse(answeredReply));
	await sendEnded(questions);
	expect(document.activeElement).toBe(elsewhere);
});

test('a later read names the answered question, not its replacement', async () => {
	const { container, questions, script } = await loseAnswer();
	script.listed = [replacement];
	await questions.refresh();
	flushSync();
	expect(alerts(container)).toContain(qAlpha.text);
	expect(alerts(container)).not.toContain(replacement.text);
});

test('a reply lost after the replacement arrived names the answered question', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	script.listed = [replacement];
	await questions.refresh();
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await sendEnded(questions);
	expect(alerts(container)).toContain(qAlpha.text);
	expect(alerts(container)).not.toContain(replacement.text);
});

test('private rows leave when the last send ends unanswered after a withdrawal', async () => {
	const first = Promise.withResolvers<Response>();
	const second = Promise.withResolvers<Response>();
	const replies = [first.promise, second.promise];
	const { script, fetchImpl } = scriptedService([qAlpha, qBeta]);
	script.write = () => replies.shift()!;
	const { container, questions } = await mountQuestions(fetchImpl);
	await answerFirst(rowOf(container));
	await answerFirst(rowOf(container, qBeta.id));
	script.readStatus = 404;
	await questions.refresh();
	first.resolve(jsonResponse(answeredReply));
	await sendEnded(questions);
	expect(container.querySelectorAll('[data-question-id]')).toHaveLength(2);
	second.reject(new TypeError('lost'));
	await sendEnded(questions, qBeta.id);
	expect(container.querySelectorAll('[data-question-id]')).toHaveLength(0);
	expect(alerts(container)).toContain('HTTP 404');
});

const UNSENT = 'Whether your first answer was applied is unknown, and the retry sent nothing.';

test.each([
	['a newer revision', replacement, 'The question changed.'],
	['a closed question', { ...qAlpha, state: 'closed' }, 'The question is no longer open.']
])('a retry that finds %s says what it cannot know', async (_name, listed, cause) => {
	const { container, questions, script } = await loseAnswer();
	script.listed = [listed];
	await answerFirst(rowOf(container));
	await sendEnded(questions);
	expect(script.posts).toBe(1);
	expect(alerts(container)).toContain(`${cause} ${UNSENT}`);
	expect(words(within(rowOf(container)).getByRole('status'))).toContain(UNSENT);
	expect(words(container)).not.toContain(REFUSED);
	expect(words(container)).not.toContain('while submitting');
});

test.each([
	['closed', { state: 'closed' }],
	['revised', { state: 'revised', revision: 'rev-alpha-2', question: replacement }]
])('a retry refused as %s leaves the first answer open', async (_name, reply) => {
	const { container, questions, script } = await loseAnswer();
	script.write = async () => jsonResponse(reply, 409);
	await answerFirst(rowOf(container));
	await sendEnded(questions);
	expect(script.posts).toBe(2);
	expect(alerts(container)).toContain(RETRY_REFUSED);
	expect(words(rowOf(container))).toContain(RETRY_REFUSED);
	expect(words(container)).not.toContain(REFUSED);
});

test('the keyboard goes to the notices when the pressed retry leaves with its row', async () => {
	const { container, questions, script } = await loseAnswer();
	script.listed = [];
	const retry = within(rowOf(container)).getByRole('button', { name: 'Retry' });
	retry.focus();
	await fireEvent.click(retry);
	await sendEnded(questions);
	expect(container.querySelector('[data-question-id]')).toBeNull();
	await waitFor(() =>
		expect(document.activeElement?.getAttribute('aria-label')).toBe('Answer notices')
	);
});

test('the keyboard goes to the list when the error box leaves with its button', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	script.readStatus = 503;
	await questions.refresh();
	flushSync();
	const box = within(container).getByTestId('questions-error');
	within(box).getByRole('button').focus();
	script.readStatus = 200;
	await questions.refresh();
	await waitFor(() => expect(document.activeElement?.id).toBe('private-questions-h'));
});

test('the keyboard stays in the tab when a sign-out takes the rows', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	script.write = async () => new Response('', { status: 401 });
	// The session is over for the read that follows the refusal too.
	script.readStatus = 401;
	await fireEvent.click(within(rowOf(container)).getAllByRole('radio')[0]!);
	const button = within(rowOf(container)).getByRole('button', { name: 'Submit answer' });
	button.focus();
	await fireEvent.click(button);
	await sendEnded(questions);
	expect(container.querySelector('[data-question-id]')).toBeNull();
	await waitFor(() => expect(container.contains(document.activeElement)).toBe(true));
});

test('a row that leaves does not take the focus from elsewhere', async () => {
	const { container, questions, script } = await loseAnswer();
	const outside = document.createElement('button');
	document.body.append(outside);
	outside.focus();
	script.listed = [];
	await questions.refresh();
	flushSync();
	await new Promise((resolve) => setTimeout(resolve, 0));
	expect(container.querySelector('[data-question-id]')).toBeNull();
	expect(document.activeElement).toBe(outside);
	outside.remove();
});

test('a retry that no longer finds the question ends with a notice', async () => {
	const { container, questions, script } = await loseAnswer();
	script.listed = [];
	await answerFirst(rowOf(container));
	await sendEnded(questions);
	expect(script.posts).toBe(1);
	expect(container.querySelector('[data-question-id]')).toBeNull();
	expect(questions.unconfirmed).toBe(false);
	expect(alerts(container)).toContain('the question is no longer listed');
});

test('a question dropped during a lost send leaves a notice and no row', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	script.listed = [];
	await questions.refresh();
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await sendEnded(questions);
	expect(container.querySelector('[data-question-id]')).toBeNull();
	expect(questions.unconfirmed).toBe(false);
	expect(alerts(container)).toContain('the question is no longer listed');
	expect(alerts(container)).toContain(qAlpha.text);
});

test('a question listed again during the send can still be retried', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	script.listed = [];
	await questions.refresh();
	script.listed = [qAlpha];
	await questions.refresh();
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await sendEnded(questions);
	expect(within(rowOf(container)).getByRole('button', { name: 'Retry' })).toBeTruthy();
	expect(alerts(container)).not.toContain('no longer listed');
});

const EARLIER = 'Your answer was recorded for the earlier version of this question.';

test.each([
	['its reply', 200, answeredReply],
	['a conflict reply holding it', 409, { ...answeredReply, question: replacement }]
])('an answer to a replaced question is said once, by %s', async (_name, status, body) => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	if (status === 200) {
		script.listed = [replacement];
		await questions.refresh();
	}
	gate.resolve(jsonResponse(body, status));
	await sendEnded(questions);
	expect(words(container).split(EARLIER)).toHaveLength(2);
	expect(alerts(container)).toContain(qAlpha.text);
	expect(alerts(container)).not.toContain(replacement.text);
});

test('dismissing moves to the next notice, and from the last one to the list heading', async () => {
	const { script, fetchImpl } = scriptedService([qAlpha, qBeta, qGamma]);
	const { container, questions } = await mountQuestions(fetchImpl);
	script.write = async () => jsonResponse({ state: 'closed' }, 409);
	for (const q of [qAlpha, qBeta, qGamma]) {
		await answerFirst(rowOf(container, q.id));
		await sendEnded(questions, q.id);
	}
	const buttons = () =>
		within(container).queryAllByRole('button', { name: 'Dismiss' }) as HTMLButtonElement[];
	const heading = () => container.querySelector('#private-questions-h');
	expect(buttons()).toHaveLength(3);
	expect(buttons().every((b) => b.classList.contains('dismiss'))).toBe(true);
	const [, middle, last] = buttons();
	middle!.focus();
	await fireEvent.click(middle!);
	await waitFor(() => expect(document.activeElement).toBe(last));
	await fireEvent.click(last!);
	await waitFor(() => expect(document.activeElement).toBe(heading()));
	await fireEvent.click(buttons()[0]!);
	await waitFor(() => expect(document.activeElement).toBe(heading()));
});

test('dismissing the only notice without a list keeps the keyboard in the notices', async () => {
	const { container, questions, script } = await answerClosed();
	await sendEnded(questions);
	script.readStatus = 404;
	await questions.refresh();
	flushSync();
	const dismiss = within(container).getByRole('button', { name: 'Dismiss' });
	dismiss.focus();
	await fireEvent.click(dismiss);
	await waitFor(() =>
		expect(document.activeElement?.getAttribute('aria-label')).toBe('Answer notices')
	);
});

test('the waiting line is for a lost reply, not for a send under way', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerFirst(rowOf(container));
	flushSync();
	expect(words(container)).not.toContain(UNCONFIRMED);
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await sendEnded(questions);
	expect(words(container)).toContain(UNCONFIRMED);
	script.readStatus = 200;
	script.write = () => new Promise<Response>(() => {});
	await answerFirst(rowOf(container));
	await waitFor(() => expect(script.posts).toBe(2));
	flushSync();
	expect(words(container)).toContain(UNCONFIRMED);
	questions.abort();
});

test('a sign-in ends the chance to retry, so nothing is left unconfirmed', async () => {
	const { container, questions, script } = await loseAnswer();
	script.readStatus = 401;
	await questions.refresh();
	expect(questions.unconfirmed).toBe(false);
	script.readStatus = 200;
	await questions.refresh();
	flushSync();
	expectNothingWaits(container, questions);
	expect(within(rowOf(container)).getByRole('button', { name: 'Submit answer' })).toBeTruthy();
});

/** Let the reads, the render and the focus rule end. */
async function shown(): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, 0));
	flushSync();
	await new Promise((resolve) => setTimeout(resolve, 0));
}

/** Take the next list of the service into the page. */
async function reread(questions: QuestionsStore): Promise<void> {
	await questions.refresh();
	await shown();
}

const statusOf = (container: HTMLElement, id?: string) =>
	within(rowOf(container, id)).getByRole('status');
const radioOf = (container: HTMLElement, id?: string) =>
	within(rowOf(container, id)).getAllByRole('radio')[0]!;
const rowIds = (container: HTMLElement) =>
	[...container.querySelectorAll('[data-question-id]')].map((row) =>
		row.getAttribute('data-question-id')
	);

test.each([
	['answered', answeredAlpha('choice-alpha-1')],
	['closed', { ...qAlpha, state: 'closed' }]
])('a held Retry that a later read finds %s hands over to its status', async (_n, listed) => {
	const { container, questions, script } = await loseAnswer();
	within(rowOf(container)).getByRole('button', { name: 'Retry' }).focus();
	script.listed = [listed];
	await reread(questions);
	expect(within(rowOf(container)).queryByRole('button', { name: 'Retry' })).toBeNull();
	expect(document.activeElement).toBe(statusOf(container));
});

test('a held button that a poll removes during the send stays handed over', async () => {
	const { container, questions, gate, script } = await holdWrite();
	await answerByKeyboard(rowOf(container));
	script.listed = [answeredAlpha('choice-alpha-1')];
	await reread(questions);
	expect(document.activeElement).toBe(statusOf(container));
	script.readStatus = 503;
	gate.reject(new TypeError('lost'));
	await sendEnded(questions);
	expect(document.activeElement).toBe(statusOf(container));
});

test('a pressed row that moves to the end of the list keeps the keyboard', async () => {
	const { container, questions, script } = await holdWrite([qAlpha, qBeta, qGamma]);
	const button = await answerByKeyboard(rowOf(container));
	const refocus = vi.spyOn(button, 'focus');
	script.listed = [qBeta, qGamma];
	await reread(questions);
	expect(rowIds(container)).toEqual([qBeta.id, qGamma.id, qAlpha.id]);
	expect(document.activeElement).toBe(button);
	// A poll must not scroll the page after the row.
	expect(refocus).toHaveBeenCalledWith({ preventScroll: true });
	questions.abort();
});

test.each([qAlpha.id, qBeta.id, qGamma.id])(
	'a new order of the rows leaves the keyboard where it was: %s',
	async (id) => {
		const { script, fetchImpl } = scriptedService([qAlpha, qBeta, qGamma]);
		const { container, questions } = await mountQuestions(fetchImpl);
		const radio = radioOf(container, id);
		radio.focus();
		script.listed = [qGamma, qBeta, qAlpha];
		await reread(questions);
		expect(rowIds(container)).toEqual([qGamma.id, qBeta.id, qAlpha.id]);
		expect(document.activeElement).toBe(radio);
	}
);

test('a move that announces a blur, as some browsers do, keeps the keyboard', async () => {
	const { script, fetchImpl } = scriptedService([qAlpha, qBeta, qGamma]);
	const { container, questions } = await mountQuestions(fetchImpl);
	for (const proto of [Element.prototype, CharacterData.prototype]) {
		const before = proto.before;
		vi.spyOn(proto, 'before').mockImplementation(function (this: ChildNode, ...nodes) {
			const active = document.activeElement as HTMLElement;
			if (nodes.some((n) => typeof n !== 'string' && n.contains(active))) active.blur();
			before.apply(this, nodes);
		});
	}
	const radio = radioOf(container);
	radio.focus();
	const blurred = vi.fn();
	radio.addEventListener('focusout', blurred);
	script.listed = [qGamma, qBeta, qAlpha];
	await reread(questions);
	expect(blurred).toHaveBeenCalled();
	expect(document.activeElement).toBe(radio);
	vi.restoreAllMocks();
});

test('a held radio that a read locks hands over to the status line', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	radioOf(container).focus();
	script.listed = [answeredAlpha('choice-alpha-1')];
	await reread(questions);
	expect(radioOf(container).matches(':disabled')).toBe(true);
	expect(document.activeElement).toBe(statusOf(container));
});

test('a sign-out takes the held list heading and the notices take over', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	container.querySelector<HTMLElement>('#private-questions-h')!.focus();
	script.readStatus = 401;
	await reread(questions);
	expect(container.querySelector('#private-questions-h')).toBeNull();
	expect(document.activeElement?.getAttribute('aria-label')).toBe('Answer notices');
});

/** Focus a jump target the way the page does, then let its question leave. */
async function jumpThenDrop(listed: Question) {
	const { script, fetchImpl } = scriptedService([listed]);
	const mounted = await mountQuestions(fetchImpl);
	const target = mounted.container.querySelector<HTMLElement>(`#decision-${listed.id}`)!;
	target.setAttribute('tabindex', '-1');
	target.focus();
	script.listed = [];
	await reread(mounted.questions);
	expect(target.isConnected).toBe(false);
	return mounted;
}

test('a jump target that leaves hands over to the list heading', async () => {
	const { container } = await jumpThenDrop(qAlpha);
	expect(document.activeElement).toBe(container.querySelector('#private-questions-h'));
});

test('a jump target that leaves hands over to the request that takes its name', async () => {
	await jumpThenDrop(coveredAlpha);
	expect(document.activeElement?.id).toBe('decision-example-decision-1');
	expect(document.activeElement?.classList.contains('row')).toBe(true);
});

test('a held Submit that a new revision disables hands over to the status line', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	await fireEvent.click(radioOf(container));
	const button = within(rowOf(container)).getByRole('button', { name: 'Submit answer' });
	button.focus();
	script.listed = [{ ...qAlpha, revision: 'rev-alpha-2' }];
	await reread(questions);
	expect(button.isConnected).toBe(true);
	expect(button.matches(':disabled')).toBe(true);
	expect(document.activeElement).toBe(statusOf(container));
});

test('a removal does not pull back focus that has just gone elsewhere', async () => {
	const { fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	radioOf(container).focus();
	const outside = document.createElement('button');
	document.body.append(outside);
	outside.focus();
	// In the same task, so the tab has not judged the blur yet when the rows leave.
	questions.requireSignin();
	flushSync();
	await shown();
	expect(container.querySelector('[data-question-id]')).toBeNull();
	expect(document.activeElement).toBe(outside);
	outside.remove();
});

test('focus that the operator took away is not pulled back', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions } = await mountQuestions(fetchImpl);
	const radio = radioOf(container);
	radio.focus();
	radio.blur();
	await shown();
	script.listed = [];
	await reread(questions);
	expect(document.activeElement).toBe(document.body);
});

test('a reply does not fetch back focus that the operator took away', async () => {
	const { container, questions, gate } = await holdWrite();
	const button = await answerByKeyboard(rowOf(container));
	button.blur();
	await shown();
	gate.resolve(jsonResponse(answeredReply));
	await sendEnded(questions);
	await shown();
	expect(document.activeElement).toBe(document.body);
});

test('a closed tab leaves the focus alone', async () => {
	const { script, fetchImpl } = scriptedService();
	const { container, questions, unmount } = await mountQuestions(fetchImpl);
	radioOf(container).focus();
	script.listed = [];
	await questions.refresh();
	flushSync();
	unmount();
	await shown();
	expect(document.activeElement).toBe(document.body);
});
