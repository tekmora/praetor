// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { QuestionsStore, WITHDRAWN_POLL_MS } from './questions.svelte.ts';
import { afterEach, expect, test, vi } from 'vitest';
import {
	QUESTIONS_URL,
	answerUrl,
	fetchQuestions,
	submitQuestionAnswer,
	type Question
} from './questions.ts';

const sampleQuestion: Question = {
	id: 'example-q-1',
	revision: 'rev-01',
	text: 'Choose synthetic rollout window',
	rationale: 'Window A avoids overlap with batch verification.',
	choices: [
		{
			id: 'win-a',
			label: 'Window A',
			description: 'Runs after synthetic batch check finishes.',
			recommended: true
		},
		{ id: 'win-b', label: 'Window B', description: 'Runs immediately.' }
	]
};

afterEach(() => {
	vi.useRealTimers();
});

/** Encode test replies with the wire format used by the console. */
function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

test('fetchQuestions sends same-origin GET with no-store, manual redirect and JSON accept', async () => {
	const fetchImpl = vi.fn(async () => jsonResponse({ questions: [sampleQuestion] }));
	const result = await fetchQuestions({ fetchImpl });
	expect(fetchImpl).toHaveBeenCalledWith(QUESTIONS_URL, {
		method: 'GET',
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'manual',
		headers: { accept: 'application/json' },
		signal: expect.any(AbortSignal)
	});
	expect(result).toEqual({
		kind: 'ok',
		entries: [{ question: sampleQuestion, outcome: null }]
	});
});

test('fetchQuestions parses numeric revisions and server-confirmed reload outcomes', async () => {
	const payload = {
		questions: [
			{
				...sampleQuestion,
				id: 'q-num-0',
				revision: 0,
				outcome: { state: 'answered', choiceId: 'win-a', revision: 0 }
			},
			{
				...sampleQuestion,
				id: 'q-ans-obj',
				revision: 7,
				answer: { choiceId: 'win-b' }
			},
			{
				...sampleQuestion,
				id: 'q-closed',
				revision: 'r9',
				state: 'closed'
			}
		]
	};
	const result = await fetchQuestions({ fetchImpl: async () => jsonResponse(payload) });
	expect(result).toEqual({
		kind: 'ok',
		entries: [
			{
				question: { ...sampleQuestion, id: 'q-num-0', revision: 0 },
				outcome: { state: 'answered', choiceId: 'win-a', revision: 0 }
			},
			{
				question: { ...sampleQuestion, id: 'q-ans-obj', revision: 7 },
				outcome: { state: 'answered', choiceId: 'win-b', revision: 7 }
			},
			{
				question: { ...sampleQuestion, id: 'q-closed', revision: 'r9' },
				outcome: { state: 'closed' }
			}
		]
	});
});

test('fetchQuestions maps HTTP 404 to absent for static deployments', async () => {
	const result = await fetchQuestions({
		fetchImpl: async () => new Response('not found', { status: 404 })
	});
	expect(result).toEqual({ kind: 'absent' });
});

test.each([
	() => Object.defineProperty(Response.error(), 'type', { value: 'opaqueredirect' }),
	() => new Response('', { status: 401 }),
	() => new Response('', { status: 403 }),
	() =>
		new Response('<html>Sign in</html>', { status: 200, headers: { 'content-type': 'text/html' } })
])('fetchQuestions detects unauthenticated response %#', async (makeRes) => {
	const result = await fetchQuestions({ fetchImpl: async () => makeRes() });
	expect(result).toEqual({
		kind: 'error',
		error: { kind: 'signin', message: 'Session ended: sign in again to answer questions.' }
	});
});

test('fetchQuestions classifies 503 unavailable, offline, network, timeout and caller abort', async () => {
	const unavailable = await fetchQuestions({
		fetchImpl: async () => new Response('unavailable', { status: 503 })
	});
	expect(unavailable).toEqual({
		kind: 'error',
		error: { kind: 'unavailable', message: 'Private questions service unavailable (HTTP 503).' }
	});

	const offline = await fetchQuestions({
		/** Simulate a rejected request while the browser reports it is offline. */
		fetchImpl: async () => {
			throw new TypeError('Failed to fetch');
		},
		isOnline: () => false
	});
	expect(offline.kind === 'error' && offline.error.kind).toBe('offline');

	const net = await fetchQuestions({
		/** Reject the request while online to exercise the network error path. */
		fetchImpl: async () => {
			throw new TypeError('Failed to fetch');
		},
		isOnline: () => true
	});
	expect(net.kind === 'error' && net.error.kind).toBe('network');

	const timedOut = await fetchQuestions({
		timeoutMs: 15,
		fetchImpl: (_url, init) =>
			new Promise((_, reject) => {
				init?.signal?.addEventListener('abort', () =>
					reject(new DOMException('aborted', 'AbortError'))
				);
			})
	});
	expect(timedOut.kind === 'error' && timedOut.error.kind).toBe('timeout');

	const controller = new AbortController();
	const pending = fetchQuestions(
		{
			fetchImpl: (_url, init) =>
				new Promise((_, reject) => {
					init?.signal?.addEventListener('abort', () =>
						reject(new DOMException('aborted', 'AbortError'))
					);
				})
		},
		controller.signal
	);
	controller.abort();
	expect(await pending).toEqual({ kind: 'cancelled' });
});

test.each([
	'not-json',
	JSON.stringify({}),
	JSON.stringify({ questions: [{ ...sampleQuestion, revision: '' }] }),
	JSON.stringify({
		questions: [
			{
				...sampleQuestion,
				choices: [
					{ id: 'dup', label: 'One' },
					{ id: 'dup', label: 'Two' }
				]
			}
		]
	}),
	JSON.stringify({
		questions: [{ ...sampleQuestion, outcome: { state: 'revised', revision: 'r2' } }]
	})
])('fetchQuestions rejects malformed payload %# without leaking content', async (raw) => {
	const result = await fetchQuestions({
		fetchImpl: async () =>
			new Response(raw, { status: 200, headers: { 'content-type': 'application/json' } })
	});
	expect(result).toEqual({
		kind: 'error',
		error: {
			kind: 'invalid',
			message: 'Private questions response did not match the expected format.'
		}
	});
});

test('answerUrl encodes special characters in question ids and refuses empty id', () => {
	expect(answerUrl('repo/slug?x=1#frag')).toBe(
		'/api/v1/questions/repo%2Fslug%3Fx%3D1%23frag/answer'
	);
	expect(() => answerUrl('')).toThrow('Question id is required');
});

test('submitQuestionAnswer posts opaque revision and confirms only matching authoritative replies', async () => {
	const fetchImpl = vi.fn(async () =>
		jsonResponse({ state: 'answered', choiceId: 'win-a', revision: '007' })
	);
	const res = await submitQuestionAnswer(
		{ questionId: 'example-q-1', revision: '007', choiceId: 'win-a' },
		{ fetchImpl }
	);
	expect(fetchImpl).toHaveBeenCalledWith('/api/v1/questions/example-q-1/answer', {
		method: 'POST',
		credentials: 'same-origin',
		cache: 'no-store',
		redirect: 'manual',
		headers: { accept: 'application/json', 'content-type': 'application/json' },
		body: JSON.stringify({ questionId: 'example-q-1', revision: '007', choiceId: 'win-a' }),
		signal: expect.any(AbortSignal)
	});
	expect(res).toEqual({
		kind: 'confirmed',
		outcome: { state: 'answered', choiceId: 'win-a', revision: '007' }
	});
});

test('submitQuestionAnswer refuses premature confirmation on 204, empty JSON or 5xx', async () => {
	const req = { questionId: 'example-q-1', revision: 1, choiceId: 'win-a' };
	await expect(
		submitQuestionAnswer(req, { fetchImpl: async () => new Response(null, { status: 204 }) })
	).rejects.toThrow();
	await expect(
		submitQuestionAnswer(req, { fetchImpl: async () => jsonResponse({}) })
	).rejects.toThrow();
	await expect(
		submitQuestionAnswer(req, { fetchImpl: async () => jsonResponse({ ok: true }) })
	).rejects.toThrow();
	await expect(
		submitQuestionAnswer(req, { fetchImpl: async () => new Response('err', { status: 502 }) })
	).rejects.toThrow();
});

test('submitQuestionAnswer handles 401/403 and 409 conflicts including fresh question revisions', async () => {
	const req = { questionId: 'example-q-1', revision: 'rev-01', choiceId: 'win-b' };

	for (const status of [401, 403]) {
		const auth = await submitQuestionAnswer(req, {
			fetchImpl: async () => new Response('', { status })
		});
		expect(auth).toEqual({ kind: 'unauthenticated' });
	}

	const freshQuestion: Question = {
		...sampleQuestion,
		revision: 'rev-02',
		text: 'Updated synthetic rollout window'
	};
	const revisedWithBody = await submitQuestionAnswer(req, {
		fetchImpl: async () =>
			jsonResponse({ state: 'revised', revision: 'rev-02', question: freshQuestion }, 409)
	});
	expect(revisedWithBody).toEqual({
		kind: 'conflict',
		outcome: { state: 'revised', revision: 'rev-02' },
		question: freshQuestion
	});

	const mismatched200 = await submitQuestionAnswer(req, {
		fetchImpl: async () =>
			jsonResponse({ state: 'answered', choiceId: 'win-a', revision: 'rev-01' })
	});
	expect(mismatched200).toEqual({
		kind: 'conflict',
		outcome: { state: 'answered', choiceId: 'win-a', revision: 'rev-01' }
	});

	const closed409 = await submitQuestionAnswer(req, {
		fetchImpl: async () => jsonResponse({ state: 'closed' }, 409)
	});
	expect(closed409).toEqual({ kind: 'conflict', outcome: { state: 'closed' } });
});

const canonicalRevision = '1'.repeat(64);
const canonicalId = 'canonical-away';
const canonicalChoiceId = 'a';
const canonicalToken = 'canonical-receipt';
const canonicalQuestion = {
	id: canonicalId,
	revision: canonicalRevision,
	text: 'Canonical question',
	choices: [
		{ id: canonicalChoiceId, label: 'A' },
		{ id: 'b', label: 'B' }
	]
};
const canonicalRow = {
	state: 'answered',
	currentRevision: canonicalRevision,
	confirmedChoiceId: canonicalChoiceId,
	questionId: canonicalId,
	receiptId: canonicalToken
};
const canonicalReceipt = {
	id: canonicalToken,
	question_id: canonicalId,
	choice_id: canonicalChoiceId,
	revision: canonicalRevision
};
const canonicalStatus = {
	question_id: canonicalId,
	revision: canonicalRevision,
	state: 'answered',
	choice_id: canonicalChoiceId,
	receipt_id: canonicalToken
};
const canonicalPending = {
	...canonicalQuestion,
	id: 'canonical-old',
	state: 'pending',
	row: { questionId: 'canonical-old', state: 'pending', currentRevision: canonicalRevision }
};
const canonicalAnswered = {
	...canonicalQuestion,
	state: 'answered',
	receipt: canonicalReceipt,
	row: canonicalRow
};
const canonicalConfirmed = {
	outcome: 'confirmed',
	receipt: canonicalReceipt,
	status: canonicalStatus,
	row: canonicalRow
};

type CanonicalEntries = Extract<
	Awaited<ReturnType<typeof fetchQuestions>>,
	{ kind: 'ok' }
>['entries'];

/** Load canonical records through the same parser as the live endpoint. */
async function canonicalLoad(...entries: unknown[]): Promise<CanonicalEntries> {
	const fetchImpl = vi.fn(async () => jsonResponse({ questions: entries }));
	const result = await fetchQuestions({ fetchImpl });
	if (result.kind !== 'ok') throw new Error(`Expected ok result, got ${result.kind}`);
	return result.entries;
}

/** Exercise submission with a controlled status and response body. */
function canonicalSubmit(body: unknown, status = 200, choiceId = canonicalChoiceId) {
	return submitQuestionAnswer(
		{ questionId: canonicalId, revision: canonicalRevision, choiceId },
		{ fetchImpl: vi.fn(async () => jsonResponse(body, status)) }
	);
}

test('canonical reload keeps fresh pending separate from answered choice', async () => {
	const [pending, answered] = await canonicalLoad(canonicalPending, canonicalAnswered);
	if (!pending || !answered) throw new Error('Expected both fixture questions');
	expect(pending.question.id).toBe('canonical-old');
	expect(pending.outcome).toBeNull();
	expect(answered.outcome).toMatchObject({ state: 'answered', choiceId: canonicalChoiceId });
});

test.each([
	['withdrawn', {}, {}],
	['expired', {}, {}],
	['superseded', { superseded_by: 'canonical-next' }, { supersededBy: 'canonical-next' }]
] as const)(
	'canonical %s view closes and retains revision',
	async (state, wireTarget, rowTarget) => {
		const [entry] = await canonicalLoad({
			...canonicalQuestion,
			state,
			...wireTarget,
			row: { questionId: canonicalId, state, currentRevision: canonicalRevision, ...rowTarget }
		});
		if (!entry) throw new Error('Expected the terminal question');
		expect(entry.question).toMatchObject({ id: canonicalId, revision: canonicalRevision });
		expect(entry.outcome?.state).toBe('closed');
		if (state === 'superseded') expect(JSON.stringify(entry)).not.toContain('canonical-next');
	}
);

test('canonical confirmed receipt resolves only the matching authoritative answer', async () => {
	const res = await canonicalSubmit(canonicalConfirmed);
	expect(res.kind).toBe('confirmed');
});

test('canonical second-tab conflict preserves the already confirmed choice', async () => {
	const res = await canonicalSubmit(
		{
			...canonicalConfirmed,
			outcome: 'conflict',
			reason: 'choice_conflict',
			row: { ...canonicalRow, submittedChoiceId: 'b' }
		},
		409,
		'b'
	);
	expect(res.kind).toBe('conflict');
	if (res.kind !== 'conflict') throw new Error(`Expected conflict, got ${res.kind}`);
	expect(res.outcome).toMatchObject({ state: 'answered', choiceId: canonicalChoiceId });
});

test.each([
	['wrong question id', { receipt: { ...canonicalReceipt, question_id: 'wrong' } }],
	['wrong receipt id', { row: { ...canonicalRow, receiptId: 'wrong' } }],
	['revision mismatch', { status: { ...canonicalStatus, revision: '2'.repeat(64) } }],
	['contradictory answered state', { row: { ...canonicalRow, state: 'withdrawn' } }],
	['choice mismatch', { receipt: { ...canonicalReceipt, choice_id: 'b' } }]
])('canonical confirmation rejects %s', async (_label, mutation) => {
	await expect(canonicalSubmit({ ...canonicalConfirmed, ...mutation })).rejects.toThrow();
});

/** Model an ambiguous write without automatically repeating the POST. */
async function lostResponse(entries: unknown[], choiceId = canonicalChoiceId) {
	const methods: string[] = [];
	const result = submitQuestionAnswer(
		{ questionId: canonicalId, revision: canonicalRevision, choiceId },
		{
			/** Lose the write response and serve authoritative state on the next read. */
			fetchImpl: async (_url, init) => {
				methods.push(init?.method ?? 'GET');
				if (init?.method === 'POST') throw new TypeError('Connection lost after recording');
				return jsonResponse({ questions: entries });
			}
		}
	);
	return { result, methods };
}

test('a lost response reads the matching native receipt without posting the answer twice', async () => {
	const { result, methods } = await lostResponse([canonicalPending, canonicalAnswered]);
	expect(await result).toEqual({
		kind: 'confirmed',
		outcome: { state: 'answered', choiceId: canonicalChoiceId, revision: canonicalRevision }
	});
	expect(methods).toEqual(['POST', 'GET']);
	const conflict = await lostResponse([canonicalAnswered], 'b');
	expect(await conflict.result).toMatchObject({
		kind: 'conflict',
		outcome: { state: 'answered', choiceId: canonicalChoiceId }
	});
	expect(conflict.methods).toEqual(['POST', 'GET']);
});

test.each([
	['missing row', []],
	[
		'pending row',
		[
			{
				...canonicalQuestion,
				state: 'pending',
				row: { questionId: canonicalId, currentRevision: canonicalRevision, state: 'pending' }
			}
		]
	],
	['duplicate rows', [canonicalAnswered, canonicalAnswered]],
	[
		'inconsistent receipt',
		[{ ...canonicalAnswered, receipt: { ...canonicalReceipt, question_id: 'other' } }]
	],
	[
		'unbound legacy summary',
		[
			{
				...canonicalQuestion,
				outcome: { state: 'answered', choiceId: canonicalChoiceId, revision: canonicalRevision }
			}
		]
	]
] as const)('a lost response stays unconfirmed with %s', async (_name, rows) => {
	const { result, methods } = await lostResponse([...rows]);
	await expect(result).rejects.toThrow('Connection lost');
	expect(methods).toEqual(['POST', 'GET']);
});

test('a new native revision after response loss leaves the lost answer unconfirmed', async () => {
	const revision = '8'.repeat(64);
	const fresh = {
		...canonicalQuestion,
		revision,
		state: 'pending',
		row: { questionId: canonicalId, currentRevision: revision, state: 'pending' }
	};
	const { result, methods } = await lostResponse([fresh]);
	await expect(result).rejects.toThrow();
	expect(methods).toEqual(['POST', 'GET']);
});

test('legacy confirmation cannot confirm the same choice at a different revision', async () => {
	const req = { questionId: sampleQuestion.id, revision: 'rev-01', choiceId: 'win-a' };
	await expect(
		submitQuestionAnswer(req, {
			fetchImpl: async () =>
				jsonResponse({ state: 'answered', choiceId: 'win-a', revision: 'rev-02' })
		})
	).rejects.toThrow();
});

test.each([401, 403, 404])('HTTP %i drops previously loaded private data', async (status) => {
	let denied = false;
	const store = new QuestionsStore({
		fetchImpl: async () =>
			denied ? new Response(null, { status }) : jsonResponse({ questions: [canonicalAnswered] })
	});
	await store.refresh();
	const previous = store.items[0]!;
	expect(store.outcomeFor(previous)?.state).toBe('answered');
	denied = true;
	await store.refresh();
	expect(store.items).toEqual([]);
	expect(store.outcomeFor(previous)).toBeNull();
	expect(store.loaded).toBe(false);
	expect(store.signinRequired).toBe(status !== 404);
});

test.each(['replace', 'deny'])('a late GET cannot undo %s', async (operation) => {
	let late = false;
	const response = Promise.withResolvers<Response>();
	const store = new QuestionsStore({
		fetchImpl: async () => (late ? response.promise : jsonResponse({ questions: [sampleQuestion] }))
	});
	await store.refresh();
	late = true;
	const poll = store.refresh();
	if (operation === 'deny') store.requireSignin();
	else
		store.recordOutcome(
			sampleQuestion.id,
			sampleQuestion.revision,
			{ state: 'revised', revision: 'rev-02' },
			{ ...sampleQuestion, revision: 'rev-02' }
		);
	response.resolve(jsonResponse({ questions: [sampleQuestion] }));
	await poll;
	expect(store.items.map((q) => q.revision)).toEqual(operation === 'deny' ? [] : ['rev-02']);
	expect(store.loading).toBe(false);
});

test.each([true, false])(
	'reconcile before a second POST after a lost response (abort %s)',
	async (abort) => {
		const methods: string[] = [];
		const controller = new AbortController();
		let offline = true;
		const store = new QuestionsStore({
			/** Simulate a committed write followed by loss of the response and first read. */
			fetchImpl: async (_url, init) => {
				methods.push(init?.method ?? 'GET');
				if (offline) {
					if (abort) controller.abort();
					throw new Error('lost');
				}
				return jsonResponse({ questions: [canonicalAnswered] });
			}
		});
		const request = {
			questionId: canonicalId,
			revision: canonicalRevision,
			choiceId: canonicalChoiceId
		};
		await expect(store.submit(request, controller.signal)).rejects.toThrow();
		offline = false;
		const next = await store.submit({ ...request, choiceId: 'b' });
		expect(next.kind).toBe('conflict');
		expect(methods.filter((m) => m === 'POST')).toHaveLength(1);
		expect(methods.at(-1)).toBe('GET');
	}
);

test('retry waits for a unique pending row before issuing a new write', async () => {
	const methods: string[] = [];
	let pending = false;
	const store = new QuestionsStore({
		/** Keep the write ambiguous until the server confirms the revision is still open. */
		fetchImpl: async (_url, init) => {
			const method = init?.method ?? 'GET';
			methods.push(method);
			if (!pending) throw new Error('unreachable');
			if (method === 'POST') return jsonResponse(canonicalConfirmed);
			return jsonResponse({
				questions: [
					{
						...canonicalQuestion,
						state: 'pending',
						row: { questionId: canonicalId, currentRevision: canonicalRevision, state: 'pending' }
					}
				]
			});
		}
	});
	const request = {
		questionId: canonicalId,
		revision: canonicalRevision,
		choiceId: canonicalChoiceId
	};
	await expect(store.submit(request)).rejects.toThrow();
	await expect(store.submit(request)).rejects.toThrow();
	expect(methods).toEqual(['POST', 'GET', 'GET']);
	pending = true;
	await expect(store.submit(request)).resolves.toMatchObject({ kind: 'confirmed' });
	expect(methods).toEqual(['POST', 'GET', 'GET', 'GET', 'POST']);
});

const sampleRequest = {
	questionId: sampleQuestion.id,
	revision: sampleQuestion.revision,
	choiceId: 'win-a'
};

test('a legacy pending row permits a retry only after a fresh read', async () => {
	const methods: string[] = [];
	let writes = 0;
	const store = new QuestionsStore({
		/** Simulate a transient failure and a subsequent authoritative legacy read. */
		fetchImpl: async (_url, init) => {
			methods.push(init?.method ?? 'GET');
			if (init?.method !== 'POST') return jsonResponse({ questions: [sampleQuestion] });
			if (++writes === 1) return new Response(null, { status: 503 });
			return jsonResponse({
				state: 'answered',
				revision: sampleQuestion.revision,
				choiceId: 'win-a'
			});
		}
	});
	await expect(store.submit(sampleRequest)).rejects.toThrow();
	expect(store.unconfirmed).toBe(true);
	await expect(store.submit(sampleRequest)).resolves.toMatchObject({ kind: 'confirmed' });
	expect(methods).toEqual(['POST', 'GET', 'GET', 'POST']);
	expect(store.unconfirmed).toBe(false);
});

test('a fresh question cannot inherit an old answer even when a choice ID is reused', async () => {
	const fresh = { ...sampleQuestion, revision: 'rev-02' };
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) =>
			init?.method === 'POST'
				? jsonResponse(
						{
							state: 'answered',
							revision: sampleQuestion.revision,
							choiceId: 'win-a',
							question: fresh
						},
						409
					)
				: jsonResponse({ questions: [sampleQuestion] })
	});
	await store.refresh();
	await store.submit({ ...sampleRequest, choiceId: 'win-b' });
	expect(store.items).toEqual([fresh]);
	expect(store.outcomeFor(fresh)).toBeNull();
});

test('the next authoritative pending row clears a local confirmation', async () => {
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) =>
			init?.method === 'POST'
				? jsonResponse(canonicalConfirmed)
				: jsonResponse({
						questions: [
							{
								...canonicalQuestion,
								state: 'pending',
								row: {
									questionId: canonicalId,
									currentRevision: canonicalRevision,
									state: 'pending'
								}
							}
						]
					})
	});
	await store.refresh();
	await store.submit({
		questionId: canonicalId,
		revision: canonicalRevision,
		choiceId: canonicalChoiceId
	});
	expect(store.outcomeFor(store.items[0]!)?.state).toBe('answered');
	await store.refresh();
	expect(store.outcomeFor(store.items[0]!)).toBeNull();
});

test.each(['constructor', 'toString', '__proto__'])(
	'ordinary ID %s does not inherit an outcome',
	(id) => {
		const store = new QuestionsStore();
		expect(store.outcomeFor({ ...sampleQuestion, id })).toBeNull();
	}
);

test.each(['.', '..', 'z'.repeat(129)])(
	'invalid path segment refused by listing and POST: %s',
	async (id) => {
		expect(() => answerUrl(id)).toThrow();
		const result = await fetchQuestions({
			fetchImpl: async () => jsonResponse({ questions: [{ ...sampleQuestion, id }] })
		});
		expect(result.kind).toBe('error');
	}
);

test('duplicate questions and excessive choice lists cannot be rendered', async () => {
	const choices = Array.from({ length: 33 }, (_, i) => ({ id: String(i), label: 'choice' }));
	for (const questions of [[sampleQuestion, sampleQuestion], [{ ...sampleQuestion, choices }]]) {
		const result = await fetchQuestions({ fetchImpl: async () => jsonResponse({ questions }) });
		expect(result.kind).toBe('error');
	}
});

test.each(['abort', 'requireSignin'] as const)(
	'application %s cancels outstanding writes and ignores late replies',
	async (stop) => {
		const reply = Promise.withResolvers<Response>();
		let signal: AbortSignal | undefined;
		const store = new QuestionsStore({
			/** Keep the response pending until after store disposal. */
			fetchImpl: async (_url, init) => {
				signal = init?.signal ?? undefined;
				return reply.promise;
			}
		});
		const pending = store.submit(sampleRequest);
		store[stop]();
		expect(signal?.aborted).toBe(true);
		reply.resolve(
			jsonResponse({ state: 'answered', revision: sampleQuestion.revision, choiceId: 'win-a' })
		);
		await expect(pending).rejects.toThrow();
		expect(store.outcomeFor(sampleQuestion)).toBeNull();
	}
);

/** Load one list into a fresh store and say whether it was taken. */
async function loaded(questions: unknown[]) {
	const store = new QuestionsStore({ fetchImpl: async () => jsonResponse({ questions }) });
	await store.refresh();
	return { store, result: store.error?.kind ?? 'ok' };
}

/** Questions with distinct IDs. */
const many = (n: number) =>
	Array.from({ length: n }, (_, i) => ({ ...sampleQuestion, id: `q-${i}` }));

/** Choices with distinct IDs. */
const choiceList = (n: number) =>
	Array.from({ length: n }, (_, i) => ({ id: String(i), label: 'choice' }));

test.each([
	[1024, 'ok'],
	[1025, 'invalid']
])('a list of %i questions is %s', async (count, expected) => {
	const { store, result } = await loaded(many(count));
	expect(result).toBe(expected);
	expect(store.items).toHaveLength(expected === 'ok' ? count : 0);
});

test.each([
	[32, 'ok'],
	[33, 'invalid']
])('a question with %i choices is %s', async (count, expected) => {
	const { result } = await loaded([{ ...sampleQuestion, choices: choiceList(count) }]);
	expect(result).toBe(expected);
});

test.each([
	[128, 'ok'],
	[129, 'invalid']
])('an ID of %i characters is %s', async (length, expected) => {
	const { result } = await loaded([{ ...sampleQuestion, id: 'z'.repeat(length) }]);
	expect(result).toBe(expected);
});

test.each([
	['question text', (t: string) => ({ ...sampleQuestion, text: t })],
	['rationale', (t: string) => ({ ...sampleQuestion, rationale: t })],
	['choice label', (t: string) => ({ ...sampleQuestion, choices: [{ id: 'a', label: t }] })],
	[
		'choice description',
		(t: string) => ({ ...sampleQuestion, choices: [{ id: 'a', label: 'A', description: t }] })
	]
])('the %s takes 100,000 characters and no more', async (_field, build) => {
	expect((await loaded([build('x'.repeat(100_000))])).result).toBe('ok');
	expect((await loaded([build('x'.repeat(100_001))])).result).toBe('invalid');
});

test.each(['__proto__', 'constructor', 'toString'])(
	'a listed question with ID %s keeps its own outcome and inherits none',
	async (id) => {
		const outcome = { state: 'answered', choiceId: 'win-a', revision: 'rev-01' };
		const answered = await loaded([{ ...sampleQuestion, id, outcome }]);
		expect(answered.store.outcomeFor(answered.store.items[0]!)).toEqual(outcome);
		const open = await loaded([{ ...sampleQuestion, id }]);
		expect(open.store.outcomeFor(open.store.items[0]!)).toBeNull();
	}
);

/** A recorded answer for one revision of the sample question. */
const answeredAt = (revision: string) => ({
	state: 'answered' as const,
	choiceId: 'win-a',
	revision
});

test('a recorded answer is not shown for another revision', async () => {
	const { store } = await loaded([{ ...sampleQuestion, outcome: answeredAt('rev-01') }]);
	expect(store.outcomeFor(sampleQuestion)).toEqual(answeredAt('rev-01'));
	expect(store.outcomeFor({ ...sampleQuestion, revision: 'rev-02' })).toBeNull();
});

test('an answer the server holds for another revision is not recorded for this one', async () => {
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) =>
			init?.method === 'POST'
				? jsonResponse(answeredAt('rev-02'), 409)
				: jsonResponse({ questions: [sampleQuestion] })
	});
	await store.refresh();
	await expect(store.submit(sampleRequest)).resolves.toMatchObject({ kind: 'conflict' });
	expect(store.outcomeFor(store.items[0]!)).toBeNull();
});

test('a late reply for a replaced revision changes nothing on screen', async () => {
	const current = { ...sampleQuestion, revision: 'rev-03', outcome: answeredAt('rev-03') };
	const { store } = await loaded([current]);
	const shown = store.items[0]!;
	store.recordOutcome(shown.id, 'rev-01', answeredAt('rev-01'));
	expect(store.outcomeFor(shown)).toEqual(answeredAt('rev-03'));
	const between = { ...sampleQuestion, revision: 'rev-02' };
	store.recordOutcome(shown.id, 'rev-01', { state: 'revised', revision: 'rev-02' }, between);
	expect(store.items[0]!.revision).toBe('rev-03');
});

/** A list service whose status the test sets, with a count of the reads made. */
function pacedService() {
	vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
	const service = {
		status: 200,
		reads: 0,
		onRead: () => {},
		reply: (): Promise<Response> => Promise.reject(new TypeError('lost'))
	};
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) => {
			if (init?.method === 'POST') return service.reply();
			service.reads++;
			service.onRead();
			return service.status === 200
				? jsonResponse({ questions: [sampleQuestion] })
				: new Response('', { status: service.status });
		}
	});
	return { service, store };
}

/** A store that has shown a list and then met a 404. */
async function withdrawnStore() {
	const paced = pacedService();
	await paced.store.refresh();
	paced.service.status = 404;
	await paced.store.refresh();
	return paced;
}

test('notices about a withdrawn service lead to one read in five minutes', async () => {
	const { service, store } = await withdrawnStore();
	const start = service.reads;
	await store.poll();
	await store.poll();
	expect(service.reads - start).toBe(0);
	service.onRead = () => void store.poll();
	await vi.advanceTimersByTimeAsync(WITHDRAWN_POLL_MS);
	expect(service.reads - start).toBe(1);
	await vi.advanceTimersByTimeAsync(WITHDRAWN_POLL_MS - 1);
	expect(service.reads - start).toBe(1);
	await vi.advanceTimersByTimeAsync(1);
	expect(service.reads - start).toBe(2);
	store.abort();
	await vi.advanceTimersByTimeAsync(WITHDRAWN_POLL_MS);
	expect(service.reads - start).toBe(2);
});

test('notices during every read give four reads at once and one later', async () => {
	const { service, store } = pacedService();
	await store.refresh();
	const start = service.reads;
	service.onRead = () => void store.poll();
	await store.poll();
	expect(service.reads - start).toBe(4);
	service.onRead = () => {};
	// The one later read waits out its pause; a notice alone does not send it at once.
	await vi.advanceTimersByTimeAsync(4_999);
	expect(service.reads - start).toBe(4);
	await vi.advanceTimersByTimeAsync(1);
	expect(service.reads - start).toBe(5);
	await vi.advanceTimersByTimeAsync(60_000);
	expect(service.reads - start).toBe(5);
	store.abort();
});

test.each([401, 503])('HTTP %i ends the slow reading of a withdrawn service', async (status) => {
	const { service, store } = await withdrawnStore();
	await vi.advanceTimersByTimeAsync(WITHDRAWN_POLL_MS);
	service.status = status;
	await store.poll();
	service.status = 200;
	const start = service.reads;
	await vi.advanceTimersByTimeAsync(60_000);
	await store.poll();
	expect(service.reads - start).toBe(1);
	store.abort();
});

/** A withdrawn service with an answer under way whose reply the test releases by hand. */
async function answeredAfterWithdrawal() {
	const paced = pacedService();
	await paced.store.refresh();
	const gate = Promise.withResolvers<Response>();
	paced.service.reply = () => gate.promise;
	const sent = paced.store.submit(sampleRequest);
	paced.service.status = 404;
	await paced.store.refresh();
	return { ...paced, gate, sent };
}

test('a confirming reply to an answer ends the slow reading', async () => {
	const { service, store, gate, sent } = await answeredAfterWithdrawal();
	gate.resolve(jsonResponse({ state: 'answered', choiceId: 'win-a', revision: 'rev-01' }));
	await sent;
	service.status = 200;
	const start = service.reads;
	await store.poll();
	expect(service.reads - start).toBe(1);
	store.abort();
});

test('a signed-out reply to an answer is followed by a read at once, however slow the pace', async () => {
	const { service, store, gate, sent } = await answeredAfterWithdrawal();
	const start = service.reads;
	gate.resolve(jsonResponse({}, 401));
	await sent;
	expect(service.reads - start).toBe(1);
	store.abort();
});

test('a write that cuts a running read short reads again', async () => {
	let hold = false;
	let held = 0;
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) => {
			if (init?.method === 'POST')
				return jsonResponse({ state: 'answered', choiceId: 'win-a', revision: 'rev-01' });
			if (!hold) return jsonResponse({ questions: [sampleQuestion] });
			held++;
			return new Promise<Response>(() => {});
		}
	});
	await store.refresh();
	hold = true;
	void store.poll();
	expect(held).toBe(1);
	await store.submit(sampleRequest);
	expect(held).toBe(2);
	store.abort();
});

test('a sign-in heard between a read and its follow-up is asked about once', async () => {
	const signals: (AbortSignal | null | undefined)[] = [];
	const store = new QuestionsStore({
		fetchImpl: async (_url, init) => {
			signals.push(init?.signal);
			return jsonResponse({ questions: [sampleQuestion] });
		}
	});
	await store.refresh();
	const error = { kind: 'signin' as const, message: '' };
	const signin = { ok: false as const, error, file: 'cards' as const, read: 1 };
	let armed = false;
	/** The next reading of the clock is taken while the list is applied. */
	const now = () => {
		if (armed) void store.heedFiles([Promise.resolve([signin])]);
		armed = false;
		return Date.now();
	};
	const read = store.refresh(now);
	armed = true;
	await read;
	await vi.waitFor(() => expect(store.loading).toBe(false));
	// The first list, this read and the one ask: none of them was cut short by another.
	expect(signals).toHaveLength(3);
	expect(signals.map((s) => s?.aborted)).toEqual([false, false, false]);
});
