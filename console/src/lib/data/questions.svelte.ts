// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// In-memory reactive store for private operator questions. Never persisted to storage or URLs.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import {
	fetchQuestions,
	outcomeFromReadback,
	submitQuestionAnswer,
	type Outcome,
	type Question,
	type QuestionEntry,
	type QuestionsClientOptions,
	type QuestionsError,
	type SubmitRequest,
	type SubmitResult
} from './questions.ts';

interface StoredOutcome {
	outcome: Exclude<Outcome, { state: 'revised' }>;
	atRevision: string | number;
}

/** Keep a recorded choice bound to the revision that accepted it. */
function matchesStoredRevision(question: Question, stored: StoredOutcome): boolean {
	if (question.revision === stored.atRevision) return true;
	return stored.outcome.state === 'answered' && question.revision === stored.outcome.revision;
}

interface Retry {
	prior: SubmitRequest;
	request: SubmitRequest;
}

/** Compare a new selection with the interrupted write and the authoritative server row. */
function reconcileChoice(entry: QuestionEntry, retry: Retry): SubmitResult | undefined {
	const { prior, request } = retry;
	const settled = outcomeFromReadback(entry, prior);
	if (
		settled?.kind === 'confirmed' &&
		prior.revision === request.revision &&
		prior.choiceId !== request.choiceId
	)
		return { kind: 'conflict', outcome: settled.outcome, question: entry.question };
	const found = outcomeFromReadback(entry, request);
	if (found) return found;
	if (entry.outcome || !entry.question.choices.some((c) => c.id === request.choiceId))
		throw new Error('Inconsistent answer state');
	return undefined;
}

export class QuestionsStore {
	items = $state<Question[]>([]);
	error = $state<QuestionsError | undefined>(undefined);
	lastGoodAt = $state<number | undefined>(undefined);
	loading = $state(false);
	/** True when GET /api/v1/questions returned 404 before any questions loaded (static install). */
	absent = $state(false);
	authenticated = $state(true);
	#outcomes = $state<Record<string, StoredOutcome>>({});
	readonly options: QuestionsClientOptions;
	#sequence = 0;
	#uncertain = new SvelteMap<string, SubmitRequest>();
	#writing = new SvelteSet<string>();
	#loadController: AbortController | undefined;
	#submitControllers: AbortController[] = [];

	/** Inject transport options without starting a request during construction. */
	constructor(options: QuestionsClientOptions = {}) {
		this.options = options;
	}

	/** Distinguish the first load from a missing endpoint or a failed request. */
	get pending(): boolean {
		return !this.loaded && !this.absent && this.error === undefined;
	}

	/** A successful empty inbox still counts as a completed load. */
	get loaded(): boolean {
		return this.lastGoodAt !== undefined;
	}

	/** Keep answer controls locked until the operator is authenticated again. */
	get signinRequired(): boolean {
		return !this.authenticated || this.error?.kind === 'signin';
	}

	/** Hide stale outcomes when a question ID is reused for a new revision. */
	outcomeFor(question: Question): Outcome | null {
		const stored = this.#outcomes[question.id];
		if (!stored) return null;
		return matchesStoredRevision(question, stored) ? stored.outcome : null;
	}

	/** Lock all answer controls after an authentication failure. */
	requireSignin(): void {
		this.#clearInbox();
		this.authenticated = false;
	}

	/** Discard private state and prevent late responses from repopulating it. */
	#clearInbox(): void {
		this.abort();
		this.items = [];
		this.lastGoodAt = undefined;
		this.#outcomes = {};
		this.#uncertain.clear();
		this.error = undefined;
	}

	/** Invalidate reads without cancelling unrelated submissions. */
	#cancelRead(): void {
		this.#sequence++;
		this.loading = false;
		this.#loadController?.abort();
		this.#loadController = undefined;
	}

	/** Prefer a replacement question to applying an old answer to its revision. */
	recordOutcome(
		questionId: string,
		sentRevision: string | number,
		outcome: Outcome,
		fresh?: Question
	): void {
		if (!this.authenticated) return;
		this.#cancelRead();
		if (outcome.state === 'revised') {
			if (fresh) {
				this.#applyFreshQuestion(fresh);
				return;
			}
			const current = this.items.find((q) => q.id === questionId);
			if (!current || current.revision !== outcome.revision) {
				void this.refresh();
			}
			return;
		}
		if (fresh) this.#applyFreshQuestion(fresh);
		const targetRevision = fresh ? fresh.revision : sentRevision;
		this.#outcomes = {
			...this.#outcomes,
			[questionId]: { outcome, atRevision: targetRevision }
		};
	}

	/** Reconcile the latest list with matching local confirmations. */
	#applyEntries(entries: readonly QuestionEntry[], now: number): void {
		const nextOutcomes: Record<string, StoredOutcome> = {};
		for (const { question, outcome } of entries) {
			if (outcome && outcome.state !== 'revised') {
				nextOutcomes[question.id] = { outcome, atRevision: question.revision };
				continue;
			}
			const prev = this.#outcomes[question.id];
			if (prev && matchesStoredRevision(question, prev)) {
				nextOutcomes[question.id] = prev;
			}
		}
		this.items = entries.map((e) => e.question);
		this.#outcomes = nextOutcomes;
		this.error = undefined;
		this.absent = false;
		this.authenticated = true;
		this.lastGoodAt = now;
	}

	/** Discard the previous outcome before replacing a changed question. */
	#applyFreshQuestion(question: Question): void {
		const next = { ...this.#outcomes };
		delete next[question.id];
		this.#outcomes = next;
		const idx = this.items.findIndex((q) => q.id === question.id);
		if (idx >= 0) {
			this.items = this.items.map((q, i) => (i === idx ? question : q));
		}
	}

	/** Cancel the previous load and ignore late responses from older requests. */
	async refresh(now: () => number = Date.now): Promise<void> {
		const ticket = ++this.#sequence;
		this.#loadController?.abort();
		const controller = new AbortController();
		this.#loadController = controller;
		this.loading = true;
		const result = await fetchQuestions(this.options, controller.signal);
		if (ticket !== this.#sequence) return;
		this.loading = false;
		if (result.kind === 'cancelled') return;
		if (result.kind === 'absent') {
			const hadData = this.loaded;
			this.#clearInbox();
			if (!hadData) {
				this.absent = true;
				this.error = undefined;
			} else {
				this.error = {
					kind: 'unavailable',
					message: 'Private questions service unavailable (HTTP 404).'
				};
			}
			return;
		}
		if (result.kind === 'ok') {
			this.#applyEntries(result.entries, now());
			return;
		}
		if (result.error.kind === 'signin') this.requireSignin();
		this.error = result.error;
	}

	/** A retry first reads the server. Only a matching open revision permits a new write. */
	async #reconcile(retry: Retry, signal: AbortSignal): Promise<SubmitResult | undefined> {
		const { request } = retry;
		const result = await fetchQuestions(this.options, signal);
		signal.throwIfAborted();
		if (result.kind === 'error' && result.error.kind === 'signin')
			return { kind: 'unauthenticated' };
		if (result.kind !== 'ok') throw new Error('Answer status unavailable');
		const matches = result.entries.filter((e) => e.question.id === request.questionId);
		const entry = matches[0];
		if (matches.length !== 1 || !entry?.nativeView) throw new Error('Missing unique question');
		return reconcileChoice(entry, retry);
	}

	/** Keep the interrupted write across row unmounts and refuse concurrent sends for one ID. */
	async submit(request: SubmitRequest, signal?: AbortSignal): Promise<SubmitResult> {
		const id = request.questionId;
		if (!this.authenticated) return { kind: 'unauthenticated' };
		if (this.#writing.has(id)) throw new Error('Answer already in flight');
		signal?.throwIfAborted();
		const controller = new AbortController();
		const onAbort = () => controller.abort();
		signal?.addEventListener('abort', onAbort, { once: true });
		this.#submitControllers.push(controller);
		this.#writing.add(id);
		try {
			const prior = this.#uncertain.get(id);
			let result = prior ? await this.#reconcile({ prior, request }, controller.signal) : undefined;
			controller.signal.throwIfAborted();
			if (!result) {
				this.#uncertain.set(id, { ...request });
				result = await submitQuestionAnswer(request, this.options, controller.signal);
			}
			controller.signal.throwIfAborted();
			this.#uncertain.delete(id);
			if (result.kind === 'unauthenticated') this.requireSignin();
			return result;
		} finally {
			this.#writing.delete(id);
			signal?.removeEventListener('abort', onAbort);
			this.#submitControllers = this.#submitControllers.filter((c) => c !== controller);
		}
	}

	/** Invalidate outstanding reads when the view is disposed. */
	abort(): void {
		this.#cancelRead();
		for (const c of this.#submitControllers) c.abort();
		this.#submitControllers = [];
	}
}
