// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// In-memory reactive store for private operator questions. Never persisted to storage or URLs.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import {
	fetchQuestions,
	outcomeFromReadback,
	settles,
	submitQuestionAnswer,
	type Outcome,
	type Question,
	type QuestionEntry,
	type QuestionsClientOptions,
	type QuestionsError,
	type QuestionsLoadResult,
	type SubmitRequest,
	type SubmitResult
} from './questions.ts';
import { hear, session, type Heard, type Words } from './session.ts';
import type { FileAnswer } from './store.svelte.ts';

/** A service that was there and now answers 404 is read no more often than this. */
export const WITHDRAWN_POLL_MS = 5 * 60_000;
/** Most reads one refresh makes while change notices keep arriving during them. */
const MAX_READS = 4;
/** Pause before the one read that covers a notice beyond that cap. */
const FOLLOW_UP_MS = 5_000;
/** The line that stays while a service that was there answers 404. */
const WITHDRAWN: QuestionsError = {
	kind: 'unavailable',
	message: 'Private questions service unavailable (HTTP 404).'
};

/** What a notice says about an answer that its row cannot show as sent. */
const ENDINGS = {
	refused: 'Your answer was not applied because the server state changed.',
	gone: 'Your answer could not be confirmed: the question is no longer listed.',
	changed: 'Your answer could not be confirmed: the question changed.',
	closed: 'Your answer could not be confirmed: the question is no longer open.',
	retryRefused:
		'Your retry was not applied because the server state changed. Whether your first answer was applied is unknown.',
	retryChanged:
		'The question changed. Whether your first answer was applied is unknown, and the retry sent nothing.',
	retryClosed:
		'The question is no longer open. Whether your first answer was applied is unknown, and the retry sent nothing.',
	earlier: 'Your answer was recorded for the earlier version of this question.'
} as const;
type Ending = keyof typeof ENDINGS;
/** Endings the row repeats: the answer the operator just pressed for was not taken. */
const IN_ROW: readonly Ending[] = ['refused', 'retryRefused', 'retryChanged', 'retryClosed'];
type Verdict = Ending | 'recorded' | undefined;

/**
 * The last answer of one question: sending, then dropped (recorded), ended or unconfirmed. A retry
 * or a later read drops or ends an unconfirmed one. `prior` is a write the server may have taken,
 * `lost` marks a send that follows a lost reply, `text` is the answered question's wording.
 */
type Attempt = { text?: string | undefined } & (
	| { phase: 'sending'; prior?: SubmitRequest | undefined; lost: boolean }
	| { phase: 'unconfirmed'; prior: SubmitRequest }
	| { phase: 'ended'; ending: Ending }
);

/** One public file being read. A replaced read yields the file or sign-in answer it got. */
export type FileRead = Promise<readonly FileAnswer[]>;

/** The reply to a submitted answer. */
interface Reply {
	result: SubmitResult;
	/** Whether the answer itself went out. */
	sent: boolean;
	/** Number of the send of the request that got this reply: answer, read-back or retry read. */
	asked: number;
}

/** An answer that ended unrecorded, shown above the list. */
export interface AnswerNotice {
	id: string;
	/** Absent once the private rows had to be dropped. */
	text: string | undefined;
	message: string;
}

interface StoredOutcome {
	outcome: Exclude<Outcome, { state: 'revised' }>;
	atRevision: string | number;
}

/** True when the server holds exactly the answer that was sent. */
function holds(sent: SubmitRequest, outcome: Outcome | null): boolean {
	if (outcome?.state !== 'answered') return false;
	return outcome.choiceId === sent.choiceId && outcome.revision === sent.revision;
}

/** What a listing says about an unconfirmed write; undefined while its question stays open. */
function verdict(prior: SubmitRequest, entry: QuestionEntry | undefined): Verdict {
	if (!entry) return 'gone';
	const { question, outcome } = entry;
	if (question.revision !== prior.revision) return 'changed';
	if (outcome?.state === 'answered') return holds(prior, outcome) ? 'recorded' : 'refused';
	return outcome?.state === 'closed' ? 'closed' : undefined;
}

/** The wording of a question, only if it is still the version that was answered. */
function textAt(question: Question | undefined, revision: string | number): string | undefined {
	return question?.revision === revision ? question.text : undefined;
}

/**
 * How a conflict ends. After a lost reply only a recorded answer tells what became of the first
 * one; `sent` says whether the retry went out at all.
 */
function unrecorded(outcome: Outcome, sent: boolean, lost: boolean): Ending {
	if (outcome.state === 'answered' || (sent && !lost)) return 'refused';
	if (sent) return 'retryRefused';
	return outcome.state === 'revised' ? 'retryChanged' : 'retryClosed';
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
	/** A sign-in interrupted an answer that had no definitive reply. */
	rejected = $state(false);
	readonly options: QuestionsClientOptions;
	readonly #outcomes = new SvelteMap<string, StoredOutcome>();
	readonly #attempts = new SvelteMap<string, Attempt>();
	/**
	 * What was heard, as far as it still counts. This store is its one owner and session() alone
	 * says what it means: signed in or out, banner, and whether the service has to be read.
	 */
	#words = $state.raw<Words>({});
	/** Numbers every send and every arrival, so words and requests have an order. */
	#clock = 0;
	/** A list has arrived, so a later 404 means the service was withdrawn. */
	#served = false;
	/** A 404 was read and no list since, so private rows may not outlive the sends. */
	#listGone = false;
	/** Rows kept only for their send: the last list no longer named them. */
	readonly #unlisted = new SvelteSet<string>();
	#readAt = 0;
	/** A change notice arrived that no read has covered yet. */
	#missed = false;
	#later: ReturnType<typeof setTimeout> | undefined;
	#sequence = 0;
	#loadController: AbortController | undefined;
	#submitControllers: AbortController[] = [];

	/** A reply got lost and nothing has settled it, even if the row is filtered or gone. */
	get unconfirmed(): boolean {
		return [...this.#attempts.values()].some(
			(a) => a.phase === 'unconfirmed' || (a.phase === 'sending' && a.lost)
		);
	}

	/** Remounts must share the same single-flight lock. */
	writing(id: string): boolean {
		return this.#attempts.get(id)?.phase === 'sending';
	}

	/** True when the last write got no definitive reply and nothing has settled it since. */
	unconfirmedFor(id: string): boolean {
		return this.#attempts.get(id)?.phase === 'unconfirmed';
	}

	/** Why the server did not take the last answer, for the row of that question. */
	refusalFor(id: string): string | undefined {
		const attempt = this.#attempts.get(id);
		if (attempt?.phase !== 'ended' || !IN_ROW.includes(attempt.ending)) return undefined;
		return ENDINGS[attempt.ending];
	}

	/** Answers a row cannot show; each stays until dismissed or until the next answer. */
	get notices(): AnswerNotice[] {
		return [...this.#attempts].flatMap(([id, a]) =>
			a.phase === 'ended' ? [{ id, text: a.text, message: ENDINGS[a.ending] }] : []
		);
	}

	/** Forget one ended answer. A running or unconfirmed one cannot be dismissed. */
	dismissNotice(id: string): void {
		if (this.#attempts.get(id)?.phase === 'ended') this.#attempts.delete(id);
	}

	/** Preserve notice of a denied submission across successful polls. */
	dismissRejection(): void {
		this.rejected = false;
	}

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

	/** Signed in unless the words say otherwise. */
	get authenticated(): boolean {
		return session(this.#words).signedIn;
	}

	/** Keep answer controls locked until the operator is authenticated again. */
	get signinRequired(): boolean {
		return session(this.#words).banner;
	}

	/** True when GET /api/v1/questions returned 404 before any list arrived (static install). */
	get absent(): boolean {
		return this.#words.service?.kind === 'absent';
	}

	/** A 404 after a list had arrived, so reads are paced. */
	get #withdrawn(): boolean {
		return this.#words.service?.kind === 'withdrawn';
	}

	/** Hide stale outcomes when a question ID is reused for a new revision. */
	outcomeFor(question: Question): Outcome | null {
		const stored = this.#outcomes.get(question.id);
		if (!stored) return null;
		return stored.atRevision === question.revision ? stored.outcome : null;
	}

	/**
	 * The one way a page signs out: drop the private data and keep the words that say so.
	 * Without words, the service has refused just now.
	 */
	requireSignin(words: Words = this.#refusal()): void {
		this.rejected ||= this.unconfirmed || this.#isSending();
		this.#listGone = false;
		this.#clearInbox(false);
		this.#words = words;
	}

	/** The words after a sign-in answer, arriving now, to the request with that number. */
	#refusal(sent?: number): Words {
		const at = this.#tick();
		return hear(this.#words, { from: 'refused', sent: sent ?? at, at });
	}

	/** Keep one more word. A page that it signs out drops its private data. */
	#hear(heard: Heard): void {
		const words = hear(this.#words, heard);
		if (this.authenticated && !session(words).signedIn) this.requireSignin(words);
		else this.#words = words;
	}

	/** The next number for a send or an arrival. */
	#tick(): number {
		return ++this.#clock;
	}

	/**
	 * One update of the public files. The answer of each file counts as it arrives. That the
	 * update brought a file counts when it ends, under the number it left with.
	 */
	async heedFiles(reads: readonly FileRead[]): Promise<void> {
		const sent = this.#tick();
		let good = false;
		await Promise.all(
			reads.map(async (read) => {
				for (const answer of await read) {
					good ||= answer.ok;
					this.#heedAnswer(answer);
				}
			})
		);
		if (good) this.#heedFile({ from: 'update-good', sent, at: this.#tick() });
	}

	/** A good answer ends the older sign-ins of its file; a sign-in answer counts with its arrival. */
	#heedAnswer(answer: FileAnswer): void {
		const { file, read } = answer;
		if (answer.ok) this.#heedFile({ from: 'file-good', file, read });
		else if (answer.error.kind === 'signin') {
			this.#heedFile({ from: 'file-signin', file, read, at: this.#tick() });
		}
	}

	/** One word of the files: without a service it decides, with one it may call for a read. */
	#heedFile(heard: Heard): void {
		this.#hear(heard);
		this.#showWithoutService();
		this.#ask();
	}

	/** Without a service, a page that the files let in shows its line and no sign-in line. */
	#showWithoutService(): void {
		if (!(this.absent || this.#withdrawn) || !this.authenticated) return;
		if (this.#withdrawn) this.error = WITHDRAWN;
		else if (this.error?.kind === 'signin') this.error = undefined;
	}

	/** Send the read the words call for. One under way goes on, and this one follows it. */
	#ask(): void {
		if (!this.loading && session(this.#words).ask) void this.refresh();
	}

	/** True while any answer is under way. */
	#isSending(): boolean {
		return [...this.#attempts.values()].some((a) => a.phase === 'sending');
	}

	/** Discard private state and prevent late responses from repopulating it. */
	#clearInbox(keepUnconfirmed: boolean): void {
		this.#stopRequests();
		this.#unlisted.clear();
		this.items = [];
		this.lastGoodAt = undefined;
		this.#outcomes.clear();
		this.#forgetText(keepUnconfirmed);
		this.error = undefined;
	}

	/** Question texts go. Notices stay, and so does an unconfirmed write that can be retried. */
	#forgetText(keepUnconfirmed: boolean): void {
		for (const [id, attempt] of this.#attempts) {
			const retried = keepUnconfirmed && attempt.phase === 'unconfirmed';
			if (retried || attempt.phase === 'ended') {
				this.#attempts.set(id, { ...attempt, text: undefined });
			} else this.#attempts.delete(id);
		}
	}

	/** Invalidate reads without cancelling unrelated submissions. */
	#cancelRead(): void {
		this.#sequence++;
		this.loading = false;
		this.#loadController?.abort();
		this.#loadController = undefined;
	}

	/** A write makes a running read stale; remember to read again. */
	#interruptRead(): void {
		this.#missed ||= this.loading;
		this.#cancelRead();
	}

	/** Prefer a replacement question to applying an old answer to its revision. */
	recordOutcome(
		questionId: string,
		sentRevision: string | number,
		outcome: Outcome,
		fresh?: Question
	): void {
		if (!this.authenticated) return;
		const displayed = this.items.find((q) => q.id === questionId);
		if (displayed && displayed.revision !== sentRevision) return;
		this.#interruptRead();
		if (fresh) this.#applyFreshQuestion(fresh);
		if (outcome.state === 'revised') {
			if (!fresh && displayed?.revision !== outcome.revision) void this.refresh();
			return;
		}
		if (!settles(sentRevision, outcome, fresh)) return;
		this.#outcomes.set(questionId, { outcome, atRevision: sentRevision });
	}

	/** Use server state, including explicit pending rows. Retain omitted rows only while sending. */
	#applyEntries(entries: readonly QuestionEntry[], now: number): void {
		const next = entries.map((e) => e.question);
		const listed = new SvelteSet(next.map((q) => q.id));
		for (const q of this.items) {
			if (!listed.has(q.id) && this.writing(q.id)) next.push(q);
		}
		this.#unlisted.clear();
		for (const q of next) {
			if (!listed.has(q.id)) this.#unlisted.add(q.id);
		}
		this.items = next;
		this.#outcomes.clear();
		for (const { question, outcome } of entries) {
			if (outcome && outcome.state !== 'revised') {
				this.#outcomes.set(question.id, { outcome, atRevision: question.revision });
			}
		}
		this.#settle(entries);
		this.#listGone = false;
		this.error = undefined;
		this.lastGoodAt = now;
	}

	/** Close the unconfirmed answers that a list now speaks about. */
	#settle(entries: readonly QuestionEntry[]): void {
		for (const [id, attempt] of this.#attempts) {
			if (attempt.phase !== 'unconfirmed') continue;
			const entry = entries.find((e) => e.question.id === id);
			const text = attempt.text ?? textAt(entry?.question, attempt.prior.revision);
			this.#end(id, verdict(attempt.prior, entry), text);
		}
	}

	/** A read made during the send may have spoken already; judge what the view shows. */
	#settleFromView(id: string): void {
		const attempt = this.#attempts.get(id);
		const question = this.items.find((q) => q.id === id);
		if (attempt?.phase !== 'unconfirmed' || !question) return;
		const listed = !this.#unlisted.has(id);
		const entry = listed ? { question, outcome: this.outcomeFor(question) } : undefined;
		if (!listed) this.#dropRow(id);
		const text = attempt.text ?? textAt(question, attempt.prior.revision);
		this.#end(id, verdict(attempt.prior, entry), text);
	}

	/** Take away a row that was kept for a send which has ended. */
	#dropRow(id: string): void {
		this.items = this.items.filter((q) => q.id !== id);
		this.#outcomes.delete(id);
		this.#unlisted.delete(id);
	}

	/** Drop a recorded answer, name the ending of another, leave an open one alone. */
	#end(id: string, result: Verdict, text: string | undefined): void {
		if (result === 'recorded') this.#attempts.delete(id);
		else if (result) this.#attempts.set(id, { phase: 'ended', ending: result, text });
	}

	/** Discard the previous outcome before replacing a changed question. */
	#applyFreshQuestion(question: Question): void {
		this.#outcomes.delete(question.id);
		const idx = this.items.findIndex((q) => q.id === question.id);
		if (idx >= 0) {
			this.items = this.items.map((q, i) => (i === idx ? question : q));
		}
	}

	/** A 404 is a static install until a list has arrived; after that, a withdrawal. */
	#applyAbsent(sent: number): void {
		const from = this.#served ? 'withdrawn' : 'absent';
		if (this.#served) {
			this.#listGone = true;
			this.#showWithdrawn();
		} else this.error = undefined;
		this.#hear({ from, sent });
		this.#showWithoutService();
	}

	/** Say that the service is gone. The private rows go once no answer is under way. */
	#showWithdrawn(): void {
		if (!this.#isSending()) this.#clearInbox(true);
		this.error = WITHDRAWN;
	}

	/** A change notice from the live feed. Each one leads to a read, at once or one later. */
	async poll(now: () => number = Date.now, reads = MAX_READS): Promise<void> {
		if (this.absent) return;
		if (this.loading) {
			this.#missed = true;
			return;
		}
		const wait = this.#wait(now());
		if (wait > 0) return this.#readLater(wait, now);
		await this.refresh(now, reads);
	}

	/**
	 * Cancel the previous load. A change notice during a read, or words that still call for one,
	 * give one more read after it, up to a cap.
	 */
	async refresh(now: () => number = Date.now, cap = MAX_READS): Promise<void> {
		for (let reads = 0; reads < cap; reads++) {
			this.#missed = false;
			if (!(await this.#read(now)) || this.loading || !this.#owes()) return;
			if (this.#withdrawn) break;
		}
		const pause = session(this.#words).ask ? 0 : FOLLOW_UP_MS;
		this.#readLater(this.#withdrawn ? this.#wait(now()) : pause, now);
	}

	/** A change notice or the words call for one more read. */
	#owes(): boolean {
		return !this.absent && (this.#missed || session(this.#words).ask);
	}

	/** How long a withdrawn service still has to wait for its next read. */
	#wait(now: number): number {
		return this.#withdrawn ? this.#readAt + WITHDRAWN_POLL_MS - now : 0;
	}

	/** A notice no read covers yet: one later read, however many more arrive meanwhile. */
	#readLater(delay: number, now: () => number): void {
		this.#later ??= setTimeout(() => {
			this.#later = undefined;
			void this.poll(now, 1);
		}, delay);
	}

	/** Forget the later read: one is starting, or the view is gone. */
	#cancelLater(): void {
		clearTimeout(this.#later);
		this.#later = undefined;
	}

	/** One read. False when something newer replaced it, so its late response is ignored. */
	async #read(now: () => number): Promise<boolean> {
		this.#cancelLater();
		const ticket = ++this.#sequence;
		this.#loadController?.abort();
		const controller = new AbortController();
		this.#loadController = controller;
		this.loading = true;
		this.#readAt = now();
		const sent = this.#tick();
		const result = await fetchQuestions(this.options, controller.signal);
		if (ticket !== this.#sequence) return false;
		this.loading = false;
		if (result.kind === 'cancelled') return false;
		this.#apply(result, now, sent);
		return true;
	}

	/** Take the result of one read, whose request left with the number `sent`, into the view. */
	#apply(
		result: Exclude<QuestionsLoadResult, { kind: 'cancelled' }>,
		now: () => number,
		sent: number
	): void {
		if (result.kind === 'absent') this.#applyAbsent(sent);
		else if (result.kind === 'ok') this.#applyList(result.entries, sent, now());
		else this.#applyFailure(result.error, sent, now);
	}

	/** A list that cannot let a signed-out page back in shows none of its rows. */
	#applyList(entries: readonly QuestionEntry[], sent: number, now: number): void {
		this.#served = true;
		this.#hear({ from: 'reply', sent });
		if (this.authenticated) this.#applyEntries(entries, now);
		else this.error = undefined;
	}

	/**
	 * The service refused a request, whatever it asked for: a list, an answer, its read-back or the
	 * read before a retry. The page is out at once. A page that this signs out reads once at once;
	 * a refusal of that read finds it out already, so the next read waits for a notice or new files.
	 */
	#turnedAway(sent: number, now: () => number = Date.now): void {
		const was = this.authenticated;
		this.requireSignin(this.#refusal(sent));
		if (was) void this.refresh(now);
	}

	/** A sign-in answer is a refusal; another failure counts only when a file was waiting for it. */
	#applyFailure(error: QuestionsError, sent: number, now: () => number): void {
		if (error.kind === 'signin') {
			this.#turnedAway(sent, now);
			this.error = error;
			return;
		}
		const was = this.authenticated;
		this.#hear({ from: 'failed', sent });
		// The failure that signs a page out leaves the banner to speak, not an error line.
		if (this.authenticated || !was) this.error = error;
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
		if (matches.length !== 1 || !entry) {
			this.#unlisted.add(request.questionId);
			throw new Error('Missing unique question');
		}
		return reconcileChoice(entry, retry);
	}

	/** A new answer replaces the notice of the last one and keeps an unconfirmed write. */
	#begin(id: string): void {
		const last = this.#attempts.get(id);
		const prior = last?.phase === 'unconfirmed' ? last.prior : undefined;
		const shown = this.items.find((q) => q.id === id);
		const text = prior ? (last?.text ?? textAt(shown, prior.revision)) : shown?.text;
		this.#attempts.set(id, { phase: 'sending', prior, lost: prior !== undefined, text });
	}

	/** Check the previous attempt before sending another answer. */
	async #sendOrReconcile(request: SubmitRequest, signal: AbortSignal): Promise<Reply> {
		const id = request.questionId;
		const attempt = this.#attempts.get(id);
		const prior = attempt?.phase === 'sending' ? attempt.prior : undefined;
		const read = this.#tick();
		const found = prior ? await this.#reconcile({ prior, request }, signal) : undefined;
		signal.throwIfAborted();
		if (found) return { result: found, sent: false, asked: read };
		const lost = prior !== undefined;
		const text = attempt?.text;
		this.#attempts.set(id, { phase: 'sending', prior: { ...request }, lost, text });
		let asked = this.#tick();
		// A lost answer is read back by a request of its own, and that one gets the reply.
		const readBack = () => void (asked = this.#tick());
		const result = await submitQuestionAnswer(request, this.options, signal, readBack);
		return { result, sent: true, asked };
	}

	/** How a definitive reply ends the attempt. */
	#ending(
		request: SubmitRequest,
		result: Exclude<SubmitResult, { kind: 'unauthenticated' }>,
		sent: boolean
	): Ending | 'recorded' {
		const conflict = result.kind === 'conflict' ? result : undefined;
		if (conflict && !holds(request, conflict.outcome)) {
			const attempt = this.#attempts.get(request.questionId);
			const lost = attempt?.phase === 'sending' && attempt.lost;
			return unrecorded(conflict.outcome, sent, lost);
		}
		// A recorded answer to a question replaced meanwhile has no row left to say so.
		const latest = conflict?.question ?? this.items.find((q) => q.id === request.questionId);
		return latest && latest.revision !== request.revision ? 'earlier' : 'recorded';
	}

	/** Take a definitive reply: note what the row cannot show, then update the view. */
	#conclude(
		request: SubmitRequest,
		{ result, sent, asked }: Reply
	): SubmitResult & { viewFailed?: boolean } {
		// Any reply shows that the service is there, so the next read is not paced.
		this.#readAt = 0;
		if (result.kind === 'unauthenticated') {
			this.#turnedAway(asked);
			return result;
		}
		this.#hear({ from: 'reply', sent: asked });
		const id = request.questionId;
		this.#end(id, this.#ending(request, result, sent), this.#attempts.get(id)?.text);
		const fresh = result.kind === 'conflict' ? result.question : undefined;
		try {
			this.recordOutcome(id, request.revision, result.outcome, fresh);
		} catch {
			return { ...result, viewFailed: true };
		} finally {
			if (!this.loading && this.#owes()) void this.refresh();
		}
		return result;
	}

	/** No definitive reply: a write that may have arrived stays unconfirmed. */
	#fail(id: string): void {
		const attempt = this.#attempts.get(id);
		// A sign-in has dropped the attempt already.
		if (attempt?.phase !== 'sending') return;
		const { prior, text } = attempt;
		if (prior) this.#attempts.set(id, { phase: 'unconfirmed', prior, text });
		else this.#attempts.delete(id);
		this.#settleFromView(id);
		if (!this.#listGone) return;
		// Clearing the rows cancels the read under way. One the words call for leaves again.
		const cut = this.loading;
		this.#showWithdrawn();
		if (cut) this.#ask();
	}

	/** Keep the interrupted write across row unmounts and refuse concurrent sends for one ID. */
	async submit(
		request: SubmitRequest,
		signal?: AbortSignal
	): Promise<SubmitResult & { viewFailed?: boolean }> {
		const id = request.questionId;
		if (!this.authenticated) return { kind: 'unauthenticated' };
		if (this.writing(id)) throw new Error('Answer already in flight');
		signal?.throwIfAborted();
		const controller = new AbortController();
		const onAbort = () => controller.abort();
		signal?.addEventListener('abort', onAbort, { once: true });
		this.#submitControllers.push(controller);
		this.#begin(id);
		try {
			const reply = await this.#sendOrReconcile(request, controller.signal);
			controller.signal.throwIfAborted();
			return this.#conclude(request, reply);
		} catch (error) {
			this.#fail(id);
			throw error;
		} finally {
			signal?.removeEventListener('abort', onAbort);
			this.#submitControllers = this.#submitControllers.filter((c) => c !== controller);
		}
	}

	/** Cancel the reads and writes under way. */
	#stopRequests(): void {
		this.#cancelRead();
		for (const c of this.#submitControllers) c.abort();
		this.#submitControllers = [];
	}

	/** Invalidate outstanding requests and the later read when the view is disposed. */
	abort(): void {
		this.#cancelLater();
		this.#stopRequests();
	}
}
