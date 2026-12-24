// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// Same-origin typed transport boundary for private operator questions (/api/v1/questions).
import { DEFAULT_TIMEOUT_MS, isSigninResponse } from './load.ts';

type Revision = string | number;
type NativeRecord = Record<string, unknown>;
type Parsed<T> = { ok: true; value: T } | { ok: false };
type Answer = Extract<Outcome, { state: 'answered' }>;

export type Choice = { id: string; label: string; description?: string; recommended?: boolean };

export type Question = {
	id: string;
	revision: Revision;
	text: string;
	rationale?: string;
	choices: Choice[];
};

export type SubmitRequest = { questionId: string; revision: Revision; choiceId: string };

/** Authoritative, server-reported state. Never construct this optimistically. */
export type Outcome =
	| { state: 'answered'; choiceId: string; revision: Revision }
	| { state: 'closed' }
	| { state: 'revised'; revision: Revision };

export type SubmitResult =
	| { kind: 'confirmed'; outcome: Answer }
	| { kind: 'conflict'; outcome: Outcome; question?: Question }
	| { kind: 'unauthenticated' };

export interface QuestionEntry {
	/** Native row and any answer receipt agreed with the server view. */
	nativeView?: true;
	question: Question;
	outcome: Outcome | null;
}

export type QuestionsErrorKind =
	'signin' | 'offline' | 'unavailable' | 'timeout' | 'network' | 'invalid';

export interface QuestionsError {
	kind: QuestionsErrorKind;
	message: string;
}

export type QuestionsLoadResult =
	| { kind: 'ok'; entries: QuestionEntry[] }
	| { kind: 'absent' }
	| { kind: 'cancelled' }
	| { kind: 'error'; error: QuestionsError };

export interface QuestionsClientOptions {
	fetchImpl?: typeof fetch;
	timeoutMs?: number;
	isOnline?: () => boolean;
}

export const QUESTIONS_URL = '/api/v1/questions';

/** Longest question text, rationale, label or description: the producer's own field limit. */
const MAX_TEXT_CHARS = 100_000;

/** Bound legacy IDs to the service limit and exclude URL dot segments. */
function validQuestionId(id: string | undefined): id is string {
	return !!id && id.length <= 128 && id !== '.' && id !== '..';
}

/** Encode the question ID as a single path segment. */
export function answerUrl(questionId: string): string {
	if (!validQuestionId(questionId)) throw new Error('Question id is required');
	return `${QUESTIONS_URL}/${encodeURIComponent(questionId)}/answer`;
}

/** Exclude arrays and null before reading named JSON fields. */
function isRecord(value: unknown): value is NativeRecord {
	return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/** Reject missing and blank identifiers at the transport boundary. */
function nonEmptyString(value: unknown): string | undefined {
	return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** Require a non-empty string that stays within the display bound. */
function displayText(value: unknown): string | undefined {
	const text = nonEmptyString(value);
	return text !== undefined && text.length <= MAX_TEXT_CHARS ? text : undefined;
}

/** Distinguish an omitted string from a malformed or over-long optional field. */
function optionalString(value: unknown): { ok: true; value?: string } | { ok: false } {
	if (value === undefined || value === null || value === '') return { ok: true };
	const text = displayText(value);
	return text === undefined ? { ok: false } : { ok: true, value: text };
}

/** Preserve explicit false while rejecting non-boolean values. */
function optionalBoolean(value: unknown): { ok: true; value?: boolean } | { ok: false } {
	if (value === undefined || value === null) return { ok: true };
	return typeof value === 'boolean' ? { ok: true, value } : { ok: false };
}

/** Accept only supported revision types without coercing between them. */
export function isRevision(value: unknown): value is Revision {
	return (
		(typeof value === 'string' && value.length > 0) ||
		(typeof value === 'number' && Number.isFinite(value))
	);
}

/** Validate one option before exposing its label or recommendation. */
function parseChoice(raw: unknown): Choice | undefined {
	if (!isRecord(raw)) return undefined;
	const id = nonEmptyString(raw.id);
	const label = displayText(raw.label);
	const desc = optionalString(raw.description);
	const rec = optionalBoolean(raw.recommended);
	if (!id || !label || !desc.ok || !rec.ok) return undefined;
	const out: Choice = { id, label };
	if (desc.value !== undefined) out.description = desc.value;
	if (rec.value !== undefined) out.recommended = rec.value;
	return out;
}

/** Validate the choice set before allowing a selection. */
function parseChoices(raw: unknown): Choice[] | undefined {
	if (!Array.isArray(raw) || raw.length > 32) return undefined;
	const seen = new Set<string>();
	const choices: Choice[] = [];
	for (const item of raw) {
		const choice = parseChoice(item);
		if (!choice || seen.has(choice.id)) return undefined;
		seen.add(choice.id);
		choices.push(choice);
	}
	return choices;
}

/** Bind an answer to its revision, using the envelope revision when allowed. */
function parseAnswered(raw: NativeRecord, fallbackRevision?: Revision): Answer | undefined {
	const choiceId = nonEmptyString(raw.choiceId);
	const rev = raw.revision === undefined ? fallbackRevision : raw.revision;
	if (!choiceId || !isRevision(rev)) return undefined;
	return { state: 'answered', choiceId, revision: rev };
}

/** Normalize stored answer and closure states into row outcomes. */
function parseOutcome(raw: unknown, fallbackRevision?: Revision): Outcome | undefined {
	if (!isRecord(raw)) return undefined;
	if (raw.state === 'answered') return parseAnswered(raw, fallbackRevision);
	if (raw.state === 'closed') return { state: 'closed' };
	if (raw.state === 'revised' && isRevision(raw.revision)) {
		return { state: 'revised', revision: raw.revision };
	}
	return undefined;
}

/** Reject a malformed explicit outcome instead of reopening the row. */
function parseExplicitOutcome(value: unknown, revision: Revision): Parsed<Outcome> {
	const parsed = parseOutcome(value, revision);
	return parsed && parsed.state !== 'revised' ? { ok: true, value: parsed } : { ok: false };
}

/** Decode the answer form used by older list responses. */
function parseAnswerField(value: unknown, revision: Revision): Parsed<Outcome> {
	const parsed = isRecord(value) ? parseAnswered(value, revision) : undefined;
	return parsed ? { ok: true, value: parsed } : { ok: false };
}

type NativeEvidence = { state: string; revision: string; choice?: string; replacement?: string };

/** Identify native responses before attempting compatibility parsing. */
function hasNativeStatus(body: NativeRecord): boolean {
	return body.row !== undefined || body.receipt !== undefined || isRecord(body.status);
}

/** Require the row and its envelope to agree on ID, revision and state. */
function matchingNativeState(
	id: string,
	src: NativeRecord,
	row: NativeRecord,
	list: boolean
): NativeEvidence | undefined {
	const revision = nonEmptyString(src.revision);
	const state = nonEmptyString(src.state);
	if (!revision || !state || row.currentRevision !== revision || row.state !== state)
		return undefined;
	if (row.questionId !== id || (list ? src.id : src.question_id) !== id) return undefined;
	if (!['pending', 'answered', 'expired', 'withdrawn', 'superseded'].includes(state))
		return undefined;
	return { state, revision };
}

/** Match the receipt to the same question and revision as the row. */
function matchingReceipt(
	id: string,
	native: NativeEvidence,
	row: NativeRecord,
	receipt: unknown
): NativeRecord | undefined {
	if (!isRecord(receipt) || receipt.question_id !== id || receipt.revision !== native.revision)
		return undefined;
	if (!nonEmptyString(receipt.choice_id) || !nonEmptyString(receipt.id)) return undefined;
	if (row.confirmedChoiceId !== receipt.choice_id || row.receiptId !== receipt.id) return undefined;
	return receipt;
}

/** Require consistent evidence for the recorded choice. */
function answeredEvidence(
	id: string,
	native: NativeEvidence,
	row: NativeRecord,
	src: NativeRecord,
	receipt: unknown,
	list: boolean
): NativeEvidence | undefined {
	const match = matchingReceipt(id, native, row, receipt);
	if (!match || src.superseded_by !== undefined || row.supersededBy !== undefined) return undefined;
	if (!list && (src.choice_id !== match.choice_id || src.receipt_id !== match.id)) return undefined;
	return { ...native, choice: String(match.choice_id) };
}

/** Reject receipt data that contradicts an unanswered state. */
function unselectedEvidence(
	native: NativeEvidence,
	row: NativeRecord,
	src: NativeRecord,
	receipt: unknown
): NativeEvidence | undefined {
	if (
		[receipt, row.confirmedChoiceId, row.receiptId, src.choice_id, src.receipt_id].some(
			(value) => value !== undefined
		)
	)
		return undefined;
	const target = nonEmptyString(src.superseded_by);
	if (native.state === 'superseded')
		return target && row.supersededBy === target ? { ...native, replacement: target } : undefined;
	if (src.superseded_by !== undefined) return undefined;
	if (row.supersededBy === undefined) return native;
	return native.state === 'pending' && nonEmptyString(row.supersededBy) ? native : undefined;
}

/** Cross-check the native envelope, row and receipt before trusting an outcome. */
function canonicalEvidence(
	id: string,
	record: NativeRecord,
	list: boolean
): NativeEvidence | undefined {
	const row = record.row;
	const src = list ? record : record.status;
	if (!isRecord(row) || !isRecord(src)) return undefined;
	const replyKinds: readonly unknown[] = ['confirmed', 'conflict'];
	if (!list && !replyKinds.includes(record.outcome)) return undefined;
	const native = matchingNativeState(id, src, row, list);
	if (!native) return undefined;
	if (native.state === 'answered')
		return answeredEvidence(id, native, row, src, record.receipt, list);
	if (!list && record.outcome === 'confirmed') return undefined;
	return unselectedEvidence(native, row, src, record.receipt);
}

/** Map native server states to the corresponding stored outcome. */
function parseStoredNative(raw: NativeRecord): Parsed<Outcome | null> {
	const ev = typeof raw.id === 'string' ? canonicalEvidence(raw.id, raw, true) : undefined;
	if (!ev) return { ok: false };
	if (ev.state === 'pending') return { ok: true, value: null };
	if (ev.state === 'answered') {
		return ev.choice === undefined
			? { ok: false }
			: { ok: true, value: { state: 'answered', choiceId: ev.choice, revision: ev.revision } };
	}
	return { ok: true, value: { state: 'closed' } };
}

/** Handle old and current formats without silently discarding invalid evidence. */
function parseStoredOutcome(raw: NativeRecord, revision: Revision): Parsed<Outcome | null> {
	if (raw.row !== undefined || raw.receipt !== undefined) return parseStoredNative(raw);

	if (raw.outcome !== undefined && raw.outcome !== null) {
		return parseExplicitOutcome(raw.outcome, revision);
	}
	if (raw.answer !== undefined && raw.answer !== null) {
		return parseAnswerField(raw.answer, revision);
	}
	if (raw.state === 'closed') return { ok: true, value: { state: 'closed' } };
	return raw.state === undefined || raw.state === 'open'
		? { ok: true, value: null }
		: { ok: false };
}

/** An answer counts only for the revision it names, and not once a newer question replaces that. */
export function settles(revision: Revision, outcome: Outcome, fresh?: Question): boolean {
	if (fresh && fresh.revision !== revision) return false;
	return outcome.state !== 'answered' || outcome.revision === revision;
}

/** A listed answer for another revision says nothing about this one: the question stays open. */
function parseCountedOutcome(raw: NativeRecord, revision: Revision): Parsed<Outcome | null> {
	const parsed = parseStoredOutcome(raw, revision);
	if (!parsed.ok || !parsed.value) return parsed;
	return settles(revision, parsed.value) ? parsed : { ok: true, value: null };
}

/** Validate the question and its stored outcome as a single unit. */
export function parseQuestionEntry(raw: unknown): QuestionEntry | undefined {
	if (!isRecord(raw) || !isRevision(raw.revision)) return undefined;
	const id = nonEmptyString(raw.id);
	const text = displayText(raw.text);
	const rationale = optionalString(raw.rationale);
	const choices = parseChoices(raw.choices);
	const outcome = parseCountedOutcome(raw, raw.revision);
	if (!validQuestionId(id) || !text || !rationale.ok || !choices || !outcome.ok) return undefined;
	const question: Question = { id, revision: raw.revision, text, choices };
	if (rationale.value !== undefined) question.rationale = rationale.value;
	return isRecord(raw.row)
		? { question, outcome: outcome.value, nativeView: true }
		: { question, outcome: outcome.value };
}

/** Reject the entire list if any entry fails validation. */
export function parseQuestionsPayload(raw: unknown): QuestionEntry[] | undefined {
	if (!isRecord(raw) || !Array.isArray(raw.questions) || raw.questions.length > 1024)
		return undefined;
	const entries: QuestionEntry[] = [];
	const ids = new Set<string>();
	for (const item of raw.questions) {
		const entry = parseQuestionEntry(item);
		if (!entry || ids.has(entry.question.id)) return undefined;
		ids.add(entry.question.id);
		entries.push(entry);
	}
	return entries;
}

/** Combine caller cancellation with a bounded transport timeout. */
function linkAbort(external?: AbortSignal, timeoutMs = DEFAULT_TIMEOUT_MS) {
	const controller = new AbortController();
	let timedOut = false;
	const onExternal = () => controller.abort();
	if (external?.aborted) controller.abort();
	else external?.addEventListener('abort', onExternal, { once: true });
	const timer = setTimeout(() => {
		timedOut = true;
		controller.abort();
	}, timeoutMs);
	return {
		signal: controller.signal,
		wasTimeout: () => timedOut,
		wasCancelled: () => Boolean(external?.aborted),
		/** Release the timeout and external abort listener after each request. */
		cleanup: () => {
			clearTimeout(timer);
			external?.removeEventListener('abort', onExternal);
		}
	};
}

/** Use browser connectivity as a hint when classifying failed requests. */
function defaultOnline(): boolean {
	return typeof navigator === 'undefined' || navigator.onLine !== false;
}

/** Distinguish timeouts, offline operation and transport errors. */
function classifyFetchFailure(
	abort: ReturnType<typeof linkAbort>,
	timeoutMs: number,
	online: boolean
): QuestionsLoadResult {
	if (abort.wasCancelled()) return { kind: 'cancelled' };
	if (abort.wasTimeout()) {
		return {
			kind: 'error',
			error: {
				kind: 'timeout',
				message: `Private questions did not arrive within ${timeoutMs} ms.`
			}
		};
	}
	if (!online) {
		return {
			kind: 'error',
			error: {
				kind: 'offline',
				message: 'Offline: private questions cannot be loaded until the connection returns.'
			}
		};
	}
	return {
		kind: 'error',
		error: { kind: 'network', message: 'Private questions service could not be reached.' }
	};
}

/** Keep malformed JSON separate from a valid empty inbox. */
function parseJsonResponse(text: string): QuestionsLoadResult {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return {
			kind: 'error',
			error: {
				kind: 'invalid',
				message: 'Private questions response did not match the expected format.'
			}
		};
	}
	const entries = parseQuestionsPayload(parsed);
	return entries
		? { kind: 'ok', entries }
		: {
				kind: 'error',
				error: {
					kind: 'invalid',
					message: 'Private questions response did not match the expected format.'
				}
			};
}

/** Load private questions without caching operator data. */
export async function fetchQuestions(
	opts: QuestionsClientOptions = {},
	signal?: AbortSignal
): Promise<QuestionsLoadResult> {
	const fetchImpl = opts.fetchImpl ?? fetch;
	const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const isOnline = opts.isOnline ?? defaultOnline;
	const abort = linkAbort(signal, timeoutMs);
	try {
		const res = await fetchImpl(QUESTIONS_URL, {
			method: 'GET',
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'manual',
			headers: { accept: 'application/json' },
			signal: abort.signal
		});
		if (isSigninResponse(res)) {
			return {
				kind: 'error',
				error: { kind: 'signin', message: 'Session ended: sign in again to answer questions.' }
			};
		}
		if (res.status === 404) return { kind: 'absent' };
		if (!res.ok) {
			return {
				kind: 'error',
				error: {
					kind: 'unavailable',
					message: `Private questions service unavailable (HTTP ${res.status}).`
				}
			};
		}
		return parseJsonResponse(await res.text());
	} catch {
		return classifyFetchFailure(abort, timeoutMs, isOnline());
	} finally {
		abort.cleanup();
	}
}

/** Validate a replacement question supplied with a conflict. */
function parseOptionalFreshQuestion(body: NativeRecord): QuestionEntry | undefined {
	if (body.question === undefined) return undefined;
	const entry = parseQuestionEntry(body.question);
	if (!entry) throw new Error('Invalid fresh question in server response');
	return entry;
}

/** Return a terminal conflict with the replacement row when available. */
function conflictResult(outcome: Outcome, fresh?: QuestionEntry): SubmitResult {
	return fresh
		? { kind: 'conflict', outcome, question: fresh.question }
		: { kind: 'conflict', outcome };
}

/** Validate native conflict evidence against the attempted submission. */
function parseNativeConflict(body: NativeRecord, request: SubmitRequest): SubmitResult {
	const ev = canonicalEvidence(request.questionId, body, false);
	if (!ev || body.outcome !== 'conflict') throw new Error('Invalid canonical conflict response');
	const cf = parseOptionalFreshQuestion(body);
	if (ev.state === 'pending') {
		if (ev.revision === String(request.revision)) {
			throw new Error('Contradictory canonical conflict response');
		}
		return conflictResult({ state: 'revised', revision: ev.revision }, cf);
	}
	if (ev.state === 'answered') {
		if (ev.choice === undefined) throw new Error('Invalid canonical conflict response');
		return conflictResult({ state: 'answered', choiceId: ev.choice, revision: ev.revision }, cf);
	}
	return conflictResult({ state: 'closed' }, cf);
}

/** Decode conflict responses without treating a stale write as accepted. */
function parseConflictPayload(text: string, request: SubmitRequest): SubmitResult {
	const body: unknown = JSON.parse(text);
	if (!isRecord(body)) throw new Error('Invalid conflict response');
	if (hasNativeStatus(body)) return parseNativeConflict(body, request);

	const fresh = parseOptionalFreshQuestion(body);
	const source = isRecord(body.outcome) ? body.outcome : body;
	const parsed = parseOutcome(source, fresh?.question.revision);
	if (parsed) return conflictResult(parsed, fresh);
	if (isRevision(source.revision)) {
		return conflictResult({ state: 'revised', revision: source.revision }, fresh);
	}
	if (fresh) {
		return conflictResult(
			fresh.outcome ?? { state: 'revised', revision: fresh.question.revision },
			fresh
		);
	}
	throw new Error('Unrecognized conflict payload');
}

/** Read the outcome from supported success envelopes. */
function extractSuccessOutcome(body: NativeRecord): Outcome | undefined {
	if (isRecord(body.outcome)) return parseOutcome(body.outcome);
	if (isRecord(body.answer)) {
		const fallback = isRevision(body.revision) ? body.revision : undefined;
		return parseAnswered(body.answer, fallback);
	}
	return parseOutcome(body);
}

/** Confirm only a native receipt matching the submitted answer. */
function parseNativeSuccess(body: NativeRecord, request: SubmitRequest): SubmitResult {
	const ev = canonicalEvidence(request.questionId, body, false);
	if (
		!ev ||
		body.outcome !== 'confirmed' ||
		ev.state !== 'answered' ||
		ev.revision !== String(request.revision) ||
		ev.choice !== request.choiceId
	) {
		throw new Error('Invalid canonical answer confirmation');
	}
	return {
		kind: 'confirmed',
		outcome: { state: 'answered', choiceId: ev.choice, revision: request.revision }
	};
}

/** Check the returned choice and revision before reporting success. */
function parseSuccessPayload(text: string, request: SubmitRequest): SubmitResult {
	const body: unknown = JSON.parse(text);
	if (!isRecord(body)) throw new Error('Invalid answer confirmation');
	if (hasNativeStatus(body)) return parseNativeSuccess(body, request);

	if (body.kind === 'conflict') return parseConflictPayload(text, request);
	const fresh = parseOptionalFreshQuestion(body);
	const outcome = extractSuccessOutcome(body);
	if (!outcome) throw new Error('Missing authoritative answer confirmation');
	if (outcome.state === 'answered' && outcome.revision !== request.revision)
		throw new Error('Answer revision mismatch');
	if (outcome.state !== 'answered' || outcome.choiceId !== request.choiceId) {
		return conflictResult(outcome, fresh);
	}
	return { kind: 'confirmed', outcome };
}

/** Send one answer and classify the response before attempting recovery. */
async function postQuestionAnswer(
	request: SubmitRequest,
	opts: QuestionsClientOptions = {},
	signal?: AbortSignal
): Promise<SubmitResult> {
	const fetchImpl = opts.fetchImpl ?? fetch;
	const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
	const abort = linkAbort(signal, timeoutMs);
	try {
		const res = await fetchImpl(answerUrl(request.questionId), {
			method: 'POST',
			credentials: 'same-origin',
			cache: 'no-store',
			redirect: 'manual',
			headers: { accept: 'application/json', 'content-type': 'application/json' },
			body: JSON.stringify({
				questionId: request.questionId,
				revision: request.revision,
				choiceId: request.choiceId
			}),
			signal: abort.signal
		});
		if (isSigninResponse(res)) return { kind: 'unauthenticated' };
		if (res.status === 409) return parseConflictPayload(await res.text(), request);
		if (!res.ok || res.status === 204) {
			throw new Error(`Answer request failed with HTTP ${res.status}`);
		}
		return parseSuccessPayload(await res.text(), request);
	} finally {
		abort.cleanup();
	}
}

/** Compare the stored choice and revision with the interrupted submission. */
export function outcomeFromReadback(
	entry: QuestionEntry,
	request: SubmitRequest
): SubmitResult | undefined {
	const { question, outcome } = entry;
	if (question.revision !== request.revision) {
		return {
			kind: 'conflict',
			outcome: { state: 'revised', revision: question.revision },
			question
		};
	}
	if (!outcome) return undefined;
	if (outcome.state === 'closed') return { kind: 'conflict', outcome };
	if (outcome.state === 'revised') {
		return { kind: 'conflict', outcome, question };
	}
	if (outcome.revision !== request.revision) return undefined;
	if (!question.choices.some((c) => c.id === outcome.choiceId)) return undefined;
	return outcome.choiceId === request.choiceId
		? { kind: 'confirmed', outcome }
		: { kind: 'conflict', outcome, question };
}

/**
 * What a list that was read back says about a lost write. Only a recorded answer of the same
 * revision settles it: a question that was replaced or closed since says nothing about the write,
 * so that one stays unconfirmed.
 */
function settledByReadback(
	entries: QuestionEntry[],
	request: SubmitRequest
): SubmitResult | undefined {
	const matches = entries.filter((e) => e.question.id === request.questionId);
	const entry = matches[0];
	if (matches.length !== 1 || !entry?.nativeView) return undefined;
	const found = outcomeFromReadback(entry, request);
	return found?.kind === 'conflict' && found.outcome.state !== 'answered' ? undefined : found;
}

/** Read back server state after an ambiguous response without repeating the write. */
async function recoverSubmitOutcome(
	request: SubmitRequest,
	opts: QuestionsClientOptions,
	signal?: AbortSignal
): Promise<SubmitResult | undefined> {
	const res = await fetchQuestions(opts, signal);
	if (signal?.aborted) return undefined;
	if (res.kind === 'error') {
		return res.error.kind === 'signin' ? { kind: 'unauthenticated' } : undefined;
	}
	if (res.kind !== 'ok') return undefined;
	return settledByReadback(res.entries, request);
}

/**
 * Reconcile ambiguous writes while respecting cancellation and authentication. `onReadBack` runs as
 * the read-back of a lost reply leaves.
 */
export async function submitQuestionAnswer(
	request: SubmitRequest,
	opts: QuestionsClientOptions = {},
	signal?: AbortSignal,
	onReadBack?: () => void
): Promise<SubmitResult> {
	try {
		return await postQuestionAnswer(request, opts, signal);
	} catch (error) {
		if (signal?.aborted) throw error;
		onReadBack?.();
		const recovered = await recoverSubmitOutcome(request, opts, signal);
		if (recovered) return recovered;
		throw error;
	}
}
