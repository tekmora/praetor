// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// Same-origin typed transport boundary for private operator questions (/api/v1/questions).
import { DEFAULT_TIMEOUT_MS, isSigninResponse } from './load.ts';

export type Choice = { id: string; label: string; description?: string; recommended?: boolean };

export type Question = {
	id: string;
	revision: string | number;
	text: string;
	rationale?: string;
	choices: Choice[];
};

export type SubmitRequest = { questionId: string; revision: string | number; choiceId: string };

/** Authoritative, server-reported state. Never construct this optimistically. */
export type Outcome =
	| { state: 'answered'; choiceId: string; revision: string | number }
	| { state: 'closed' }
	| { state: 'revised'; revision: string | number };

export type SubmitResult =
	| { kind: 'confirmed'; outcome: Extract<Outcome, { state: 'answered' }> }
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

export function answerUrl(questionId: string): string {
	if (!questionId) throw new Error('Question id is required');
	return `${QUESTIONS_URL}/${encodeURIComponent(questionId)}/answer`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | undefined {
	return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function optionalString(value: unknown): { ok: true; value?: string } | { ok: false } {
	if (value === undefined || value === null || value === '') return { ok: true };
	return typeof value === 'string' ? { ok: true, value } : { ok: false };
}

function optionalBoolean(value: unknown): { ok: true; value?: boolean } | { ok: false } {
	if (value === undefined || value === null) return { ok: true };
	return typeof value === 'boolean' ? { ok: true, value } : { ok: false };
}

export function isRevision(value: unknown): value is string | number {
	return (
		(typeof value === 'string' && value.length > 0) ||
		(typeof value === 'number' && Number.isFinite(value))
	);
}

function parseChoice(raw: unknown): Choice | undefined {
	if (!isRecord(raw)) return undefined;
	const id = nonEmptyString(raw.id);
	const label = nonEmptyString(raw.label);
	const desc = optionalString(raw.description);
	const rec = optionalBoolean(raw.recommended);
	if (!id || !label || !desc.ok || !rec.ok) return undefined;
	const out: Choice = { id, label };
	if (desc.value !== undefined) out.description = desc.value;
	if (rec.value !== undefined) out.recommended = rec.value;
	return out;
}

function parseChoices(raw: unknown): Choice[] | undefined {
	if (!Array.isArray(raw)) return undefined;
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

function parseAnswered(
	raw: Record<string, unknown>,
	fallbackRevision?: string | number
): Extract<Outcome, { state: 'answered' }> | undefined {
	const choiceId = nonEmptyString(raw.choiceId);
	const rev = raw.revision === undefined ? fallbackRevision : raw.revision;
	if (!choiceId || !isRevision(rev)) return undefined;
	return { state: 'answered', choiceId, revision: rev };
}

function parseOutcome(raw: unknown, fallbackRevision?: string | number): Outcome | undefined {
	if (!isRecord(raw)) return undefined;
	if (raw.state === 'answered') return parseAnswered(raw, fallbackRevision);
	if (raw.state === 'closed') return { state: 'closed' };
	if (raw.state === 'revised' && isRevision(raw.revision)) {
		return { state: 'revised', revision: raw.revision };
	}
	return undefined;
}

function parseExplicitOutcome(
	value: unknown,
	revision: string | number
): { ok: true; value: Outcome } | { ok: false } {
	const parsed = parseOutcome(value, revision);
	return parsed && parsed.state !== 'revised' ? { ok: true, value: parsed } : { ok: false };
}

function parseAnswerField(
	value: unknown,
	revision: string | number
): { ok: true; value: Outcome } | { ok: false } {
	const parsed = isRecord(value) ? parseAnswered(value, revision) : undefined;
	return parsed ? { ok: true, value: parsed } : { ok: false };
}

type NativeRecord = Record<string, unknown>;
type NativeEvidence = { state: string; revision: string; choice?: string; replacement?: string };

function hasNativeStatus(body: NativeRecord): boolean {
	return body.row !== undefined || body.receipt !== undefined || isRecord(body.status);
}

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

function parseStoredNative(raw: NativeRecord): { ok: true; value: Outcome | null } | { ok: false } {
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

function parseStoredOutcome(
	raw: Record<string, unknown>,
	revision: string | number
): { ok: true; value: Outcome | null } | { ok: false } {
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

export function parseQuestionEntry(raw: unknown): QuestionEntry | undefined {
	if (!isRecord(raw) || !isRevision(raw.revision)) return undefined;
	const id = nonEmptyString(raw.id);
	const text = nonEmptyString(raw.text);
	const rationale = optionalString(raw.rationale);
	const choices = parseChoices(raw.choices);
	const outcome = parseStoredOutcome(raw, raw.revision);
	if (!id || !text || !rationale.ok || !choices || !outcome.ok) return undefined;
	const question: Question = { id, revision: raw.revision, text, choices };
	if (rationale.value !== undefined) question.rationale = rationale.value;
	return isRecord(raw.row)
		? { question, outcome: outcome.value, nativeView: true }
		: { question, outcome: outcome.value };
}

export function parseQuestionsPayload(raw: unknown): QuestionEntry[] | undefined {
	if (!isRecord(raw) || !Array.isArray(raw.questions)) return undefined;
	const entries: QuestionEntry[] = [];
	for (const item of raw.questions) {
		const entry = parseQuestionEntry(item);
		if (!entry) return undefined;
		entries.push(entry);
	}
	return entries;
}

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
		cleanup: () => {
			clearTimeout(timer);
			external?.removeEventListener('abort', onExternal);
		}
	};
}

function defaultOnline(): boolean {
	return typeof navigator === 'undefined' || navigator.onLine !== false;
}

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

function parseOptionalFreshQuestion(body: Record<string, unknown>): QuestionEntry | undefined {
	if (body.question === undefined) return undefined;
	const entry = parseQuestionEntry(body.question);
	if (!entry) throw new Error('Invalid fresh question in server response');
	return entry;
}

function conflictResult(outcome: Outcome, fresh?: QuestionEntry): SubmitResult {
	return fresh
		? { kind: 'conflict', outcome, question: fresh.question }
		: { kind: 'conflict', outcome };
}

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

function extractSuccessOutcome(body: Record<string, unknown>): Outcome | undefined {
	if (isRecord(body.outcome)) return parseOutcome(body.outcome);
	if (isRecord(body.answer)) {
		const fallback = isRevision(body.revision) ? body.revision : undefined;
		return parseAnswered(body.answer, fallback);
	}
	return parseOutcome(body);
}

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

function parseSuccessPayload(text: string, request: SubmitRequest): SubmitResult {
	const body: unknown = JSON.parse(text);
	if (!isRecord(body)) throw new Error('Invalid answer confirmation');
	if (hasNativeStatus(body)) return parseNativeSuccess(body, request);

	if (body.kind === 'conflict') return parseConflictPayload(text, request);
	const fresh = parseOptionalFreshQuestion(body);
	const outcome = extractSuccessOutcome(body);
	if (!outcome) throw new Error('Missing authoritative answer confirmation');
	if (outcome.state !== 'answered' || outcome.choiceId !== request.choiceId) {
		return conflictResult(outcome, fresh);
	}
	return { kind: 'confirmed', outcome };
}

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

function outcomeFromReadback(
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
	const matches = res.entries.filter((e) => e.question.id === request.questionId);
	const entry = matches[0];
	if (matches.length !== 1 || !entry?.nativeView) return undefined;
	return outcomeFromReadback(entry, request);
}

export async function submitQuestionAnswer(
	request: SubmitRequest,
	opts: QuestionsClientOptions = {},
	signal?: AbortSignal
): Promise<SubmitResult> {
	try {
		return await postQuestionAnswer(request, opts, signal);
	} catch (error) {
		if (signal?.aborted) throw error;
		const recovered = await recoverSubmitOutcome(request, opts, signal);
		if (recovered) return recovered;
		throw error;
	}
}
