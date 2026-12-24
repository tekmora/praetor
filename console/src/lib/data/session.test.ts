// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { expect, test } from 'vitest';
import { hear, MAX_SIGNINS, session, type Heard, type ServiceWord, type Words } from './session.ts';

// An order names the events oldest first: S a file's sign-in arrives, G a good update leaves,
// g it arrives, Q the request of the newest service word leaves.
// An answer is I (signed in) or O (signed out, banner), with ? when a read is needed.

/** Columns: service word `there` in, `there` out, `refused`, gone (404) in, gone out. */
const SERVED = {
	Q: 'I  O  O  I  O',
	SQ: 'I  O  O  O  O',
	QS: 'I? O? O  O  O',
	GgQ: 'I  O  O  I  I',
	GQg: 'I  O? O? I  I',
	QGg: 'I  O? O? I  I',
	SQGg: 'I  O? O? I  I',
	QSGg: 'I? O? O? I  I',
	SGQg: 'I  O? O? I  I',
	QGSg: 'I? O? O  O  O',
	SGgQ: 'I  O  O  I  I',
	QGgS: 'I? O? O  O  O',
	GSQg: 'I  O  O  O  O',
	GQSg: 'I? O? O  O  O',
	GSgQ: 'I  O  O  O  O',
	GQgS: 'I? O? O  O  O',
	GgSQ: 'I  O  O  O  O',
	GgQS: 'I? O? O  O  O'
} as const;

/** No service word yet. */
const UNHEARD = { '': 'I', S: 'I?', Gg: 'I', SGg: 'I?', GSg: 'I?', GgS: 'I?' } as const;

/** Every order of these events in which an update leaves before it arrives. */
function orders(events: string): string[] {
	let found = [''];
	for (const event of events) {
		found = found.flatMap((order) =>
			Array.from(
				{ length: order.length + 1 },
				(_, at) => order.slice(0, at) + event + order.slice(at)
			)
		);
	}
	return found.filter((order) => !order.includes('g') || order.indexOf('G') < order.indexOf('g'));
}

/** A sign-in answer that arrived at `at`, to read number `read` of its file. */
const signin = (at: number, read = 1, file: 'cards' | 'graph' = 'cards'): Heard => ({
	from: 'file-signin',
	file,
	read,
	at
});

/** A good read of one file. */
const good = (read: number, file: 'cards' | 'graph' = 'cards'): Heard => ({
	from: 'file-good',
	file,
	read
});

/** An update that left at `sent` and brought a file. */
const update = (sent: number, at: number): Heard => ({ from: 'update-good', sent, at });

/** What the service said to the request that left at `sent`. */
const said = (from: 'reply' | 'failed' | 'absent' | 'withdrawn', sent: number): Heard => ({
	from,
	sent
});

/** A sign-in answer of the service, arriving at `at`, to the request that left at `sent`. */
const refusal = (sent: number, at: number): Heard => ({ from: 'refused', sent, at });

/** The words after hearing these, in this order. */
const heard = (...list: Heard[]): Words => list.reduce(hear, {});

/** The file words of an order, and the number of its service request. */
function wordsAt(order: string): { words: Words; sent: number } {
	const at = (event: string) => order.indexOf(event) + 1;
	const list: Heard[] = [];
	if (at('S')) list.push(signin(at('S')));
	if (at('g')) list.push(update(at('G'), at('g')));
	return { words: heard(...list), sent: at('Q') };
}

/** The answer of session() in the notation of the tables. */
function answer(words: Words): string {
	const { signedIn, banner, ask } = session(words);
	expect(banner).toBe(!signedIn);
	return `${signedIn ? 'I' : 'O'}${ask ? '?' : ''}`;
}

test('the tables name every order of the newest words', () => {
	const served = ['Q', 'SQ', 'GgQ', 'SGgQ'].flatMap(orders);
	expect(Object.keys(SERVED).sort()).toEqual(served.sort());
	expect(Object.keys(UNHEARD).sort()).toEqual(['', 'S', 'Gg', 'SGg'].flatMap(orders).sort());
});

test.each(Object.entries(UNHEARD))('before the service is heard, order "%s": %s', (order, want) => {
	expect(answer(wordsAt(order).words)).toBe(want);
});

const COLUMNS: [ServiceWord['kind'], boolean][] = [
	['there', false],
	['there', true],
	['refused', true],
	['withdrawn', false],
	['withdrawn', true]
];

test.each(Object.entries(SERVED))('order %s', (order, row) => {
	const { words, sent } = wordsAt(order);
	const want = row.split(/\s+/);
	// A list or a reply is what `there` is said with, so it covers as far as its send.
	const under = (kind: ServiceWord['kind'], out: boolean) =>
		answer({
			...words,
			...(kind === 'there' && { listed: sent }),
			service: { kind, sent, out }
		});
	expect(COLUMNS.map(([kind, out]) => under(kind, out))).toEqual(want);
	// A static install decides as a withdrawn service does.
	expect([under('absent', false), under('absent', true)]).toEqual(want.slice(3));
});

// A sign-in answer of a file against a read that fails: A and B are two sign-ins arriving, R is
// when the request of a list left, F when the request of a read left that then fails. Both
// replies are heard after the two arrivals, the list first in the first column and the failure
// first in the second. The store never hears a failure before a list it sent earlier.
test.each([
	['RABF', 'O', 'O'],
	['RAFB', 'O', 'O'],
	['RFAB', 'I?', 'I?'],
	['FRAB', 'I?', 'I?'],
	['ARBF', 'O', 'O'],
	['ARFB', 'I?', 'O'],
	['AFRB', 'I?', 'O?'],
	['FARB', 'I?', 'I?'],
	['ABRF', 'I', 'O'],
	['ABFR', 'I', 'I'],
	['AFBR', 'I', 'I'],
	['FABR', 'I', 'I']
])('sign-ins, a list and a failed read in the order %s', (order, listFirst, failureFirst) => {
	const at = (event: string) => order.indexOf(event) + 1;
	// Every order names A before B.
	const files = [signin(at('A')), signin(at('B'), 2)];
	const list = said('reply', at('R'));
	const failure = said('failed', at('F'));
	expect(answer(heard(...files, list, failure))).toBe(listFirst);
	expect(answer(heard(...files, failure, list))).toBe(failureFirst);
});

test.each<[string, Heard[], string]>([
	['of an older read than the good one counts for nothing', [good(2), signin(3, 1)], 'I'],
	['heard before the good read of a newer one ends with it', [signin(3, 1), good(2)], 'I'],
	['of a newer read than the good one counts', [good(1), signin(3, 2)], 'I?'],
	['is left by a good read of another file', [signin(3, 1), good(5, 'graph')], 'I?'],
	[
		'of one file stays when that of another ends',
		[signin(1, 1), signin(2, 1, 'graph'), good(2, 'graph'), said('failed', 3)],
		'O'
	],
	[
		'that a good read ended owes a failed read nothing',
		[signin(1), good(2), said('failed', 3)],
		'I'
	]
])('a sign-in answer %s', (_name, list, want) => {
	expect(answer(heard(...list))).toBe(want);
});

test.each<[string, Heard[], string]>([
	[
		'covers what came before its request left',
		[said('absent', 1), signin(2), said('reply', 3)],
		'I'
	],
	[
		'keeps the newest sign-in for the files to say',
		[signin(1), said('reply', 2), said('withdrawn', 3)],
		'O'
	],
	[
		'keeps one of a newer read that a later answer does not outlive',
		[signin(1, 3), said('reply', 2), signin(3, 1), good(2), said('withdrawn', 4)],
		'O'
	]
])('a list %s', (_name, list, want) => {
	expect(answer(heard(...list))).toBe(want);
});

/** A service word; `sent` 2 is the one a case starts with, 5 the number of what it hears. */
const word = (kind: ServiceWord['kind'], out: boolean, sent = 2): ServiceWord => ({
	kind,
	sent,
	out
});
/** A word that the heard reply wrote. */
const now = (kind: ServiceWord['kind'], out: boolean) => word(kind, out, 5);

/** Words with that service word and, if given, a file sign-in that arrived at `at`. */
const given = (service: ServiceWord | undefined, at?: number): Words => ({
	...(service && { service }),
	...(at !== undefined && { files: { cards: { good: 0, signins: [{ read: 1, at }] } } })
});

test.each<[string, Words, 'reply' | 'failed' | 'absent' | 'withdrawn', object?]>([
	['a reply lets a page in', given(word('refused', true)), 'reply', now('there', false)],
	[
		'a reply covers an older sign-in',
		given(word('refused', true), 4),
		'reply',
		now('there', false)
	],
	['a reply older than a sign-in', given(word('refused', true), 6), 'reply', now('there', true)],
	[
		'a signed-in page keeps its place',
		given(word('there', false), 6),
		'reply',
		now('there', false)
	],
	[
		'a reply older than the newest word replaces nothing',
		given(word('refused', true, 7)),
		'reply',
		word('refused', true, 7)
	],
	[
		'a failure that owes nothing',
		{ ...given(word('there', false), 1), listed: 2 },
		'failed',
		word('there', false)
	],
	['a failure that owes a file', given(word('there', false), 4), 'failed', now('refused', true)],
	[
		'a failure older than a sign-in',
		given(word('there', false), 6),
		'failed',
		word('there', false)
	],
	[
		'a failure older than the newest word replaces nothing',
		given(word('there', false, 7), 4),
		'failed',
		word('there', false, 7)
	],
	['a failure on a signed-out page', given(word('there', true), 4), 'failed', now('refused', true)],
	['a failure before any word', given(undefined), 'failed', undefined],
	['the first failure owes a file', given(undefined, 4), 'failed', now('refused', true)],
	[
		'a failure shows the service again',
		given(word('withdrawn', false)),
		'failed',
		now('there', false)
	],
	['and keeps a page out', given(word('withdrawn', true)), 'failed', now('refused', true)],
	[
		'and owes a file that no reply has covered',
		given(word('withdrawn', false, 3), 4),
		'failed',
		now('refused', true)
	],
	['a static install stays one', given(word('absent', false), 4), 'failed', word('absent', false)],
	['a 404 keeps a page in', given(word('there', false)), 'withdrawn', now('withdrawn', false)],
	['a 404 keeps a page out', given(word('refused', true)), 'absent', now('absent', true)],
	[
		'a 404 older than the newest word is dropped',
		given(word('there', false, 7)),
		'withdrawn',
		word('there', false, 7)
	]
])('%s', (_name, words, from, want) => {
	expect(hear(words, said(from, 5)).service).toEqual(want);
});

test.each<[string, Words]>([
	['before any word', {}],
	['after a list whose request left later', { ...given(word('there', false, 7)), listed: 7 }],
	['after a failed read that left later', given(word('refused', true, 7))],
	['after a 404 to a later request', given(word('withdrawn', false, 7))]
])('a sign-in answer of the service signs out as of its arrival: %s', (_name, words) => {
	const out = hear(words, refusal(3, 9));
	expect(out.service).toEqual({ kind: 'refused', sent: 9, since: 3, out: true });
	expect(session(out).signedIn).toBe(false);
});

// R: the request of a list leaves. X: a sign-in answer of the service arrives. S: a sign-in answer
// of a file arrives. The list is heard last.
test.each([
	['XR', 'I'],
	['RX', 'O'],
	['XSR', 'I'],
	['SXR', 'I'],
	['XRS', 'O?'],
	['RXS', 'O']
])('back in only on a list that left after the refusal, order %s: %s', (order, want) => {
	const at = (event: string) => order.indexOf(event) + 1;
	const before: Heard[] = [refusal(0, at('X'))];
	if (at('S')) before.push(signin(at('S')));
	before.sort((a, b) => ('at' in a ? a.at : 0) - ('at' in b ? b.at : 0));
	expect(answer(heard(...before, said('reply', at('R'))))).toBe(want);
});

test.each([
	['while a refused request was under way', refusal(1, 4), 'O?'],
	['before the refused request left', refusal(4, 5), 'O']
])('good files that arrived %s', (_name, refused, want) => {
	expect(answer(heard(update(2, 3), refused))).toBe(want);
});

test('numbers only move forward', () => {
	const words = heard(update(10, 12), update(4, 14), said('reply', 9), said('reply', 3));
	// An older update that ends later moves the arrival, not the send.
	expect(words.good).toEqual({ sent: 10, at: 14 });
	expect(words.listed).toBe(9);
	expect(words.service).toEqual(word('there', false, 9));
});

test('the sign-ins of a file are bounded and keep the oldest and the newest', () => {
	const many = Array.from({ length: 3 * MAX_SIGNINS }, (_, n) => signin(n + 1, n + 1));
	const kept = heard(...many).files?.cards?.signins ?? [];
	expect(kept).toHaveLength(MAX_SIGNINS);
	expect([kept[0]?.at, kept.at(-1)?.at]).toEqual([1, 3 * MAX_SIGNINS]);
	// A failed read that left after the oldest still finds it.
	expect(answer(hear(heard(...many), said('failed', 2)))).toBe('O');
});

test('the bound keeps the oldest uncovered sign-in, not a covered one before it', () => {
	const many = Array.from({ length: 2 * MAX_SIGNINS }, (_, n) => signin(n + 3, n + 1));
	const words = heard(signin(1, 100), said('reply', 2), ...many);
	expect(answer(hear(words, said('failed', 4)))).toBe('O');
});

test('a covered sign-in leaves with the next one', () => {
	const words = heard(signin(1), said('reply', 2), signin(3, 2));
	expect(words.files?.cards?.signins).toEqual([{ read: 2, at: 3 }]);
});
