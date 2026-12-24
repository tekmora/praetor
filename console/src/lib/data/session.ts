// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// Signed in or out, as a function of what was heard. Every word carries the number of the send of
// its request; a sign-in answer, of a file or of the service, that of its arrival too. No state and
// no I/O: the question store numbers every send and arrival, keeps the words and obeys what
// session() says.
import type { DataFile } from './types.ts';

/**
 * The questions service. `there`: a list or an answer reply, or a failed read after a 404.
 * `refused`: a sign-in answer, or a failed read that a signed-out page or a file sign-in was
 * waiting for. `absent`: a 404 before any list (static install). `withdrawn`: a 404 after one.
 */
export interface ServiceWord {
	kind: 'there' | 'refused' | 'absent' | 'withdrawn';
	/**
	 * Number of the send of its request; for a sign-in answer of the service, of its arrival. A word
	 * of a request with a lower number never replaces this one.
	 */
	sent: number;
	/** Good files that arrive after this number are news to it; without it, after `sent`. */
	since?: number;
	/** The page stands signed out under this word. */
	out: boolean;
}

/** A sign-in answer to a public file. `read` numbers the reads of that one file as they leave. */
export interface FileSignin {
	read: number;
	at: number;
}

export interface FileWord {
	/** The newest good read of the file: a sign-in answer to an older read says nothing. */
	good: number;
	/**
	 * The sign-in answers that count, oldest arrival first. A covered one stays while no other
	 * outlives it and is newer: without a service the files go on saying it.
	 */
	signins: readonly FileSignin[];
}

export interface Words {
	files?: Partial<Record<DataFile, FileWord>>;
	/** The updates of the public files that brought one: newest send and newest arrival. */
	good?: { sent: number; at: number };
	/** Number of the newest send that the service answered with a list or a reply. */
	listed?: number;
	service?: ServiceWord;
}

/** One thing heard. `sent` numbers the send of a request, `at` the arrival of its answer. */
export type Heard =
	| ({ from: 'file-signin'; file: DataFile } & FileSignin)
	| { from: 'file-good'; file: DataFile; read: number }
	| { from: 'update-good'; sent: number; at: number }
	| { from: 'refused'; sent: number; at: number }
	| { from: 'reply' | 'failed' | 'absent' | 'withdrawn'; sent: number };

export interface Session {
	signedIn: boolean;
	/** The page shows the sign-in banner. */
	banner: boolean;
	/** The service has to be read again. */
	ask: boolean;
}

/**
 * Most sign-in answers kept of one file: the oldest uncovered one, which a failed read is held
 * against, and the newest ones. Those between matter only once a reply has covered that one, and
 * only to a read that was under way then.
 */
export const MAX_SIGNINS = 16;

/** Arrival of the newest sign-in answer that counts, 0 without one. */
function newestSignin({ files = {} }: Words): number {
	return Math.max(0, ...Object.values(files).map((file) => file.signins.at(-1)?.at ?? 0));
}

/** A sign-in answer that no list and no reply covers had arrived when this request left. */
function uncoveredBefore({ files = {}, listed = 0 }: Words, sent: number): boolean {
	return Object.values(files).some((file) =>
		file.signins.some((signin) => signin.at > listed && signin.at < sent)
	);
}

/** Some sign-in answer is left for the service to answer. */
function unanswered(words: Words): boolean {
	return newestSignin(words) > (words.listed ?? 0);
}

/** The files by themselves: a good update outweighs the sign-ins it left after. */
function filesSay(words: Words): 'signin' | 'good' | undefined {
	const signin = newestSignin(words);
	if (signin > 0 && signin > (words.good?.sent ?? 0)) return 'signin';
	return words.good && 'good';
}

/** A signed-in or signed-out page, and whether it has to read the service. */
function standing(out: boolean, ask: boolean): Session {
	return { signedIn: !out, banner: out, ask };
}

/** Without a service the files decide; while none has spoken, the page stays as it was. */
function filesDecide(words: Words, service: ServiceWord): Session {
	const files = filesSay(words);
	return standing(files ? files === 'signin' : service.out, false);
}

/** A signed-out page asks again for good files, or for a sign-in its reply did not cover. */
function asksAgain(words: Words, service: ServiceWord): boolean {
	const since =
		filesSay(words) === 'good' && (words.good?.at ?? 0) > (service.since ?? service.sent);
	return since || (service.kind === 'there' && unanswered(words));
}

/**
 * What the words mean.
 * - A sign-in answer of the service signs out as it arrives, whatever was asked and whatever else
 *   was heard. Only a list or a reply whose request left after that lets the page in again.
 * - A sign-in answer of a file counts while no newer read of that file was good.
 * - A list or a reply covers the file sign-ins that had arrived when its request left.
 * - A failed read signs out when an uncovered file sign-in had arrived when it left.
 *
 * newest service word   page                        a read is needed when
 * none yet              signed in                   a sign-in counts that nothing covers
 * there, page in        signed in                   a sign-in counts that nothing covers
 * there, page out       signed out                  such a sign-in, or good files since
 * refused               signed out                  good files since
 * absent, withdrawn     the files decide; while     never: a withdrawn service is read at its
 *                       none spoke, as it was       own slow pace
 *
 * "Good files since": the files say good, and a good update arrived after the request left, for
 * `refused` the request that was refused.
 * The files say sign-in unless a good update left after the newest counting sign-in arrived.
 */
export function session(words: Words): Session {
	const { service } = words;
	if (service?.kind === 'absent' || service?.kind === 'withdrawn') {
		return filesDecide(words, service);
	}
	if (!service?.out) return standing(false, unanswered(words));
	return standing(true, asksAgain(words, service));
}

/** The words with the word of one file changed. */
function withFile(words: Words, name: DataFile, change: (file: FileWord) => FileWord): Words {
	const file = words.files?.[name] ?? { good: 0, signins: [] };
	return { ...words, files: { ...words.files, [name]: change(file) } };
}

/**
 * The sign-ins of one file that can still matter: the uncovered ones, and of the covered ones those
 * that no sign-in of a later read with a later arrival outlives. A good read ends the lower read
 * numbers first, and reads can answer out of order.
 */
function needed(signins: readonly FileSignin[], listed: number): readonly FileSignin[] {
	return signins.filter(
		(s) => s.at > listed || !signins.some((other) => other.read > s.read && other.at > s.at)
	);
}

/** The sign-ins of one file within their bound. */
function bounded(signins: readonly FileSignin[], listed: number): readonly FileSignin[] {
	if (signins.length <= MAX_SIGNINS) return signins;
	const oldest = signins.find((s) => s.at > listed);
	const newest = signins.slice(1 - MAX_SIGNINS);
	return oldest && !newest.includes(oldest) ? [oldest, ...newest] : signins.slice(-MAX_SIGNINS);
}

/** A sign-in answer counts when its read left after the last good read of the same file. */
function fileSignin(words: Words, name: DataFile, signin: FileSignin): Words {
	return withFile(words, name, ({ good, signins }) => {
		if (signin.read <= good) return { good, signins };
		const listed = words.listed ?? 0;
		return { good, signins: bounded(needed([...signins, signin], listed), listed) };
	});
}

/** A good read of a file ends the sign-in answers of its older reads. */
function fileGood(words: Words, name: DataFile, read: number): Words {
	return withFile(words, name, ({ good, signins }) => ({
		good: Math.max(good, read),
		signins: signins.filter((signin) => signin.read > read)
	}));
}

/** A list or a reply covers what had arrived; what no longer matters of that goes. */
function covered(words: Words, sent: number): Words {
	const listed = Math.max(sent, words.listed ?? 0);
	const files = Object.entries(words.files ?? {}).map(([name, { good, signins }]) => {
		return [name, { good, signins: needed(signins, listed) }];
	});
	return { ...words, listed, files: Object.fromEntries(files) };
}

/** A list or a reply. A signed-out page returns only on one that covers every file sign-in. */
function replied(words: Words, sent: number): Words {
	const next = covered(words, sent);
	if (sent < (words.service?.sent ?? 0)) return next;
	const out = !session(words).signedIn && newestSignin(words) > sent;
	return { ...next, service: { kind: 'there', sent, out } };
}

/** A sign-in answer of the service: the page is out from its arrival on. */
function refused(words: Words, sent: number, at: number): Words {
	return { ...words, service: { kind: 'refused', sent: at, since: sent, out: true } };
}

/**
 * A failed read says nothing about the session, unless a file sign-in that nothing covers had
 * arrived when it left: then the page signs out. On a signed-out page it spends the read that was
 * asked for. After a 404 it shows the service again.
 */
function failedWord(words: Words, sent: number): ServiceWord | undefined {
	if (uncoveredBefore(words, sent) || !session(words).signedIn) {
		return { kind: 'refused', sent, out: true };
	}
	return words.service?.kind === 'withdrawn' ? { kind: 'there', sent, out: false } : undefined;
}

/** The words after a failed read. A static install stays one. */
function failed(words: Words, sent: number): Words {
	const before = words.service;
	if (before?.kind === 'absent' || sent < (before?.sent ?? 0)) return words;
	const service = failedWord(words, sent);
	return service ? { ...words, service } : words;
}

/** A 404: from now on the files decide. */
function missing(words: Words, kind: 'absent' | 'withdrawn', sent: number): Words {
	if (sent < (words.service?.sent ?? 0)) return words;
	return { ...words, service: { kind, sent, out: !session(words).signedIn } };
}

/** The words after one more is heard. No word of an older send replaces one of a newer number. */
export function hear(words: Words, heard: Heard): Words {
	switch (heard.from) {
		case 'file-signin':
			return fileSignin(words, heard.file, { read: heard.read, at: heard.at });
		case 'file-good':
			return fileGood(words, heard.file, heard.read);
		case 'update-good': {
			const sent = Math.max(heard.sent, words.good?.sent ?? 0);
			return { ...words, good: { sent, at: heard.at } };
		}
		case 'reply':
			return replied(words, heard.sent);
		case 'refused':
			return refused(words, heard.sent, heard.at);
		case 'failed':
			return failed(words, heard.sent);
		default:
			return missing(words, heard.from, heard.sent);
	}
}
