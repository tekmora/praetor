// @vitest-environment node
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// Model check of the real app: every order of file reads, service replies and answer replies,
// breadth first until no new state appears. Two orders that end in the same state (see key()) are
// followed once. The server may serve or refuse each request as it likes, so any number of
// sign-outs and new sign-ins is among the orders. What the page must show comes from the class
// Rule below, which keeps everything heard and shares no code with the app. Each order is played
// on a new app from its start: a request under way holds functions of the store that are half run,
// and those cannot be copied.
import { beforeAll, expect, test, vi } from 'vitest';
import { ABORTED, clock, installHost, settled } from '../../test/model-host.ts';
import { ConsoleApp } from '../app.svelte.ts';
import { safeStorage } from '../view/storage.ts';
import { WITHDRAWN_POLL_MS } from './questions.svelte.ts';

/** The reader of the public files is the model's: each read gets what the event says. */
const reader = vi.hoisted(() => ({
	load: (): Promise<unknown> => Promise.resolve(undefined)
}));
vi.mock('./load.ts', async (importOriginal) => ({
	...(await importOriginal<typeof import('./load.ts')>()),
	loadFile: () => reader.load()
}));

/*
 * One letter is one event. Public files:
 *   F  cards.json gets a sign-in answer          G  cards.json arrives
 *   f  graph.json gets a sign-in answer          g  graph.json arrives
 *   H  a read of cards.json leaves and is held, three at most
 *   h  the oldest held one brings the file        k  it says sign-in
 *   i  the second held one brings the file        j  it says sign-in
 * The page: n a change notice, r the operator reads again, T the later read runs, a an answer.
 * Replies to the read under way:    L list   O sign-in answer   E HTTP 503   M HTTP 404
 * Replies to the answer under way:  C confirmed   P sign-in answer
 *   the reply is lost and its read-back   X fails   Y says sign-in   Z names the answer
 * Replies to the read before a retry:
 *   y it names the answer   z the question is open, so it is sent   w sign-in answer   v 503
 */
type FileLetter = 'F' | 'G' | 'f' | 'g' | 'H' | 'h' | 'k' | 'i' | 'j';
type PageLetter = 'n' | 'r' | 'T' | 'a';
type ReadReply = 'L' | 'O' | 'E' | 'M';
type AnswerReply = 'C' | 'P' | 'X' | 'Y' | 'Z';
type RetryReply = 'y' | 'z' | 'w' | 'v';
type Letter = FileLetter | PageLetter | ReadReply | AnswerReply | RetryReply;
type File = 'cards' | 'graph';
const FILES: readonly File[] = ['cards', 'graph'];

/** Far above what a search finds, so reaching it means it did not come to an end. */
const LIMIT = 60_000;

const QUESTION = { id: 'q', revision: 'r1', text: 'Synthetic', choices: [{ id: 'a', label: 'A' }] };
const RECORDED = { state: 'answered', choiceId: 'a', revision: 'r1' };
const LIST = JSON.stringify({ questions: [QUESTION] });
const ANSWERED = JSON.stringify({ questions: [{ ...QUESTION, outcome: RECORDED }] });
/** The list of a native server once the answer is recorded, as a read-back needs it. */
const NATIVE = JSON.stringify({
	questions: [
		{
			...QUESTION,
			state: 'answered',
			receipt: { id: 't', question_id: 'q', choice_id: 'a', revision: 'r1' },
			row: {
				state: 'answered',
				currentRevision: 'r1',
				confirmedChoiceId: 'a',
				questionId: 'q',
				receiptId: 't'
			}
		}
	]
});
const CONFIRMED = JSON.stringify(RECORDED);
const REFUSED = { ok: false, error: { kind: 'signin', message: '' } } as const;
const ARRIVED = { ok: true, data: {} } as const;

/** The parts of a Response the client reads; its text needs no stream. */
function response(status: number, body = ''): Response {
	const headers = { get: () => 'application/json' };
	const text = async () => body;
	return { status, ok: status < 300, type: 'basic', headers, text } as unknown as Response;
}

/*
 * The rule, in words:
 *   - A sign-in answer of the service, to whatever was asked, signs the page out as it arrives.
 *   - Back in only on a list or a reply whose request left after the newest of them arrived, and
 *     that covers every counting file sign-in.
 *   - A page that such an answer signs out reads once at once. A read that then fails or is
 *     refused leaves the next one to a notice or to good files that arrive after it left.
 *   - A file sign-in counts until a later read of the same file is good. A read of the service
 *     that fails signs out if it left after a counting sign-in that no list or reply covers.
 *   - Without a service (a 404 to the newest request) the files decide: out after a counting
 *     sign-in that no later update with a file has followed, in once a file was read.
 */
class Rule {
	clock = 0;
	readonly signins: { file: File; read: number; at: number }[] = [];
	/** The newest good read of each file. */
	readonly good: Record<File, number> = { cards: 0, graph: 0 };
	/** The newest update that brought a file. */
	update = { sent: 0, at: 0 };
	/** When the newest request left that got a list or a reply. */
	listed = 0;
	/** When the newest sign-in answer of the service arrived. */
	refusal = 0;
	/** When the newest request left that got a 404. */
	gone = 0;
	/** Good files that arrive after this are news to a signed-out page. */
	news = 0;
	failedSent = 0;
	served = false;
	withdrawn = false;
	out = false;
	/** A sign-in answer of the service has just signed the page out. */
	refusedNow = false;

	/** Sign-ins of a file that no good read of the same file has followed. */
	counting(): Rule['signins'] {
		return this.signins.filter((s) => s.read > this.good[s.file]);
	}

	/** Counting sign-ins that no list and no reply has followed. */
	open(): Rule['signins'] {
		return this.counting().filter((s) => s.at > this.listed);
	}

	/** A static install, or a withdrawn service that has not been seen again. */
	unserved(): boolean {
		if (this.gone <= Math.max(this.listed, this.refusal)) return false;
		return !this.withdrawn || this.failedSent < this.gone;
	}

	/** A counting sign-in that no update with a file has left after. */
	filesNewer(): boolean {
		return this.counting().some((s) => s.at > this.update.sent);
	}

	/** A file read answers sign-in. */
	signin(file: File, read: number): void {
		this.signins.push({ file, read, at: ++this.clock });
		this.#files();
	}

	/** A file read brings the file. */
	fileGood(file: File, read: number): void {
		this.good[file] = Math.max(this.good[file], read);
		this.#files();
	}

	/** An update that brought a file ends. */
	updateGood(sent: number): void {
		this.update = { sent: Math.max(this.update.sent, sent), at: ++this.clock };
		this.#files();
	}

	/** A list, or a reply that names an answer; `whole` for a list of its own. */
	list(sent: number, whole: boolean): void {
		this.served ||= whole;
		const newest = sent >= Math.max(this.listed, this.refusal, this.gone);
		this.listed = Math.max(this.listed, sent);
		if (!newest) return;
		this.news = sent;
		if (this.counting().every((s) => s.at < sent)) this.out = false;
	}

	/** A sign-in answer of the service, to the request that left at `sent`. */
	refused(sent: number): void {
		this.refusedNow ||= !this.out;
		this.refusal = ++this.clock;
		this.news = sent;
		this.out = true;
	}

	/** A read fails with anything but a 404. */
	failed(sent: number): void {
		if (this.unserved() && !this.withdrawn) return;
		if (this.open().some((s) => s.at < sent)) this.out = true;
		this.failedSent = Math.max(this.failedSent, sent);
		if (this.out && sent >= Math.max(this.listed, this.refusal, this.gone)) this.news = sent;
	}

	/** A read gets a 404. */
	missing(sent: number): void {
		if (sent < Math.max(this.listed, this.refusal, this.gone)) return;
		this.gone = sent;
		this.news = sent;
		this.withdrawn = this.served;
		this.#files();
	}

	/** True when only another read of the service can answer what was heard. */
	owed(): boolean {
		if (this.unserved()) return false;
		if (!this.out) return this.open().length > 0;
		const since = !this.filesNewer() && this.update.at > this.news;
		const uncovered = this.news === this.listed && this.listed > this.refusal;
		return since || (uncovered && this.open().length > 0);
	}

	/** Without a service the files decide. */
	#files(): void {
		if (!this.unserved()) return;
		if (this.filesNewer()) this.out = true;
		else if (this.update.sent > 0 || FILES.some((file) => this.good[file] > 0)) this.out = false;
	}
}

interface Request {
	/** When it left, on the clock of the model. */
	sent: number;
	resolve: (reply: Response) => void;
	reject: (reason: unknown) => void;
}

/** A read of cards.json that has not answered. */
interface Held {
	sent: number;
	read: number;
	resolve: (result: unknown) => void;
}

/** Of each file, the oldest open and the newest counting sign-in. */
type Signins = (number | undefined)[][];

class World {
	readonly rule = new Rule();
	readonly app: ConsoleApp;
	readonly reads = new Set<Request>();
	post: Request | undefined;
	retry: Request | undefined;
	/** Reads of cards.json that have not answered, oldest first. */
	readonly held: Held[] = [];
	/** A change notice arrived during the read under way. */
	noticed = false;
	/** How the newest answer ended. */
	answer = '';
	readonly #fileReads: Record<File, number> = { cards: 0, graph: 0 };
	#file: () => Promise<unknown> = () => Promise.resolve(ARRIVED);
	#side: 'none' | 'retry' | 'X' | 'Y' | 'Z' = 'none';

	/** A fresh page whose first read is under way. */
	constructor() {
		clock.reset();
		reader.load = () => this.#file();
		this.app = new ConsoleApp({
			fetchImpl: this.#fetch,
			timeoutMs: 1e9,
			storage: safeStorage(() => null)
		});
		void this.store.refresh();
	}

	/** The store under test. */
	get store(): ConsoleApp['questions'] {
		return this.app.questions;
	}

	/** The questions service: every request waits for its letter. */
	#fetch = (async (_input: unknown, init: RequestInit) => {
		if (init.method === 'POST') return this.#wait(init, (request) => (this.post = request));
		const side = this.#side;
		this.#side = 'none';
		if (side === 'retry') return this.#wait(init, (request) => (this.retry = request));
		if (side !== 'none') return this.#readBack(side);
		this.noticed = false;
		return this.#wait(init, (request) => this.reads.add(request));
	}) as unknown as typeof fetch;

	/** The read-back of a lost answer, answered at once under its own number. */
	#readBack(letter: 'X' | 'Y' | 'Z'): Response {
		const sent = ++this.rule.clock;
		if (letter === 'X') return response(503);
		if (letter === 'Z') this.rule.list(sent, false);
		else this.rule.refused(sent);
		return letter === 'Z' ? response(200, NATIVE) : response(401);
	}

	/** A request under way, gone when the app aborts it. */
	#wait(init: RequestInit, keep: (request: Request) => void): Promise<Response> {
		return new Promise((resolve, reject) => {
			const request = { sent: ++this.rule.clock, resolve, reject };
			keep(request);
			init.signal?.addEventListener('abort', () => {
				this.#forget(request);
				reject(ABORTED);
			});
		});
	}

	/** Take an aborted request off the table. */
	#forget(request: Request): void {
		this.reads.delete(request);
		if (this.post === request) this.post = undefined;
		if (this.retry === request) this.retry = undefined;
	}

	/** The read under way. */
	get read(): Request | undefined {
		return [...this.reads][0];
	}

	/** The letters that can happen now. */
	enabled(): Letter[] {
		const letters: Letter[] = ['F', 'G', 'f', 'g', 'n', 'r', ...this.#due()];
		if (this.held.length < 3) letters.push('H');
		if (this.held.length > 0) letters.push('h', 'k');
		if (this.held.length > 1) letters.push('i', 'j');
		const row = this.store.items[0];
		const open = row && !this.store.outcomeFor(row) && !this.store.writing('q');
		if (open && this.store.authenticated) letters.push('a');
		return letters;
	}

	/** The replies under way, or the later read once there are none. */
	#due(): Letter[] {
		const letters: Letter[] = [];
		if (this.read) letters.push('L', 'O', 'E', 'M');
		if (this.post) letters.push('C', 'P', 'X', 'Y', 'Z');
		if (this.retry) letters.push('y', 'z', 'w', 'v');
		if (!letters.length && clock.count() > 0) letters.push('T');
		return letters;
	}

	/** One event, carried through the app. */
	async act(letter: Letter): Promise<void> {
		this.rule.refusedNow = false;
		if ('FGfgHhkij'.includes(letter)) this.#onFiles(letter as FileLetter);
		else if ('nrTa'.includes(letter)) this.#onPage(letter as PageLetter);
		else this.#reply(letter as ReadReply | AnswerReply | RetryReply);
		await settled();
	}

	/** An event of the public files. */
	#onFiles(letter: FileLetter): void {
		if (letter === 'H') this.#holdUpdate();
		else if ('hkij'.includes(letter))
			this.#deliver('ij'.includes(letter) ? 1 : 0, 'kj'.includes(letter));
		else this.#update(letter === 'f' || letter === 'g' ? 'graph' : 'cards', 'Ff'.includes(letter));
	}

	/** An event of the page. */
	#onPage(letter: PageLetter): void {
		if (letter === 'n') this.#notice();
		else if (letter === 'r') void this.store.refresh();
		else if (letter === 'T') clock.advance(WITHDRAWN_POLL_MS);
		else this.#submit();
	}

	/** An update of one file that answers at once. */
	#update(file: File, signin: boolean): void {
		const sent = ++this.rule.clock;
		const read = ++this.#fileReads[file];
		if (signin) this.rule.signin(file, read);
		else this.#brought(file, read, sent);
		this.#file = () => Promise.resolve(signin ? REFUSED : ARRIVED);
		void this.app.readFiles([file]);
	}

	/** A good read, and with it the update that asked for it. */
	#brought(file: File, read: number, sent: number): void {
		this.rule.fileGood(file, read);
		this.rule.updateGood(sent);
	}

	/** An update of cards.json leaves and its answer waits. */
	#holdUpdate(): void {
		const gate = Promise.withResolvers<unknown>();
		const held = { sent: ++this.rule.clock, read: ++this.#fileReads.cards };
		this.held.push({ ...held, resolve: gate.resolve });
		this.#file = () => gate.promise;
		void this.app.readFiles(['cards']);
	}

	/** A held read answers; replaced or not, what it says of its file counts. */
	#deliver(index: number, signin: boolean): void {
		const [{ sent, read, resolve }] = this.held.splice(index, 1) as [Held];
		if (signin) this.rule.signin('cards', read);
		else this.#brought('cards', read, sent);
		resolve(signin ? REFUSED : ARRIVED);
	}

	/** A change notice. */
	#notice(): void {
		this.noticed ||= this.read !== undefined;
		void this.store.poll();
	}

	/** The operator answers, or retries an unconfirmed answer. */
	#submit(): void {
		this.#side = this.store.unconfirmedFor('q') ? 'retry' : 'none';
		this.answer = 'running';
		void this.store.submit({ questionId: 'q', revision: 'r1', choiceId: 'a' }).then(
			(result) => (this.answer = result.kind),
			() => (this.answer = 'threw')
		);
	}

	/** A reply of the service. */
	#reply(letter: ReadReply | AnswerReply | RetryReply): void {
		if ('LOEM'.includes(letter)) this.#replyRead(letter as ReadReply);
		else if ('CPXYZ'.includes(letter)) this.#replyAnswer(letter as AnswerReply);
		else this.#replyRetry(letter as RetryReply);
	}

	/** To the read under way. */
	#replyRead(letter: ReadReply): void {
		const request = this.read!;
		this.reads.delete(request);
		if (letter === 'L') this.rule.list(request.sent, true);
		else if (letter === 'O') this.rule.refused(request.sent);
		else if (letter === 'E') this.rule.failed(request.sent);
		else this.rule.missing(request.sent);
		const status = { L: 200, O: 401, E: 503, M: 404 }[letter];
		request.resolve(response(status, letter === 'L' ? LIST : ''));
	}

	/** To the answer under way. */
	#replyAnswer(letter: AnswerReply): void {
		const request = this.post!;
		this.post = undefined;
		if (letter === 'C') this.rule.list(request.sent, false);
		if (letter === 'P') this.rule.refused(request.sent);
		if (letter === 'X' || letter === 'Y' || letter === 'Z') {
			this.#side = letter;
			request.reject(new TypeError('lost'));
		} else request.resolve(letter === 'C' ? response(200, CONFIRMED) : response(401));
	}

	/** To the read before a retry. */
	#replyRetry(letter: RetryReply): void {
		const request = this.retry!;
		this.retry = undefined;
		if (letter === 'y') this.rule.list(request.sent, false);
		if (letter === 'w') this.rule.refused(request.sent);
		const status = { y: 200, z: 200, w: 401, v: 503 }[letter];
		const body = letter === 'y' ? ANSWERED : letter === 'z' ? LIST : '';
		request.resolve(response(status, body));
	}

	/** What the page must never do, checked after every event. */
	broken(): string[] {
		const { store, rule } = this;
		const out = store.signinRequired;
		const waiting = (this.post ? 1 : 0) + (this.retry ? 1 : 0);
		const unasked = !this.read && clock.count() === waiting;
		const found: [boolean, string][] = [
			[rule.out && !out, 'signed in although the rule says signed out'],
			[!rule.out && out, 'signed out without a cause'],
			[out && store.items.length > 0, 'private row while signed out'],
			[rule.owed() && unasked, 'a read is owed and none is under way or scheduled'],
			[this.#silent(), 'a refusal signed the page out and no read left at once'],
			[this.reads.size > 1, 'two reads under way'],
			[store.loading !== (this.reads.size === 1), 'loading without a read, or the reverse'],
			[this.#unnoticed(), 'an answer was lost without a notice']
		];
		const where = rule.unserved() ? ', without a service' : '';
		return found.filter(([bad]) => bad).map(([, name]) => name + where);
	}

	/** A refusal signed the page out, and no read has left since it arrived. */
	#silent(): boolean {
		return this.rule.refusedNow && !(this.read && this.read.sent > this.rule.refusal);
	}

	/** The newest answer ended without being recorded. */
	#bad(): boolean {
		return this.answer === 'threw' || this.answer === 'unauthenticated';
	}

	/** Such an ending that nothing on the page shows. */
	#unnoticed(): boolean {
		if (!this.#bad()) return false;
		const { store } = this;
		const row = store.items[0];
		const shown = store.unconfirmed || store.rejected || store.notices.length > 0;
		return !shown && !(row && store.outcomeFor(row));
	}

	/** What the app shows, what the rule holds, and how the numbers it may compare are ordered. */
	key(): string {
		const counting = this.rule.counting();
		const signins = this.#signins(counting);
		const pending = [this.read, this.post, this.retry].map((r) => r?.sent);
		const held = this.held.map((h) => this.#heldAgainst(h, counting, signins));
		const order = [this.#files(signins), pending.map((sent) => this.#against(sent, signins)), held];
		return JSON.stringify([this.#shown(), this.#kept(), order]);
	}

	/** What the store shows. */
	#shown(): unknown[] {
		const { store } = this;
		const row = store.items[0];
		return [
			store.authenticated,
			store.items.length,
			store.error?.message,
			store.absent,
			store.loading,
			store.writing('q'),
			store.unconfirmed,
			store.rejected,
			store.notices.map((n) => n.message),
			row && store.outcomeFor(row) !== null,
			store.lastGoodAt !== undefined
		];
	}

	/** What the rule holds, and what is under way. */
	#kept(): unknown[] {
		const { rule, read, post, retry } = this;
		return [
			rule.out,
			rule.unserved(),
			rule.news === rule.listed && rule.listed > rule.refusal,
			rule.served,
			rule.withdrawn,
			rule.out && rule.update.at > rule.news,
			FILES.map((file) => rule.good[file] > 0),
			rule.update.sent > 0,
			this.noticed,
			this.#bad(),
			clock.count(),
			read && [post && read.sent < post.sent, retry && read.sent < retry.sent]
		];
	}

	/** Of each file: is a sign-in left for the service, and did an update leave after it. */
	#files(signins: Signins): unknown[] {
		const { rule } = this;
		return signins.map(([oldest, newest]) => [
			oldest !== undefined,
			newest !== undefined && newest > rule.update.sent
		]);
	}

	/** The oldest open and the newest counting sign-in of each file. */
	#signins(counting: Rule['signins']): Signins {
		return FILES.map((file) => {
			const mine = counting.filter((s) => s.file === file);
			return [mine.find((s) => s.at > this.rule.listed)?.at, mine.at(-1)?.at];
		});
	}

	/**
	 * A held file read: whether a newer one has left, and how its number and send stand to the
	 * sign-ins that its answer would end or follow. The service never compares its send.
	 */
	#heldAgainst({ sent, read }: Held, counting: Rule['signins'], signins: Signins): unknown[] {
		const { rule } = this;
		const mine = counting.filter((s) => s.file === 'cards');
		const ends = [mine.find((s) => s.at > rule.listed), mine.at(-1)].map(
			(s) => s !== undefined && read > s.read
		);
		const after = signins.map(([, newest]) => newest !== undefined && sent > newest);
		return [
			this.#fileReads.cards === read,
			read > rule.good.cards,
			ends,
			after,
			sent > rule.update.sent
		];
	}

	/** How the send of a request under way stands to everything that was heard before. */
	#against(sent: number | undefined, signins: Signins): unknown {
		if (sent === undefined) return undefined;
		const { rule } = this;
		const after = signins.map((file) => file.map((at) => at !== undefined && sent > at));
		const newest = Math.max(rule.listed, rule.refusal, rule.gone);
		const marks = [rule.listed, newest, rule.news, rule.refusal, rule.update.sent, rule.update.at];
		return [after, marks.map((mark) => sent > mark)];
	}
}

/** A new app taken through these events. */
async function replay(letters: readonly Letter[]): Promise<World> {
	const world = new World();
	await settled();
	for (const letter of letters) await world.act(letter);
	return world;
}

/** Events that only answer what was asked. They must not lead back to where they started. */
const ANSWERS = 'LOECPXYZhkijyzwvT';

/**
 * A state from which answers alone lead back to itself, so reads would never end. A 404 is left
 * out: a withdrawn service is read again for ever, at its slow pace.
 */
function onCycle(next: readonly number[][]): number | undefined {
	const waiting = next.map(() => 0);
	for (const targets of next) for (const to of targets) waiting[to]!++;
	const free = waiting.flatMap((count, state) => (count === 0 ? [state] : []));
	for (let at = 0; at < free.length; at++) {
		for (const to of next[free[at]!]!) if (--waiting[to]! === 0) free.push(to);
	}
	const left = waiting.findIndex((count) => count > 0);
	return left < 0 ? undefined : left;
}

interface Graph {
	/** The events that may happen in this search. */
	scope: string;
	/** The shortest order of events to each state. */
	orders: Letter[][];
	/** The states that one answer leads to. */
	answered: number[][];
	ids: Map<string, number>;
	events: number;
}

type Note = (name: string, letters: readonly Letter[]) => void;

/** Try every possible event in one state and note where each one leads. */
async function expand(graph: Graph, state: number, note: Note): Promise<void> {
	const letters = graph.orders[state]!;
	let world = await replay(letters);
	const next = world.enabled().filter((letter) => graph.scope.includes(letter));
	for (const [index, letter] of next.entries()) {
		if (index > 0) world = await replay(letters);
		await world.act(letter);
		graph.events++;
		const order = [...letters, letter];
		for (const name of world.broken()) note(name, order);
		const key = world.key();
		let to = graph.ids.get(key);
		if (to === undefined) {
			to = graph.orders.push(order) - 1;
			graph.ids.set(key, to);
			graph.answered.push([]);
		}
		if (ANSWERS.includes(letter)) graph.answered[state]!.push(to);
	}
}

/**
 * The search of one set: every state the app can reach with its events, each found by its shortest
 * order of them, breadth first. The cases of a set share it and take it forward piece by piece.
 */
class Search {
	readonly #graph: Graph;
	readonly #found = new Map<string, string>();
	#state = 0;
	#tail: Promise<void> = Promise.resolve();

	/** Start at the state in which nothing has happened yet, with the events of `scope`. */
	constructor(scope: string) {
		this.#graph = { scope, orders: [[]], answered: [[]], ids: new Map(), events: 0 };
	}

	/** Expand the states before this one, as far as no other case has. */
	upTo(end: number): Promise<void> {
		this.#tail = this.#tail.then(() => this.#expand(end));
		return this.#tail;
	}

	/** Take each state before `end` through every event; new states join the list behind it. */
	async #expand(end: number): Promise<void> {
		const graph = this.#graph;
		// A broken app may never stop branching; the bound keeps the search finite.
		for (; this.#state < end && this.#state < graph.orders.length; this.#state++) {
			if (graph.orders.length >= LIMIT) return;
			await expand(graph, this.#state, this.#note);
		}
	}

	/** Keep the first order that broke a rule; the search is breadth first, so it is a shortest one. */
	readonly #note: Note = (name, letters) => {
		if (!this.#found.has(name)) this.#found.set(name, `${name}: ${letters.join('')}`);
	};

	/** One line for each broken rule, with the order of events that broke it. */
	get found(): string[] {
		return [...this.#found.values()];
	}

	/** Once the search is at its end: note reads that do not, and say what it covered. */
	complete(): { states: number; events: number; found: string[] } {
		const graph = this.#graph;
		const loop = onCycle(graph.answered);
		if (loop !== undefined) this.#note('the reads do not end', graph.orders[loop]!);
		return { states: graph.orders.length, events: graph.events, found: this.found };
	}
}

/**
 * The sets of events. `states` and `events` are what the search of a set must find: another number
 * means that the search no longer covers what it did. A long search is cut into cases at the
 * states in `cuts`, so that each case stays far under its time limit.
 */
const SETS = [
	{
		name: 'one file, replies of the service and of an answer',
		scope: 'FGnrTaLOEMCPXYZ',
		states: 5_127,
		events: 45_479,
		cuts: []
	},
	{ name: 'two files', scope: 'FGfgnrTLOEM', states: 9_429, events: 90_385, cuts: [] },
	{
		name: 'held and replaced reads',
		scope: 'FGHhkijrTLOEM',
		states: 18_204,
		events: 191_313,
		cuts: [7_000, 13_000]
	},
	{
		name: 'a retry and the read before it',
		scope: 'FGnrTayzwvLOCPXYZ',
		states: 1_295,
		events: 11_538,
		cuts: []
	}
];

// What it returns puts the host's own functions back once the cases of this file are over.
beforeAll(() => installHost());

for (const { name, scope, states, events, cuts } of SETS) {
	const search = new Search(scope);
	for (const [part, end] of [...cuts, Infinity].entries()) {
		const piece = cuts.length ? `, part ${part + 1} of ${cuts.length + 1}` : '';
		test(`no order of events breaks the session: ${name}${piece}`, async () => {
			await search.upTo(end);
			expect(search.found).toEqual([]);
			if (end !== Infinity) return;
			// The last case of a set: the search is complete and covers what it must.
			expect(search.complete()).toEqual({ states, events, found: [] });
		}, 20_000);
	}
}
