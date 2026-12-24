// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { stubFetch } from '../test/fixtures.ts';
import { ConsoleApp } from './app.svelte.ts';
import { DATA_FILES, type DataFile } from './data/types.ts';
import { safeStorage } from './view/storage.ts';

const question = {
	id: 'synthetic-q',
	revision: 'rev-1',
	text: 'Select synthetic window',
	choices: [{ id: 'a', label: 'Alpha' }]
};

let stop: (() => void) | undefined;

/** One event source per started page, driven by the test. The client reads it at import. */
const events = vi.hoisted(() => {
	const emitters: ((name: string) => void)[] = [];
	class FakeEventSource {
		readonly #handlers = new Map<string, (event: unknown) => void>();
		constructor() {
			emitters.push((name) => this.#handlers.get(name)?.({ type: name, data: '' }));
		}
		addEventListener(name: string, handler: (event: unknown) => void): void {
			this.#handlers.set(name, handler);
		}
		removeEventListener(): void {}
		close(): void {}
	}
	(globalThis as Record<string, unknown>).EventSource = FakeEventSource;
	return emitters;
});

beforeEach(() => {
	vi.useFakeTimers();
	vi.stubGlobal('scrollTo', vi.fn());
	events.length = 0;
});

afterEach(() => {
	stop?.();
	stop = undefined;
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

/** A question list, or a 404 for a service that is not there. */
function reply(questions: unknown[] | undefined): Response {
	return questions
		? new Response(JSON.stringify({ questions }), { status: 200 })
		: new Response('', { status: 404 });
}

/** Start the application with public fixtures and question reads decided by the test. */
function startApp(
	read: (init?: RequestInit) => Promise<Response>,
	refreshSeconds?: string
): ConsoleApp {
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const app = new ConsoleApp({
		refreshSeconds,
		storage: safeStorage(() => null),
		fetchImpl: async (input, init) =>
			String(input) === '/api/v1/questions' ? read(init) : base(input, init)
	});
	stop = app.start(new URLSearchParams());
	return app;
}

test('polls during a slow read leave it running and read once more after it', async () => {
	const gates: PromiseWithResolvers<Response>[] = [];
	const signals: (AbortSignal | null | undefined)[] = [];
	const app = startApp((init) => {
		const gate = Promise.withResolvers<Response>();
		gates.push(gate);
		signals.push(init?.signal);
		return gate.promise;
	}, '5');
	await vi.advanceTimersByTimeAsync(11_000);
	expect(gates).toHaveLength(1);
	expect(signals[0]?.aborted).toBe(false);
	gates[0]?.resolve(reply([]));
	await vi.advanceTimersByTimeAsync(10);
	expect(gates).toHaveLength(2);
	gates[1]?.resolve(reply([question]));
	await vi.advanceTimersByTimeAsync(10);
	expect(gates).toHaveLength(2);
	expect(app.questions.items).toHaveLength(1);
});

test('a withdrawn service is still read, at most once in five minutes', async () => {
	let listed: unknown[] | undefined = [question];
	let reads = 0;
	const app = startApp(async () => {
		reads++;
		return reply(listed);
	});
	await vi.advanceTimersByTimeAsync(10);
	expect(app.questions.items).toHaveLength(1);
	listed = undefined;
	await vi.advanceTimersByTimeAsync(60_000);
	const before = reads;
	await vi.advanceTimersByTimeAsync(30 * 60_000);
	expect(reads - before).toBeGreaterThanOrEqual(5);
	expect(reads - before).toBeLessThanOrEqual(7);
	expect(app.questions.absent).toBe(false);
	expect(app.questions.error?.message).toContain('HTTP 404');
	listed = [question];
	await vi.advanceTimersByTimeAsync(6 * 60_000);
	expect(app.questions.items).toHaveLength(1);
	expect(app.questions.error).toBeUndefined();
});

test('a sign-out that a public file shows first takes the private questions along', async () => {
	let signedOut = false;
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const app = new ConsoleApp({
		storage: safeStorage(() => null),
		fetchImpl: async (input, init) => {
			if (String(input) === '/api/v1/questions') return signedOut ? expired() : reply([question]);
			if (signedOut && String(input).includes('cards')) return expired();
			return base(input, init);
		}
	});
	stop = app.start(new URLSearchParams());
	await vi.advanceTimersByTimeAsync(10);
	expect(app.questions.items).toHaveLength(1);
	signedOut = true;
	await app.readFiles(['cards']);
	await vi.advanceTimersByTimeAsync(0);
	expect(app.signinRequired).toBe(true);
	expect(app.questions.items).toHaveLength(0);
	expect(app.questions.authenticated).toBe(false);
});

test('a static install is read once and stays silent', async () => {
	let reads = 0;
	const app = startApp(async () => {
		reads++;
		return reply(undefined);
	});
	await vi.advanceTimersByTimeAsync(10 * 60_000);
	expect(reads).toBe(1);
	expect(app.questions.absent).toBe(true);
	expect(app.questions.error).toBeUndefined();
});

const expired = (): Response => new Response('', { status: 401 });
const forbidden = (): Response => new Response('', { status: 403 });
const broken = (): Response => new Response('', { status: 500 });
const unavailable = (): Response => new Response('', { status: 503 });
const signinPage = (): Response =>
	new Response('<!doctype html>', { status: 200, headers: { 'content-type': 'text/html' } });
const absent = (): Response => reply(undefined);
const listed = (): Response => reply([question]);
const answer = { questionId: question.id, revision: question.revision, choiceId: 'a' };

/** A reply that takes some time on the faked clock. */
function later(ms: number, make: () => Response): Promise<Response> {
	return new Promise((resolve) => setTimeout(() => resolve(make()), ms));
}

interface Server {
	files: Map<DataFile, () => Response | Promise<Response>>;
	read: () => Response | Promise<Response>;
}

/** Public files and a question service, each answering as the test says at that moment. */
function startSession(
	mode: 'timer' | 'events' = 'timer',
	fileMs = 0,
	prepare?: (server: Server) => void
) {
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const server = {
		files: new Map<DataFile, () => Response | Promise<Response>>(),
		read: listed as () => Response | Promise<Response>,
		write: (): Promise<Response> => new Promise<Response>(() => {}),
		reads: 0,
		sent: undefined as AbortSignal | null | undefined
	};
	prepare?.(server);
	const app = new ConsoleApp({
		eventsUrl: mode === 'events' ? '/events' : undefined,
		refreshSeconds: '5',
		storage: safeStorage(() => null),
		fetchImpl: async (input, init) => {
			const url = String(input);
			if (url.startsWith('/api/v1/questions')) {
				if (init?.method !== 'POST') {
					server.reads++;
					return server.read();
				}
				server.sent = init.signal;
				return server.write();
			}
			const name = /(cards|graph|status)\.json/.exec(url)?.[1] as DataFile;
			const made = (await server.files.get(name)?.()) ?? (await base(input, init));
			return fileMs ? later(fileMs, () => made) : made;
		}
	});
	stop = app.start(new URLSearchParams());
	return { app, server };
}

/** Let the requests under way end. */
async function pass(ms = 100): Promise<void> {
	await vi.advanceTimersByTimeAsync(ms);
}

/** Deliver one server event and let its reads end. */
async function emit(name: DataFile): Promise<void> {
	events[0]!(name);
	await pass();
}

test.each([
	['status.json first', 5, 20],
	['the questions first', 20, 5]
])('one stale file sign-in signs no served operator out: %s', async (_n, fileMs, readMs) => {
	const { app, server } = startSession('events', fileMs);
	server.read = () => later(readMs, listed);
	await pass();
	const signOut = vi.spyOn(app.questions, 'requireSignin');
	server.files.set('cards', expired);
	await emit('cards');
	server.files.delete('cards');
	for (let event = 0; event < 3; event++) {
		await emit('status');
		expect(app.signinRequired).toBe(false);
		expect(app.questions.items).toHaveLength(1);
	}
	expect(signOut).not.toHaveBeenCalled();
});

test('a running answer survives a file sign-in that the service does not share', async () => {
	const { app, server } = startSession('events');
	await pass();
	void app.questions.submit(answer);
	await pass(10);
	server.files.set('cards', expired);
	await emit('cards');
	server.files.delete('cards');
	await emit('status');
	expect(server.sent?.aborted).toBe(false);
	expect(app.questions.writing(question.id)).toBe(true);
	expect(app.questions.rejected).toBe(false);
});

test.each([
	['a sign-in page', signinPage],
	['HTTP 403', forbidden]
])('graph.json with %s on every tick leaves a served operator signed in', async (_n, graph) => {
	const { app, server } = startSession();
	await pass(10);
	const signOut = vi.spyOn(app.questions, 'requireSignin');
	server.files.set('graph', graph);
	for (let tick = 0; tick < 4; tick++) {
		await pass(5_000);
		expect(app.signinRequired).toBe(false);
	}
	expect(signOut).not.toHaveBeenCalled();
	expect(app.questions.items).toHaveLength(1);
	expect(app.data.graph.error?.kind).toBe('signin');
});

test('a file sign-in counts when the service gives no good answer to it', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = unavailable;
	server.files.set('cards', expired);
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	expect(app.questions.items).toHaveLength(0);
	// One failed read signed the operator out; the next good files bring the rows back.
	server.files.delete('cards');
	server.read = listed;
	await emit('graph');
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test('after a new sign-in the rows return, though only cards events arrive', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.files.set('cards', expired);
	server.read = expired;
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	server.files.delete('cards');
	server.read = listed;
	await emit('cards');
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test.each([
	['left after it', 'covers', true, false],
	['left before it', 'does not cover', false, true]
])('a reply to an answer that %s %s a file sign-in', async (_left, _covers, after, out) => {
	const { app, server } = startSession('events');
	await pass();
	const reply = held();
	server.write = () => reply.promise;
	const send = () => void app.questions.submit(answer);
	if (!after) send();
	await pass(10);
	server.read = () => new Promise<Response>(() => {});
	server.files.set('cards', expired);
	await emit('cards');
	if (after) send();
	server.read = unavailable;
	reply.resolve(Response.json({ state: 'answered', choiceId: 'a', revision: question.revision }));
	await pass();
	expect(app.signinRequired).toBe(out);
});

test('a static install drops the sign-in banner after the next good read', async () => {
	const { app, server } = startSession();
	server.read = absent;
	await pass(10);
	server.files.set('cards', expired);
	await pass(5_000);
	expect(app.signinRequired).toBe(true);
	server.files.delete('cards');
	await pass(5_000);
	expect(app.signinRequired).toBe(false);
});

test('a static install judges only the files that an update read', async () => {
	const { app, server } = startSession('events');
	server.read = absent;
	await pass();
	server.files.set('cards', expired);
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	server.files.set('status', broken);
	await emit('status');
	expect(app.signinRequired).toBe(true);
	server.files.delete('status');
	await emit('status');
	expect(app.signinRequired).toBe(false);
	expect(app.data.cards.error?.kind).toBe('signin');
});

test('a static install stays signed out while a file keeps asking for a sign-in', async () => {
	const { app, server } = startSession();
	server.read = absent;
	server.files.set('graph', forbidden);
	for (let tick = 0; tick < 3; tick++) {
		await pass(5_000);
		expect(app.signinRequired).toBe(true);
	}
});

test('a file sign-in that arrives before the service turns out absent still shows', async () => {
	const { app, server } = startSession('events', 0, (server) => {
		server.files.set('cards', expired);
		server.read = () => later(50, absent);
	});
	await pass();
	expect(app.questions.absent).toBe(true);
	expect(app.signinRequired).toBe(true);
	// An absent service is not asked a second time.
	expect(server.reads).toBe(1);
});

test('a withdrawn service leaves the public files to decide, at its own pace', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = absent;
	await emit('status');
	expect(app.questions.error?.message).toContain('HTTP 404');
	const reads = server.reads;
	server.files.set('cards', expired);
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	server.files.delete('cards');
	await emit('cards');
	expect(app.signinRequired).toBe(false);
	// The line about the withdrawn service returns without another read.
	expect(app.questions.error?.message).toContain('HTTP 404');
	expect(server.reads).toBe(reads);
});

/** A file that never arrives, and one reply that the test releases by hand. */
const never = (): Promise<Response> => new Promise<Response>(() => {});
const held = () => Promise.withResolvers<Response>();

/** The page says sign-in and holds no private row. */
function expectSignedOut(app: ConsoleApp): void {
	expect(app.signinRequired).toBe(true);
	expect(app.questions.items).toHaveLength(0);
}

/** Out with one read under way since there were `reads`; its list lets the page in with the row. */
async function expectOneReadBack(
	app: ConsoleApp,
	server: Server & { reads: number },
	reads: number,
	ask: PromiseWithResolvers<Response>
): Promise<void> {
	expectSignedOut(app);
	expect(server.reads - reads).toBe(1);
	ask.resolve(listed());
	await pass();
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
}

/** The reads of the service from now on wait until the test releases them. */
function holdReads(server: Server): PromiseWithResolvers<Response> {
	const gate = held();
	server.read = () => gate.promise;
	return gate;
}

/** A signed-in page: cards.json says sign-in while one read, started by hand, is under way. */
async function fileSigninDuringRead() {
	const session = startSession('events');
	await pass();
	const early = holdReads(session.server);
	void session.app.questions.refresh();
	const signOut = vi.spyOn(session.app.questions, 'requireSignin');
	session.server.files.set('cards', expired);
	await emit('cards');
	return { ...session, early, signOut };
}

/** A signed-in page: cards.json says sign-in and the service has yet to reply to the ask. */
async function fileSigninAsked() {
	const session = startSession('events');
	await pass();
	const ask = holdReads(session.server);
	session.server.files.set('cards', expired);
	await emit('cards');
	return { ...session, ask };
}

/** A page that the service signed out, with one read under way since. */
async function signedOutDuringRead() {
	const session = startSession('events');
	await pass();
	session.server.read = expired;
	await emit('status');
	expectSignedOut(session.app);
	const early = holdReads(session.server);
	void session.app.questions.refresh();
	return { ...session, early };
}

test.each([
	['the file reply first', true],
	['the list reply first', false]
])('a session that ends between the two requests signs out: %s', async (_n, fileFirst) => {
	const { app, server } = startSession('events');
	await pass();
	const early = held();
	const file = held();
	let ended = false;
	// The service took this read before the session ended; it refuses every later request.
	server.read = () => (ended ? expired() : early.promise);
	server.files.set('status', () => file.promise);
	events[0]!('status');
	await pass(1);
	ended = true;
	const replies = [() => file.resolve(expired()), () => early.resolve(listed())];
	for (const reply of fileFirst ? replies : replies.reverse()) {
		reply();
		await pass();
	}
	expectSignedOut(app);
});

test('a read that began before a file said sign-in does not answer for it', async () => {
	const { app, server, early } = await fileSigninDuringRead();
	server.read = unavailable;
	early.resolve(listed());
	await pass();
	expectSignedOut(app);
});

test('a failed read that left before a file said sign-in signs nobody out', async () => {
	const { app, server, early, signOut } = await fileSigninDuringRead();
	server.read = listed;
	early.resolve(unavailable());
	await pass();
	// Not even for the time of the next read: a sign-out would abort a running answer.
	expect(signOut).not.toHaveBeenCalled();
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test('a read that began before a new sign-in does not keep the banner', async () => {
	const { app, server, early } = await signedOutDuringRead();
	server.read = listed;
	await emit('cards');
	early.resolve(expired());
	await pass();
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test('a file sign-in during a read that signs back in is still asked about', async () => {
	const { app, server, early } = await signedOutDuringRead();
	server.files.set('cards', expired);
	await emit('cards');
	server.read = expired;
	early.resolve(listed());
	await pass();
	expectSignedOut(app);
});

test('a file sign-in during the last read of a chain is asked about at once', async () => {
	const { app, server } = startSession('events');
	await pass();
	const last = holdReads(server);
	// One read only, as the follow-up after a run of change notices makes.
	void app.questions.refresh(Date.now, 1);
	server.files.set('cards', expired);
	await emit('cards');
	server.read = expired;
	last.resolve(listed());
	await pass();
	expectSignedOut(app);
});

test('files that keep saying sign-in do not starve the read that answers them', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = () => later(250, expired);
	server.files.set('cards', expired);
	// Each event arrives before the service has replied to the one before.
	for (let event = 0; event < 6; event++) await emit('cards');
	expectSignedOut(app);
});

test('a good list answers a file sign-in for good', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.files.set('cards', expired);
	await emit('cards');
	server.files.delete('cards');
	server.read = unavailable;
	await emit('status');
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test('a later good update leaves a file sign-in for the service to answer', async () => {
	const { app, ask } = await fileSigninAsked();
	await emit('graph');
	ask.resolve(unavailable());
	await pass();
	expectSignedOut(app);
});

test('a later good update leaves a file sign-in for the read that follows', async () => {
	const { app, server, early } = await fileSigninDuringRead();
	await emit('graph');
	server.read = unavailable;
	early.resolve(listed());
	await pass();
	expectSignedOut(app);
});

test('a file sign-in leaves the error line of a signed-out page alone', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = expired;
	await emit('status');
	const reads = server.reads;
	server.files.set('cards', expired);
	await emit('cards');
	// The page is signed out already: nothing to ask about.
	expect(server.reads).toBe(reads);
	server.files.delete('cards');
	server.read = unavailable;
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	expect(app.questions.error?.kind).toBe('unavailable');
});

test('the service is asked as soon as one file of an update says sign-in', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.files.set('cards', expired);
	server.files.set('graph', never);
	server.read = expired;
	void app.readFiles();
	await pass();
	expectSignedOut(app);
});

test('a static install drops a file sign-in older than a newer good read', async () => {
	const { app, server } = startSession('events', 0, (s) => (s.read = absent));
	await pass();
	const slow = held();
	server.files.set('cards', expired);
	server.files.set('graph', () => slow.promise);
	void app.readFiles();
	await pass();
	server.files.delete('cards');
	await emit('cards');
	expect(app.signinRequired).toBe(false);
	slow.resolve(broken());
	await pass();
	expect(app.signinRequired).toBe(false);
});

test('a static install keeps the banner when an older good update ends later', async () => {
	const { app, server } = startSession('events', 0, (s) => (s.read = absent));
	await pass();
	const slow = held();
	server.files.set('graph', () => slow.promise);
	void app.readFiles();
	await pass();
	server.files.set('cards', expired);
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	slow.resolve(broken());
	await pass();
	expect(app.signinRequired).toBe(true);
});

test('a service first seen by its sign-in answer is not taken for absent', async () => {
	const { app, server } = startSession('events', 0, (s) => (s.read = absent));
	await pass();
	server.read = expired;
	await app.questions.refresh();
	expect(app.questions.absent).toBe(false);
	await emit('cards');
	expect(app.signinRequired).toBe(true);
	expect(app.questions.authenticated).toBe(false);
	// Gone again: the files read last decide at once.
	server.read = absent;
	await app.questions.refresh();
	expect(app.signinRequired).toBe(false);
});

test('a service that turns out absent leaves the last good files to decide', async () => {
	const { app, server, ask } = await fileSigninAsked();
	server.files.delete('cards');
	await emit('cards');
	ask.resolve(absent());
	await pass();
	expect(app.signinRequired).toBe(false);
	// The service has answered for that sign-in; a later failure must not bring it back.
	server.read = unavailable;
	await app.questions.refresh();
	expect(app.signinRequired).toBe(false);
});

test('a service gone before any file spoke leaves the session as it was', async () => {
	const { app, server } = startSession('events', 0, (s) => {
		for (const name of DATA_FILES) s.files.set(name, broken);
		s.read = expired;
	});
	await pass();
	expect(app.questions.authenticated).toBe(false);
	server.read = absent;
	await app.questions.refresh();
	expect(app.questions.authenticated).toBe(false);
});

test.each([
	['withdrawn', listed],
	['absent from a static install', absent]
])('a list sent before a file sign-in does not sign a page back in: %s', async (_n, first) => {
	const { app, server } = startSession('events', 0, (s) => (s.read = first));
	await pass();
	server.read = absent;
	await emit('status');
	server.files.set('cards', expired);
	await emit('cards');
	expectSignedOut(app);
	const back = holdReads(server);
	void app.questions.refresh();
	// Signed in elsewhere when that list left, and the session ends again while it is under way.
	await emit('cards');
	const reads = server.reads;
	const ask = holdReads(server);
	back.resolve(listed());
	await pass();
	await expectOneReadBack(app, server, reads, ask);
});

test('a late 401 is asked about once more when good files arrived after its request left', async () => {
	const { app, server } = startSession('events');
	await pass();
	// The read leaves while the session is over; the operator signs in again elsewhere.
	const old = holdReads(server);
	void app.questions.poll();
	server.read = listed;
	await emit('graph');
	const reads = server.reads;
	old.resolve(expired());
	await pass();
	expect(server.reads - reads).toBe(1);
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

test('events faster than cards.json answers still report its sign-in', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = expired;
	server.files.set('cards', () => later(250, expired));
	// Each event replaces the read of the one before, which has not arrived yet.
	for (let event = 0; event < 6; event++) await emit('cards');
	expectSignedOut(app);
});

test('clearing the rows after a lost send does not lose the read a file sign-in calls for', async () => {
	const { app, server } = startSession('events');
	await pass();
	const post = held();
	server.write = () => post.promise;
	const failed = expect(app.questions.submit(answer)).rejects.toThrow();
	await pass(10);
	server.read = absent;
	await app.questions.refresh();
	server.read = unavailable;
	await app.questions.refresh();
	holdReads(server);
	server.files.set('cards', expired);
	await emit('cards');
	// The read-back of the lost answer fails too, and so does every read after it.
	server.read = unavailable;
	post.reject(new TypeError('lost'));
	await pass();
	await failed;
	expectSignedOut(app);
	expect(app.questions.rejected).toBe(true);
});

/** A signed-in page with a submitted answer whose reply the test releases by hand. */
async function answering() {
	const session = startSession('events');
	await pass();
	const reply = held();
	session.server.write = () => reply.promise;
	const sent = session.app.questions.submit(answer);
	await pass(10);
	return { ...session, reply, sent };
}

test('a late 401 to an answer is asked about once more when good files arrived since', async () => {
	const { app, reply, sent } = await answering();
	await emit('graph');
	reply.resolve(expired());
	await pass();
	await expect(sent).resolves.toEqual({ kind: 'unauthenticated' });
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
	expect(app.questions.rejected).toBe(true);
});

/** The reply that confirms the submitted answer. */
const confirmed = (): Response =>
	Response.json({ state: 'answered', choiceId: 'a', revision: question.revision });

test.each(['cards', 'graph'] as const)(
	'a later sign-in answer of %s.json does not reset what a running read owes',
	async (second) => {
		const { app, server, ask } = await fileSigninAsked();
		server.files.set(second, expired);
		await emit(second);
		server.read = never;
		ask.resolve(unavailable());
		await pass();
		expectSignedOut(app);
	}
);

test('file sign-ins that keep coming do not keep the rows past a failed read', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = () => later(3_000, unavailable);
	server.files.set('cards', expired);
	for (let event = 0; event < 2; event++) {
		await emit('cards');
		await pass(2_000);
	}
	expectSignedOut(app);
});

test('a late reply to an answer does not undo what a newer list settled', async () => {
	const { app, server, reply, sent } = await answering();
	server.files.set('cards', expired);
	await emit('cards');
	// The list has answered for that file; every read from now on fails.
	server.read = unavailable;
	reply.resolve(confirmed());
	await pass();
	await expect(sent).resolves.toMatchObject({ kind: 'confirmed' });
	await app.questions.refresh();
	expect(app.signinRequired).toBe(false);
	expect(app.questions.items).toHaveLength(1);
});

/** A held answer: how the reply to it gets lost. */
type Lose = (reply: PromiseWithResolvers<Response>, server: { sent: AbortSignal }) => void;

const LOSSES: [string, Lose][] = [
	['the connection drops', (reply) => reply.reject(new TypeError('lost'))],
	['it answers 503', (reply) => reply.resolve(unavailable())],
	[
		'it runs into its timeout',
		(reply, server) =>
			server.sent.addEventListener('abort', () => reply.reject(new DOMException('a', 'AbortError')))
	]
];

test.each(LOSSES)(
	'a refused read-back signs out though a list was read since the answer left: %s',
	async (_n, lose) => {
		const { app, server, reply, sent } = await answering();
		const ended = expect(sent).resolves.toEqual({ kind: 'unauthenticated' });
		// A change notice reads the list after the answer had left; then the session ends.
		await emit('status');
		const reads = server.reads;
		server.read = expired;
		lose(reply, { sent: server.sent! });
		await pass(16_000);
		await ended;
		expectSignedOut(app);
		// The read-back, and the one read that its refusal calls for.
		expect(server.reads - reads).toBe(2);
		expect(app.questions.rejected).toBe(true);
	}
);

test.each([
	['a change notice', (): Promise<void> => emit('status')],
	['the header Refresh', (app: ConsoleApp): Promise<void> => app.refresh()]
])('a refused answer signs out though %s listed since it left', async (_n, list) => {
	const { app, server, reply, sent } = await answering();
	await list(app);
	await pass();
	const reads = server.reads;
	server.read = expired;
	reply.resolve(expired());
	await pass();
	await expect(sent).resolves.toEqual({ kind: 'unauthenticated' });
	expectSignedOut(app);
	await pass(30 * 60_000);
	expect(server.reads - reads).toBe(1);
});

test('a refused answer signs out after a newer list, for one read', async () => {
	const { app, server, reply, sent } = await answering();
	await emit('status');
	const ask = holdReads(server);
	const reads = server.reads;
	reply.resolve(expired());
	await pass();
	await expect(sent).resolves.toEqual({ kind: 'unauthenticated' });
	await expectOneReadBack(app, server, reads, ask);
	expect(app.questions.rejected).toBe(true);
});

test('a refused read signs out after a newer reply, for one read', async () => {
	const { app, server } = startSession('events');
	await pass();
	const old = holdReads(server);
	void app.questions.refresh();
	const reply = held();
	server.write = () => reply.promise;
	const sent = app.questions.submit(answer);
	await pass(10);
	// The row holds another revision than the reply names, so the read goes on.
	app.questions.items = [{ ...question, revision: 'rev-2' }];
	reply.resolve(confirmed());
	await pass();
	await sent;
	const ask = holdReads(server);
	const reads = server.reads;
	old.resolve(expired());
	await pass();
	await expectOneReadBack(app, server, reads, ask);
});

test.each([
	['is refused too', expired],
	['fails', unavailable]
])(
	'after a refusal one read follows at once, and if that %s none until a notice',
	async (_n, then) => {
		const { app, server } = startSession('events');
		await pass();
		const reads = server.reads;
		let refused = false;
		server.read = () => {
			if (refused) return then();
			refused = true;
			return expired();
		};
		await app.questions.refresh();
		await pass(30 * 60_000);
		expect(server.reads - reads).toBe(2);
		expectSignedOut(app);
		// The next notice brings the next read, and only that one.
		await app.questions.poll();
		await pass(30 * 60_000);
		expect(server.reads - reads).toBe(3);
	}
);

/** A served page whose answer was lost, and its read-back with it. */
async function lostAnswer() {
	const session = startSession('events');
	await pass();
	session.server.write = () => Promise.reject(new TypeError('lost'));
	session.server.read = unavailable;
	await expect(session.app.questions.submit(answer)).rejects.toThrow();
	return session;
}

/** The retry of a lost answer is under way; the read before it is held. */
async function retrying() {
	const session = await lostAnswer();
	const retry = held();
	session.server.read = () => retry.promise;
	const sent = session.app.questions.submit(answer);
	await pass(10);
	return { ...session, retry, sent };
}

test('a refused read before a retry signs out though a list was read since it left', async () => {
	const { app, server, retry, sent } = await retrying();
	server.read = listed;
	await emit('status');
	server.read = expired;
	retry.resolve(expired());
	await pass();
	await expect(sent).resolves.toEqual({ kind: 'unauthenticated' });
	expectSignedOut(app);
});

/** The list of a native server once the answer to the question is recorded. */
function recorded(): Response {
	const { id, revision } = question;
	const receipt = { id: 'receipt', question_id: id, choice_id: 'a', revision };
	const row = {
		state: 'answered',
		currentRevision: revision,
		confirmedChoiceId: 'a',
		questionId: id,
		receiptId: receipt.id
	};
	return reply([{ ...question, state: 'answered', receipt, row }]);
}

test('the read-back of a lost answer speaks for the files as of when it left', async () => {
	const { app, server, reply, sent } = await answering();
	server.read = never;
	server.files.set('cards', expired);
	await emit('cards');
	// The read-back names the answer; every read after it fails.
	server.read = () => {
		server.read = unavailable;
		return recorded();
	};
	reply.reject(new TypeError('lost'));
	await pass();
	await expect(sent).resolves.toMatchObject({ kind: 'confirmed' });
	expect(app.signinRequired).toBe(false);
});

/** A page without a service: a static install, or one whose service was withdrawn. */
async function withoutService(withdrawn: boolean) {
	const session = startSession('events', 0, (s) => (s.read = withdrawn ? listed : absent));
	await pass();
	session.server.read = absent;
	if (withdrawn) await emit('status');
	return session;
}

const UNSERVED = [
	['a static install', false],
	['a withdrawn service', true]
] as const;

/** A held read of `cards.json`, and after it one of the same file that arrives well. */
async function replacedRead(server: Server): Promise<PromiseWithResolvers<Response>> {
	const old = held();
	server.files.set('cards', () => old.promise);
	await emit('cards');
	server.files.delete('cards');
	await emit('cards');
	return old;
}

/** A good answer of `cards.json`. */
const goodCards = (): Promise<Response> => stubFetch({ cards: {} })('./cards.json');

test.each(UNSERVED)(
	'a replaced read that answers after a newer good one shows no banner on %s',
	async (_n, withdrawn) => {
		const { app, server } = await withoutService(withdrawn);
		const old = await replacedRead(server);
		old.resolve(expired());
		await pass();
		expect(app.signinRequired).toBe(false);
	}
);

test.each(UNSERVED)(
	'a replaced read is judged by its own send while a third is under way on %s',
	async (_n, withdrawn) => {
		const { app, server } = await withoutService(withdrawn);
		const old = await replacedRead(server);
		server.files.set('cards', never);
		await emit('cards');
		old.resolve(expired());
		await pass();
		expect(app.signinRequired).toBe(false);
	}
);

test.each(UNSERVED)(
	'a newer good read lifts the banner of a replaced one on %s',
	async (_n, withdrawn) => {
		const { app, server } = await withoutService(withdrawn);
		const old = held();
		const newer = held();
		server.files.set('cards', () => old.promise);
		await emit('cards');
		server.files.set('cards', () => newer.promise);
		await emit('cards');
		old.resolve(expired());
		await pass();
		expect(app.signinRequired).toBe(true);
		newer.resolve(await goodCards());
		await pass();
		expect(app.signinRequired).toBe(false);
	}
);

test('a replaced read older than a good one of its file asks the service nothing', async () => {
	const { app, server } = startSession('events');
	await pass();
	const old = await replacedRead(server);
	const reads = server.reads;
	server.read = unavailable;
	old.resolve(expired());
	await pass();
	expect(server.reads).toBe(reads);
	expect(app.signinRequired).toBe(false);
});

test('a good read of one file leaves the sign-in answer of another to the service', async () => {
	const { app, server, ask } = await fileSigninAsked();
	await emit('graph');
	await emit('status');
	server.read = never;
	ask.resolve(unavailable());
	await pass();
	expectSignedOut(app);
});

test('the read before a retry speaks for the files as of when it left', async () => {
	const { app, server, retry, sent } = await retrying();
	server.read = never;
	server.files.set('cards', expired);
	await emit('cards');
	// The reply cuts the read that the file asked for; the one that follows fails.
	server.read = unavailable;
	const outcome = { state: 'answered', choiceId: 'a', revision: question.revision };
	retry.resolve(reply([{ ...question, outcome }]));
	await pass();
	await expect(sent).resolves.toMatchObject({ kind: 'confirmed' });
	expectSignedOut(app);
});

/** Three reads of `cards.json` under way: the first two are held, the third never arrives. */
async function threeReads(mode: 'static' | 'served') {
	const session = startSession('events', 0, (s) => (s.read = mode === 'static' ? absent : listed));
	await pass();
	const { server } = session;
	const first = held();
	const second = held();
	server.files.set('cards', () => first.promise);
	await emit('cards');
	server.files.set('cards', () => second.promise);
	await emit('cards');
	server.files.set('cards', never);
	await emit('cards');
	if (mode === 'served') server.read = unavailable;
	return { ...session, first, second };
}

test.each(['static', 'served'] as const)(
	'a good answer that was replaced too still outranks an older sign-in: %s',
	async (mode) => {
		const { app, first, second } = await threeReads(mode);
		second.resolve(await goodCards());
		await pass();
		first.resolve(expired());
		await pass();
		expect(app.signinRequired).toBe(false);
	}
);

test('a replaced good answer lifts the banner of an older sign-in', async () => {
	const { app, first, second } = await threeReads('static');
	first.resolve(expired());
	await pass();
	expect(app.signinRequired).toBe(true);
	second.resolve(await goodCards());
	await pass();
	expect(app.signinRequired).toBe(false);
});

test('the header Refresh starts the time of a read under way again', async () => {
	const { app, server } = startSession('events');
	await pass();
	server.read = () => later(12_000, unavailable);
	server.files.set('cards', expired);
	await emit('cards');
	for (let press = 0; press < 3; press++) {
		await pass(10_000);
		void app.refresh();
	}
	expect(app.signinRequired).toBe(false);
	await pass(12_100);
	expectSignedOut(app);
});

test('a failed read before a retry signs nobody out', async () => {
	const { app, server } = await lostAnswer();
	server.read = never;
	server.files.set('cards', expired);
	await emit('cards');
	server.read = unavailable;
	await expect(app.questions.submit(answer)).rejects.toThrow();
	expect(app.signinRequired).toBe(false);
});
