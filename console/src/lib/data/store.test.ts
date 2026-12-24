import { expect, test } from 'vitest';
import { fixture, stubFetch } from '../../test/fixtures.ts';
import { ConsoleData, FileSlot } from './store.svelte.ts';

test('a slot is pending until its first answer, then holds the data', async () => {
	const slot = new FileSlot('cards');
	expect(slot.pending).toBe(true);
	await slot.refresh({ fetchImpl: stubFetch({ cards: {} }) }, () => 1000);
	expect(slot.pending).toBe(false);
	expect(slot.data?.cards.length).toBe(fixture('cards').cards.length);
	expect(slot.lastGoodAt).toBe(1000);
	expect(slot.error).toBeUndefined();
});

test('a failed refresh keeps the last good data and its time beside the error', async () => {
	const fetchImpl = stubFetch({ graph: (n) => (n === 1 ? {} : { status: 500 }) });
	const slot = new FileSlot('graph');
	await slot.refresh({ fetchImpl }, () => 1000);
	const good = slot.data;
	await slot.refresh({ fetchImpl }, () => 2000);
	expect(slot.data).toBe(good);
	expect(slot.lastGoodAt).toBe(1000);
	expect(slot.error?.kind).toBe('http');
});

test('a good answer after an error clears it', async () => {
	const fetchImpl = stubFetch({ status: (n) => (n === 1 ? { raw: 'nope' } : {}) });
	const slot = new FileSlot('status');
	await slot.refresh({ fetchImpl });
	expect(slot.error?.kind).toBe('parse');
	expect(slot.pending).toBe(false);
	await slot.refresh({ fetchImpl });
	expect(slot.error).toBeUndefined();
	expect(slot.data).toBeDefined();
});

test('an older, slower answer never overwrites a newer one', async () => {
	const older = { ...fixture('cards'), generated_at: '2026-01-01T00:00:00Z' };
	let release: () => void = () => {};
	const gate = new Promise<void>((r) => (release = r));
	const fast = stubFetch({ cards: {} });
	const slow = (async (...args: Parameters<typeof fetch>) => {
		await gate;
		return stubFetch({ cards: { body: older } })(...args);
	}) as typeof fetch;
	const slot = new FileSlot('cards');
	const first = slot.refresh({ fetchImpl: slow });
	await slot.refresh({ fetchImpl: fast });
	release();
	await first;
	expect(slot.data?.generated_at).toBe(fixture('cards').generated_at);
});

test('one bad file leaves the other files untouched', async () => {
	const data = new ConsoleData({
		fetchImpl: stubFetch({ cards: {}, graph: { status: 404 }, status: {} })
	});
	const results = await data.refresh();
	expect(data.cards.error).toBeUndefined();
	expect(data.status.error).toBeUndefined();
	expect(data.graph.error?.kind).toBe('http');
	expect(results.map((r) => (r.ok ? 'ok' : r.error.kind))).toEqual(['ok', 'http', 'ok']);
});

/** A read of `cards.json` that is held back, and a newer one of it that arrives well. */
async function replacedRead() {
	const gate = Promise.withResolvers<Response>();
	let reads = 0;
	const fast = stubFetch({ cards: {} });
	const data = new ConsoleData({
		fetchImpl: async (input, init) => (reads++ === 0 ? gate.promise : fast(input, init))
	});
	const first = data.refresh(['cards']);
	expect(await data.refresh(['cards'])).toHaveLength(1);
	return { data, gate, first };
}

test.each([
	['a sign-in answer', 401, ['signin']],
	['another failure', 500, []]
])('a read that a newer one replaced applies nothing and reports %s', async (_n, status, said) => {
	const { data, gate, first } = await replacedRead();
	gate.resolve(new Response('', { status }));
	expect((await first).map((r) => (r.ok ? 'ok' : r.error.kind))).toEqual(said);
	expect(data.cards.error).toBeUndefined();
});

test('a read that a newer one replaced reports the file it got and applies nothing', async () => {
	const older = { ...fixture('cards'), generated_at: '2026-01-01T00:00:00Z' };
	const { data, gate, first } = await replacedRead();
	gate.resolve(Response.json(older));
	expect((await first).map((r) => [r.ok, r.read])).toEqual([[true, 1]]);
	expect(data.cards.data?.generated_at).toBe(fixture('cards').generated_at);
});

test.each(['cards', 'graph', 'status'] as const)(
	'a sign-in answer for %s is reported by the read that got it',
	async (name) => {
		const data = new ConsoleData({
			fetchImpl: stubFetch({
				cards: {},
				graph: {},
				status: {},
				[name]: (n: number) => (n === 1 ? { type: 'opaqueredirect' } : {})
			})
		});
		const signins = async () =>
			(await data.refresh()).filter((r) => !r.ok && r.error.kind === 'signin');
		expect(await signins()).toHaveLength(1);
		expect(await signins()).toHaveLength(0);
	}
);
