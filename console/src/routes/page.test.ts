import { cleanup, fireEvent, render, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { stubFetch } from '../test/fixtures.ts';
import Page from './+page.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const initialUrl = location.href;

beforeEach(() => {
	window.history.replaceState({}, '', '/console?tab=graph#frontier-N1');
	vi.stubGlobal('matchMedia', () => ({
		matches: false,
		addEventListener: vi.fn(),
		removeEventListener: vi.fn()
	}));
	vi.stubGlobal('scrollTo', vi.fn());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	window.history.replaceState({}, '', initialUrl);
});

test.each([2, 3])('the page shows one sign-in note when %s files redirect', async (count) => {
	vi.stubGlobal(
		'fetch',
		stubFetch({
			cards: { type: 'opaqueredirect' },
			graph: { type: 'opaqueredirect' },
			status: count === 3 ? { type: 'opaqueredirect' } : {}
		})
	);
	const { getByRole, getAllByRole } = render(Page);
	const note = await waitFor(() => getByRole('alert', { name: 'Sign-in required' }));
	expect(note.textContent).toMatch(/Signed out:\s*sign in again/);
	const links = getAllByRole('link', { name: 'sign in again' });
	expect(links).toHaveLength(1);
	expect(links[0]?.getAttribute('href')).toBe(location.href.split('#')[0]);
	expect(links[0]?.hasAttribute('data-sveltekit-reload')).toBe(true);
	const header = getByRole('banner');
	expect(within(header).getByRole('alert', { name: 'Sign-in required' })).toBe(note);
	expect(note.compareDocumentPosition(getByRole('navigation', { name: 'Sections' })) & 4).toBe(4);
});

test('the page shows no sign-in note when all files load', async () => {
	vi.stubGlobal('fetch', stubFetch({ cards: {}, graph: {}, status: {} }));
	const { findByText, queryByRole } = render(Page);
	await findByText(/^Generated /);
	expect(queryByRole('alert', { name: 'Sign-in required' })).toBeNull();
});

test('a 401 from /api/v1/questions surfaces the single sign-in note even when static files load', async () => {
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	vi.stubGlobal('fetch', (async (input: RequestInfo | URL, init?: RequestInit) => {
		if (String(input) === '/api/v1/questions') return new Response('', { status: 401 });
		return base(input, init);
	}) as typeof fetch);
	const { getByRole, getAllByRole } = render(Page);
	await waitFor(() => expect(getByRole('alert', { name: 'Sign-in required' })).toBeTruthy());
	expect(getAllByRole('link', { name: 'sign in again' })).toHaveLength(1);
});

/** Serve the public files and let the test hold the question reads. */
function heldQuestions() {
	const base = stubFetch({ cards: {}, graph: {}, status: {} });
	const gates: PromiseWithResolvers<Response>[] = [];
	vi.stubGlobal('fetch', (async (input: RequestInfo | URL, init?: RequestInit) => {
		if (String(input) !== '/api/v1/questions') return base(input, init);
		const gate = Promise.withResolvers<Response>();
		gates.push(gate);
		return gate.promise;
	}) as typeof fetch);
	const answer = (n: number) => gates[n]?.resolve(new Response('', { status: 404 }));
	return { gates, answer };
}

test('a background read leaves the Refresh button alone', async () => {
	const { gates } = heldQuestions();
	const { getByRole } = render(Page);
	await waitFor(() => expect(gates).toHaveLength(1));
	const button = getByRole('button', { name: 'Refresh' }) as HTMLButtonElement;
	expect(button.disabled).toBe(false);
	expect(button.hasAttribute('aria-disabled')).toBe(false);
});

test('one manual refresh runs at a time and the button keeps the keyboard', async () => {
	const { gates, answer } = heldQuestions();
	const { getByRole, findByText } = render(Page);
	await findByText(/^Generated /);
	answer(0);
	const button = getByRole('button', { name: 'Refresh' }) as HTMLButtonElement;
	button.focus();
	await fireEvent.click(button);
	await fireEvent.click(button);
	expect(gates).toHaveLength(2);
	expect(button.disabled).toBe(false);
	expect(button.getAttribute('aria-disabled')).toBe('true');
	expect(document.activeElement).toBe(button);
	answer(1);
	await waitFor(() => expect(button.hasAttribute('aria-disabled')).toBe(false));
});
