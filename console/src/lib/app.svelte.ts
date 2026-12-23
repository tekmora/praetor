// Wiring for the page: data, view state, live updates, theme and scroll keeping.
import { tick } from 'svelte';
import { QuestionsStore } from './data/questions.svelte.ts';
import type { Question, QuestionsClientOptions } from './data/questions.ts';
import {
	filterCards,
	filterDecisions,
	filterFrontier,
	filterQuestions,
	filterQuickWins,
	filterSessions
} from './data/select.ts';
import { ConsoleData } from './data/store.svelte.ts';
import type { DataFile } from './data/types.ts';
import { intervalFromSeconds, startLive, type LiveMode, type LiveState } from './data/live.ts';
import { browserStorage, type SafeStorage } from './view/storage.ts';
import { ViewState, type Filters, type Tab } from './view/state.svelte.ts';

export interface AppOptions extends QuestionsClientOptions {
	storage?: SafeStorage;
	writeUrl?: (query: string) => void;
	eventsUrl?: string;
	refreshSeconds?: string;
}

const SCROLL_SAVE_MS = 250;

function graphCount(data: ConsoleData, f: Filters): number {
	const graph = data.graph.data;
	const wins = filterQuickWins(graph?.quick_wins ?? [], { ...f, gRepo: '' });
	const items = filterFrontier(graph?.frontier ?? [], { ...f, gClass: '', gGoal: '', gStatus: '' });
	return wins.length + items.length;
}

/** Count only rows that would appear in each tab for the current search. */
function searchCounts(
	data: ConsoleData,
	questions: readonly Question[],
	f: Filters
): Partial<Record<Tab, number>> {
	const status = data.status.data;
	const visibleQuestions = filterQuestions(questions, f.q);
	return {
		now: filterCards(data.cards.data?.cards ?? [], { ...f, cardState: '', cardWhere: '' }).length,
		decisions:
			filterDecisions(status?.decisions ?? [], f.q, visibleQuestions).length +
			visibleQuestions.length,
		fleet: filterSessions(status?.sessions ?? [], f.q).length,
		graph: graphCount(data, f)
	};
}

export class ConsoleApp {
	readonly data: ConsoleData;
	readonly questions: QuestionsStore;
	readonly view: ViewState;
	readonly storage: SafeStorage;
	live = $state<{ mode: LiveMode; state: LiveState } | undefined>(undefined);
	#options: AppOptions;
	#scrollTimer: ReturnType<typeof setTimeout> | undefined;

	/** Share the transport settings between static data and private questions. */
	constructor(options: AppOptions = {}) {
		this.#options = options;
		this.data = new ConsoleData({ fetchImpl: options.fetchImpl, timeoutMs: options.timeoutMs });
		this.questions = new QuestionsStore({
			fetchImpl: options.fetchImpl,
			timeoutMs: options.timeoutMs,
			isOnline: options.isOnline
		});
		this.storage = options.storage ?? browserStorage();
		this.view = new ViewState({ storage: this.storage, writeUrl: options.writeUrl });
	}

	/** Surface an expired session even when cached files remain readable. */
	get signinRequired(): boolean {
		return this.data.signinRequired || this.questions.signinRequired;
	}

	/** Counts per tab of what the search box matches; empty while there is no query. */
	get counts(): Partial<Record<Tab, number>> {
		const f = this.view.filters;
		return f.q.trim() ? searchCounts(this.data, this.questions.items, f) : {};
	}

	/** Refresh both sources together when the operator requests an update. */
	async refresh(): Promise<void> {
		await Promise.all([this.readFiles(), this.questions.refresh()]);
	}

	/** Read public files. A sign-out that one of them shows takes the private questions along. */
	async readFiles(names?: readonly DataFile[]): Promise<void> {
		await this.data.refresh(names);
		if (this.data.signinRequired && this.questions.authenticated) this.questions.requireSignin();
	}

	start(params: URLSearchParams): () => void {
		this.view.restore(params);
		const first = this.readFiles();
		void first.then(() => this.restoreScroll());
		void this.questions.refresh();
		const stopLive = startLive({
			/** Read private questions with status updates; the store paces and queues those reads. */
			refresh: (names) => {
				void this.readFiles(names);
				if (names.includes('status')) void this.questions.poll();
			},
			eventsUrl: this.#options.eventsUrl,
			intervalMs: intervalFromSeconds(this.#options.refreshSeconds),
			onState: (mode, state) => (this.live = { mode, state })
		});
		return () => {
			clearTimeout(this.#scrollTimer);
			stopLive();
			this.questions.abort();
		};
	}

	async selectTab(tab: Tab): Promise<void> {
		if (tab === this.view.tab) return;
		this.view.setScroll(this.view.tab, window.scrollY);
		this.view.setTab(tab);
		await this.restoreScroll();
	}

	async restoreScroll(): Promise<void> {
		await tick();
		window.scrollTo({ top: this.view.scroll[this.view.tab] ?? 0, behavior: 'instant' });
	}

	onScroll(): void {
		clearTimeout(this.#scrollTimer);
		this.#scrollTimer = setTimeout(
			() => this.view.setScroll(this.view.tab, window.scrollY),
			SCROLL_SAVE_MS
		);
	}

	/** Switch tab, make the item visible (clearing filters that hide it), scroll and focus. */
	async reveal(tab: Tab, elementId: string, cardId?: string): Promise<void> {
		await this.selectTab(tab);
		if (!document.getElementById(elementId)) this.view.clearFilters();
		if (cardId) this.view.toggleExpanded(cardId, true);
		await tick();
		const el = document.getElementById(elementId);
		if (!el) return;
		el.setAttribute('tabindex', '-1');
		el.scrollIntoView({ block: 'center' });
		el.focus({ preventScroll: true });
	}
}
