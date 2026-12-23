<!--
@component
Private operator questions (when /api/v1/questions is served) and open DECISION and ASK ids from
status.json, oldest first, with who sent them and when.
-->
<script lang="ts">
	import { tick } from 'svelte';
	import type { QuestionsStore } from '#lib/data/questions.svelte.ts';
	import { filterDecisions, filterQuestions, keyed } from '#lib/data/select.ts';
	import type { FileSlot } from '#lib/data/store.svelte.ts';
	import { formatUtc } from '#lib/data/time.ts';
	import type { ViewState } from '#lib/view/state.svelte.ts';
	import FileStatus from './FileStatus.svelte';
	import QuestionRow from './QuestionRow.svelte';
	import Skeleton from './Skeleton.svelte';

	interface Props {
		slot: FileSlot<'status'>;
		view: ViewState;
		questions?: QuestionsStore;
	}

	let { slot, view, questions }: Props = $props();
	const questionList = $derived(filterQuestions(questions?.items ?? [], view.filters.q));
	const list = $derived(
		filterDecisions(slot.data?.decisions ?? [], view.filters.q, questionList)
	);
	const emptyLine = $derived(describeEmpty(view.filters.q, questions?.items.length ?? 0));
	const uid = $props.id();

	let root: HTMLElement | undefined = $state();
	let noticeArea: HTMLElement | undefined = $state();
	let listHeading: HTMLElement | undefined = $state();

	/** Speak of matches only while a search is on. */
	function describeEmpty(query: string, questionCount: number): string {
		if (query.trim()) return 'No open decision matches.';
		return questionCount > 0 ? 'No other request is open.' : 'No open decision.';
	}

	/** A row or a box can leave with the control that holds the focus. The notices or the list take it over. */
	$effect.pre(() => {
		void [questionList, questions?.items, questions?.error, questions?.loaded];
		const active = document.activeElement;
		const home = root?.contains(active)
			? active?.closest('[data-question-id], .q-error')
			: null;
		if (home) void keepFocus(home);
	});

	/** Focus what stays, unless the control's surroundings stayed or the focus moved on. */
	async function keepFocus(home: Element): Promise<void> {
		await tick();
		if (home.isConnected || document.activeElement !== document.body) return;
		const target = questions?.notices.length ? noticeArea : (listHeading ?? noticeArea);
		target?.focus();
	}

	/** The pressed button leaves with its notice: the next notice takes over, else the list. */
	async function dismiss(event: MouseEvent, remove: () => void): Promise<void> {
		const buttons = () => Array.from(noticeArea?.querySelectorAll('button') ?? []);
		const at = buttons().indexOf(event.currentTarget as HTMLButtonElement);
		remove();
		await tick();
		(buttons()[at] ?? listHeading ?? noticeArea)?.focus();
	}
</script>

<div class="tab" bind:this={root}>
	<div
		class="notices"
		role="group"
		aria-label="Answer notices"
		tabindex="-1"
		bind:this={noticeArea}
	>
		{#if questions?.rejected}
			<div class="notice" role="alert">
				<p class="notice-body" id="{uid}-rejected">
					An answer could not be confirmed before sign-in was required. Check the current
					question before retrying.
				</p>
				<button
					type="button"
					class="dismiss"
					aria-describedby="{uid}-rejected"
					onclick={(e) => void dismiss(e, () => questions.dismissRejection())}
					>Dismiss</button
				>
			</div>
		{/if}
		{#each questions?.notices ?? [] as n, i (n.id)}
			<div class="notice" role="alert">
				<div class="notice-body" id="{uid}-n{i}">
					{#if n.text}<p class="about"><bdi>{n.text}</bdi></p>{/if}
					<p>{n.message}</p>
				</div>
				<button
					type="button"
					class="dismiss"
					aria-describedby="{uid}-n{i}"
					onclick={(e) => void dismiss(e, () => questions?.dismissNotice(n.id))}
					>Dismiss</button
				>
			</div>
		{/each}
	</div>
	{#if questions?.unconfirmed}
		<p class="waiting" role="status">
			Waiting for answer confirmation. Check the latest server state before retrying.
		</p>
	{/if}

	{#if questions?.error}
		<div class="q-error" role="alert" data-testid="questions-error">
			<div class="q-error-body">
				<p class="q-error-title">Could not update private questions</p>
				<p class="q-error-msg">{questions.error.message}</p>
				{#if questions.loaded}
					<p class="last">
						Showing the last loaded questions: received {formatUtc(
							questions.lastGoodAt
						)}.
					</p>
				{/if}
			</div>
			<button
				type="button"
				class="retry"
				aria-disabled={questions.loading ? 'true' : undefined}
				onclick={() => {
					if (!questions.loading) void questions.refresh();
				}}
			>
				{questions.loading ? 'Retrying…' : 'Retry'}
			</button>
		</div>
	{/if}

	{#if questions?.loaded}
		<section class="private" aria-labelledby="private-questions-h">
			<h2 id="private-questions-h" tabindex="-1" bind:this={listHeading}>
				Questions ({questionList.length} of {questions.items.length})
			</h2>
			{#if questions.items.length === 0}
				{#if !questions.unconfirmed && !questions.rejected}
					<p class="none">No private questions are waiting for an answer.</p>
				{/if}
			{:else if questionList.length === 0}
				<p class="none">No question matches.</p>
			{:else}
				<ul class="questions">
					{#each keyed(questionList, (x) => x.id) as { key, item: q } (key)}
						<!-- The status row of this ID is hidden, so the question is the jump target. -->
						<li id={`decision-${key}`}>
							<QuestionRow
								question={q}
								authenticated={questions.authenticated}
								outcome={questions.outcomeFor(q)}
								submit={(req) => questions.submit(req)}
								writing={questions.writing(q.id)}
								unconfirmed={questions.unconfirmedFor(q.id)}
								refusal={questions.refusalFor(q.id)}
							/>
						</li>
					{/each}
				</ul>
			{/if}
		</section>
	{/if}

	<FileStatus {slot} />

	{#if slot.pending}
		<Skeleton label="Loading decisions" />
	{:else if slot.data}
		{#if questions?.items.length}
			<h2>Other requests ({list.length})</h2>
		{:else}
			<p class="count">{list.length} of {slot.data.decisions.length} open, oldest first</p>
		{/if}
		<ol class="rows">
			{#each keyed(list, (x) => x.id) as { key, item: d } (key)}
				<li class="row" id={`decision-${key}`}>
					<span class={`kind kind-${d.kind}`}>{d.kind}</span>
					<code class="id">{d.id}</code>
					<span class="from"><span class="label">From</span> {d.from ?? 'unknown'}</span>
					<span class="at"
						><span class="label">Sent</span> {d.at ? formatUtc(d.at) : 'unknown'}</span
					>
				</li>
			{:else}
				<li class="none">{emptyLine}</li>
			{/each}
		</ol>
	{/if}
</div>

<style>
	/* Only a frame for the focus: the parts keep the layout of the page. */
	.tab {
		display: contents;
	}

	.private {
		margin-block-end: var(--space-4);
	}

	h2 {
		font-size: 1rem;
		margin: 0 0 var(--space-2);
	}

	.questions {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: var(--space-3);
	}

	.questions > li {
		min-width: 0;
	}

	.q-error,
	.notice {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		border: 1px solid var(--color-destructive);
		border-inline-start-width: 4px;
		border-radius: var(--radius-card);
		padding: var(--space-3) var(--space-4);
		margin-block-end: var(--space-3);
		background: var(--color-card);
	}

	.q-error-body {
		min-width: 0;
		flex: 1 1 16rem;
	}

	.q-error-title {
		margin: 0;
		font-weight: 600;
		color: var(--color-destructive);
	}

	.q-error-msg {
		margin: var(--space-1) 0;
		overflow-wrap: anywhere;
	}

	.notice-body {
		min-width: 0;
		flex: 1 1 16rem;
		margin: 0;
		overflow-wrap: anywhere;
	}

	.notice-body p {
		margin: var(--space-1) 0;
	}

	.about {
		display: -webkit-box;
		-webkit-box-orient: vertical;
		-webkit-line-clamp: 3;
		line-clamp: 3;
		overflow: hidden;
		font-weight: 600;
	}

	.waiting {
		margin: 0 0 var(--space-3);
		color: var(--color-muted-foreground);
		font-size: 0.875rem;
	}

	.retry,
	.dismiss {
		min-block-size: var(--concordia-target-min);
		padding: 0 var(--space-3);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-card);
		background: var(--color-card);
		color: var(--color-foreground);
		font: inherit;
		font-size: 0.875rem;
		cursor: pointer;
	}

	.retry[aria-disabled='true'] {
		color: var(--color-muted-foreground);
		cursor: progress;
	}

	.count,
	.none,
	.label,
	.last {
		color: var(--color-muted-foreground);
		font-size: 0.875rem;
	}

	.last {
		margin: 0;
	}

	.rows {
		list-style: none;
		margin: 0;
		padding: 0;
		display: grid;
		gap: var(--space-2);
	}

	.row {
		min-width: 0;
		overflow-wrap: anywhere;
		display: grid;
		grid-template-columns: auto 1fr;
		gap: var(--space-1) var(--space-3);
		align-items: baseline;
		padding: var(--space-3) var(--space-4);
		background: var(--color-card);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-card);
	}

	.from,
	.at {
		grid-column: 1 / -1;
	}

	@media (min-width: 48rem) {
		.row {
			grid-template-columns: 6rem minmax(0, 1fr) 14rem 14rem;
		}

		.from,
		.at {
			grid-column: auto;
		}
	}

	.id {
		overflow-wrap: anywhere;
	}

	.kind {
		font-size: 0.75rem;
		font-weight: 600;
		letter-spacing: 0.04em;
		color: var(--color-primary);
	}

	.kind-ASK {
		color: var(--color-warn);
	}
</style>
