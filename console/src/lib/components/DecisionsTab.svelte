<!--
@component
Private operator questions (when /api/v1/questions is served) and open DECISION and ASK ids from
status.json, oldest first, with who sent them and when.
-->
<script lang="ts">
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
</script>

{#if questions?.error}
	<div class="q-error" role="alert" data-testid="questions-error">
		<div class="q-error-body">
			<p class="q-error-title">Could not update private questions</p>
			<p class="q-error-msg">{questions.error.message}</p>
			{#if questions.loaded}
				<p class="last">
					Showing the last loaded questions: received {formatUtc(questions.lastGoodAt)}.
				</p>
			{/if}
		</div>
		<button
			type="button"
			class="retry"
			disabled={questions.loading}
			onclick={() => void questions.refresh()}
		>
			{questions.loading ? 'Retrying…' : 'Retry'}
		</button>
	</div>
{/if}

{#if questions?.loaded}
	<section class="private" aria-labelledby="private-questions-h">
		<h2 id="private-questions-h">
			Questions ({questionList.length} of {questions.items.length})
		</h2>
		{#if questions.items.length === 0}
			<p class="none">No private questions are waiting for an answer.</p>
		{:else if questionList.length === 0}
			<p class="none">No question matches.</p>
		{:else}
			<ul class="questions">
				{#each keyed(questionList, (x) => x.id) as { key, item: q } (key)}
					<li>
						<QuestionRow
							question={q}
							authenticated={questions.authenticated}
							outcome={questions.outcomeFor(q)}
							submit={(req, signal) => questions.submit(req, signal)}
							onOutcome={(outcome, fresh) =>
								questions.recordOutcome(q.id, q.revision, outcome, fresh)}
							onAuthRequired={() => questions.requireSignin()}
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
			<li class="none">No open decision matches.</li>
		{/each}
	</ol>
{/if}

<style>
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

	.q-error {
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

	.retry {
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

	.retry:disabled {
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
