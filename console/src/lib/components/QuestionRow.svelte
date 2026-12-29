<!--
@component
Single private operator question row with explicit radio selection, recommendation rationale,
accessible polite live status, and authoritative server-confirmed settlement.
-->
<script lang="ts" module>
	import type {
		Choice as ChoiceShape,
		Outcome as OutcomeShape,
		Question as QuestionShape,
		SubmitRequest as SubmitRequestShape,
		SubmitResult as SubmitResultShape
	} from '#lib/data/questions.ts';

	export type Choice = ChoiceShape;
	export type Question = QuestionShape;
	export type SubmitRequest = SubmitRequestShape;
	export type Outcome = OutcomeShape;
	export type SubmitResult = SubmitResultShape & { viewFailed?: boolean };

	export type Props = {
		question: Question;
		/** Injected, already-credentialed. Throw/reject for transport or server failure. */
		submit: (request: SubmitRequest, signal?: AbortSignal) => Promise<SubmitResult>;
		/** False disables all controls; submit is never invoked. */
		authenticated: boolean;
		/** Server-confirmed status supplied by the parent (e.g. after reconnect/refetch). */
		outcome?: Outcome | null;
		writing: boolean;
		/** The store holds a write of this row that got no definitive reply. */
		unconfirmed?: boolean;
		/** Why the server did not take the last answer. */
		refusal?: string | undefined;
	};
</script>

<script lang="ts">
	import { tick, untrack } from 'svelte';

	let {
		question,
		submit,
		authenticated,
		outcome: serverOutcome = null,
		writing,
		unconfirmed = false,
		refusal = undefined
	}: Props = $props();

	const uid = $props.id();

	let root: HTMLElement | undefined = $state();
	let statusEl: HTMLElement | undefined = $state();
	let selectedId = $state<string | null>(null);
	let sending = $state(false);
	const pending = $derived(sending || writing);
	type SettledResult = Extract<SubmitResult, { kind: 'confirmed' | 'conflict' }>;

	let authLost = $state(false);
	let message = $state('');
	let notice = $state('');
	let localOutcome = $state<Outcome | null>(null);
	let lastKey: string | undefined;
	let mounted = true;

	const outcome = $derived(serverOutcome ?? localOutcome);
	const selected = $derived(
		selectedId !== null && question.choices.some((c) => c.id === selectedId) ? selectedId : null
	);
	const shown = $derived(outcome?.state === 'answered' ? outcome.choiceId : selected);
	const locked = $derived(pending || outcome !== null || !authenticated || authLost);
	const cannotSubmit = $derived(
		!authenticated || authLost || outcome !== null || selected === null
	);
	const progress = $derived(computeProgress(message, pending, unconfirmed));
	const lead = $derived([refusal, notice].filter(Boolean).join(' '));
	const statusText = $derived(computeStatus(lead, outcome, progress, authenticated, question));
	const buttonLabel = $derived(computeButtonLabel(pending, unconfirmed || authLost));

	/** Use the choice label only when it belongs to the displayed question. */
	function describeOutcome(q: Question, o: Outcome): string {
		if (o.state === 'answered') {
			const c = q.choices.find((x) => x.id === o.choiceId);
			return c ? `Answer recorded: ${c.label}.` : 'Answer recorded.';
		}
		if (o.state === 'closed') return 'This question is no longer open.';
		return 'This question changed. Load the latest version before answering.';
	}

	/** What to say about the answer while the server has named no outcome. */
	function computeProgress(current: string, isPending: boolean, isUnconfirmed: boolean): string {
		if (current) return current;
		if (isPending) return 'Submitting your answer…';
		return isUnconfirmed
			? 'Could not confirm your answer. Retry checks the server before sending again.'
			: '';
	}

	/**
	 * The status line: what comes first, then the outcome or, while there is none, the progress or
	 * the way to sign in. A confirmed outcome hides both.
	 */
	function computeStatus(
		first: string,
		currentOutcome: Outcome | null,
		currentProgress: string,
		isAuth: boolean,
		q: Question
	): string {
		const rest = currentOutcome
			? describeOutcome(q, currentOutcome)
			: currentProgress || (isAuth ? '' : 'Sign in to answer this question.');
		return [first, rest].filter(Boolean).join(' ');
	}

	/** Distinguish a retry from the first attempt and an in-flight submission. */
	function computeButtonLabel(isPending: boolean, again: boolean): string {
		if (isPending) return 'Submitting…';
		return again ? 'Retry' : 'Submit answer';
	}

	/** Associate each option with its available explanatory text. */
	function choiceDescribedBy(base: string, c: Choice): string | undefined {
		const ids = [c.recommended ? `${base}-r` : '', c.description ? `${base}-d` : ''].filter(
			Boolean
		);
		return ids.length > 0 ? ids.join(' ') : undefined;
	}

	/** Check focus before replacing controls so other rows keep focus. */
	function rowHasFocus(el: HTMLElement | undefined): boolean {
		if (!el) return false;
		return el.contains(document.activeElement);
	}

	/** Only confirmed and conflicting responses carry a definitive outcome. */
	function isSettledResult(result: SubmitResult): result is SettledResult {
		return Boolean(result) && (result.kind === 'confirmed' || result.kind === 'conflict');
	}

	// A new question id/revision invalidates local state (choices may differ).
	$effect(() => {
		const key = JSON.stringify([question.id, question.revision]);
		untrack(() => {
			if (lastKey !== undefined && key !== lastKey) {
				localOutcome = null;
				notice = '';
				authLost = false;
				selectedId = null;
				message = 'This question was updated. Review the options and choose again.';
			}
			lastKey = key;
		});
	});

	// Re-authentication clears the auth block; the selection was preserved.
	$effect(() => {
		if (authenticated) {
			untrack(() => {
				if (authLost) {
					authLost = false;
					message = '';
				}
			});
		}
	});

	// Only the application owns the lifetime of a submission.
	$effect(() => {
		mounted = true;
		return () => {
			mounted = false;
		};
	});

	// Selecting an option (including the recommended one) never submits.
	// Enter inside the radio group must not trigger implicit form submission.
	function blockImplicitSubmit(e: KeyboardEvent): void {
		if (e.key === 'Enter') e.preventDefault();
	}

	/**
	 * Read the reply out by moving to it, if the keyboard is still in the row. The tab keeps the
	 * focus when the reply takes the pressed button away.
	 */
	async function focusStatus(): Promise<void> {
		await tick();
		if (mounted && rowHasFocus(root)) statusEl?.focus();
	}

	/** What the row says when its question was replaced before the reply arrived. */
	function describeReplaced(refused: boolean): string {
		return refused
			? 'This question was updated. Review the options and choose again.'
			: 'The question changed while submitting. Review the latest version.';
	}

	/**
	 * Show a settled answer only on the mounted revision that sent it; otherwise say that the row
	 * holds another question or revision by now.
	 */
	async function applyOutcome(
		result: SettledResult,
		sent: SubmitRequest,
		hadFocus: boolean
	): Promise<void> {
		if (!mounted) return;
		if (question.id === sent.questionId && question.revision === sent.revision) {
			notice = result.viewFailed ? 'Reload to refresh this view.' : '';
			localOutcome = result.viewFailed ? result.outcome : null;
			message = '';
		} else {
			message = describeReplaced(refusal !== undefined);
		}
		if (hadFocus) await focusStatus();
	}

	/** Separate recoverable submission errors from definitive outcomes. */
	async function settle(
		result: SubmitResult,
		sent: SubmitRequest,
		hadFocus: boolean
	): Promise<void> {
		if (!mounted) return;
		if (result.kind === 'unauthenticated') {
			authLost = true;
			message = 'Your session has ended. Sign in again to answer.';
			return;
		}
		if (!isSettledResult(result)) {
			throw new Error('unrecognized submit result');
		}
		await applyOutcome(result, sent, hadFocus);
	}

	/** Capture the selected revision before yielding to the network. */
	async function onsubmit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const choiceId = selected;
		if (cannotSubmit || pending || !choiceId) return;

		const sent: SubmitRequest = {
			questionId: question.id,
			revision: question.revision,
			choiceId
		};
		// Read before the send: the reply can remove the button that holds the focus.
		const hadFocus = rowHasFocus(root);
		sending = true;
		authLost = false;
		message = '';
		try {
			// When the reply is lost the store keeps the attempt, and the row gets it back as `unconfirmed`.
			const result = await submit(sent).catch(() => undefined);
			if (result) await settle(result, sent, hadFocus);
		} finally {
			if (mounted) sending = false;
		}
	}
</script>

<article
	class="q framed"
	data-question-id={question.id}
	bind:this={root}
	aria-labelledby="{uid}-q"
	aria-busy={pending}
>
	<form {onsubmit} novalidate>
		<fieldset
			disabled={locked}
			aria-describedby={question.rationale ? `${uid}-why` : undefined}
		>
			<legend id="{uid}-q"><bdi>{question.text}</bdi></legend>
			{#if question.rationale}
				<p class="why" id="{uid}-why">{question.rationale}</p>
			{/if}

			{#if question.choices.length === 0}
				<p class="none">No options are available for this question.</p>
			{/if}

			{#each question.choices as c, i (c.id)}
				{const base = $derived(`${uid}-c${i}`)}
				<label class="choice">
					<input
						type="radio"
						name="{uid}-choice"
						value={c.id}
						checked={shown === c.id}
						onchange={() => (selectedId = c.id)}
						onkeydown={blockImplicitSubmit}
						aria-labelledby="{base}-l"
						aria-describedby={choiceDescribedBy(base, c)}
					/>
					<span class="body">
						<span class="name" id="{base}-l"><bdi>{c.label}</bdi></span>
						{#if c.recommended}<span class="badge" id="{base}-r">Recommended</span>{/if}
						{#if c.description}<span class="desc" id="{base}-d">
								{c.description}
							</span>{/if}
					</span>
				</label>
			{/each}
		</fieldset>

		{#if outcome === null}
			<p class="hint" id="{uid}-hint">
				Select one option, then press the button. Nothing is sent until you do.
			</p>
			<button
				type="submit"
				disabled={cannotSubmit}
				aria-disabled={pending ? 'true' : undefined}
				aria-describedby="{uid}-hint"
			>
				{buttonLabel}
			</button>
		{/if}
	</form>

	<div
		class="status"
		role="status"
		aria-live="polite"
		aria-atomic="true"
		tabindex="-1"
		bind:this={statusEl}
	>
		{statusText}
	</div>
</article>

<style>
	.q {
		max-inline-size: 48rem;
	}

	fieldset {
		border: 0;
		margin: 0;
		padding: 0;
		min-inline-size: 0;
	}

	legend,
	.why,
	.desc,
	.name,
	.status {
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}

	legend {
		padding: 0;
		font-weight: 600;
		font-size: 1rem;
		margin-block-end: var(--space-2);
	}

	.why {
		margin: 0 0 var(--space-3);
		color: var(--color-muted-foreground);
	}

	.none {
		margin: 0 0 var(--space-2);
		color: var(--color-muted-foreground);
		font-size: 0.875rem;
	}

	.choice {
		min-width: 0;
		display: grid;
		grid-template-columns: 1.5rem minmax(0, 1fr);
		gap: var(--space-3);
		align-items: start;
		min-block-size: var(--concordia-target-min);
		padding: var(--space-3);
		margin-block-end: var(--space-2);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-card);
		cursor: pointer;
	}

	.choice:has(input:checked) {
		border-color: var(--color-primary);
		box-shadow: inset 0 0 0 1px var(--color-primary);
	}

	.choice:has(input:focus-visible) {
		outline: var(--focus-ring-width) solid var(--color-ring);
		outline-offset: var(--concordia-focus-ring-offset);
	}

	fieldset:disabled .choice {
		cursor: default;
	}

	input[type='radio'] {
		inline-size: 1.25rem;
		block-size: 1.25rem;
		margin: 0.125rem 0 0;
	}

	.body {
		min-width: 0;
	}

	.badge {
		display: inline-block;
		margin-inline-start: var(--space-2);
		padding: 0 var(--space-2);
		border: 1px solid currentColor;
		border-radius: 999px;
		font-size: 0.75rem;
		line-height: 1.25rem;
		color: var(--color-primary);
	}

	.desc {
		display: block;
		margin-block-start: var(--space-1);
		font-size: 0.9375rem;
		color: var(--color-muted-foreground);
	}

	.hint {
		font-size: 0.875rem;
		color: var(--color-muted-foreground);
		margin: var(--space-2) 0;
	}

	button {
		min-block-size: var(--concordia-target-min);
		inline-size: 100%;
		padding: var(--space-2) var(--space-4);
		border: 1px solid transparent;
		border-radius: var(--radius-card);
		background: var(--color-primary);
		color: var(--color-primary-foreground);
		font: inherit;
		font-weight: 500;
		cursor: pointer;
	}

	button:disabled {
		background: var(--color-muted);
		color: var(--color-muted-foreground);
		border-color: var(--color-border);
		cursor: not-allowed;
	}

	button[aria-disabled='true'] {
		cursor: progress;
	}

	.status {
		margin-block-start: var(--space-3);
		min-block-size: 1.5rem;
		font-size: 0.9375rem;
		color: var(--color-muted-foreground);
	}

	@media (min-width: 40rem) {
		button {
			inline-size: auto;
		}
	}
</style>
