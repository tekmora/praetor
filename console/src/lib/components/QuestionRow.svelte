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
	export type SubmitResult = SubmitResultShape;

	export type Props = {
		question: Question;
		/** Injected, already-credentialed. Throw/reject for transport or server failure. */
		submit: (request: SubmitRequest, signal?: AbortSignal) => Promise<SubmitResult>;
		/** False disables all controls; submit is never invoked. */
		authenticated: boolean;
		/** Server-confirmed status supplied by the parent (e.g. after reconnect/refetch). */
		outcome?: Outcome | null;
		/** Called when an authoritative result belongs to the displayed question revision. */
		onOutcome?: (outcome: Outcome, fresh?: Question) => void;
		/** Called when submit reports the session is gone. Parent should set authenticated=false and re-auth. */
		onAuthRequired?: () => void;
	};
</script>

<script lang="ts">
	import { tick, untrack } from 'svelte';

	let {
		question,
		submit,
		authenticated,
		outcome: serverOutcome = null,
		onOutcome,
		onAuthRequired
	}: Props = $props();

	const uid = $props.id();

	let root: HTMLElement | undefined = $state();
	let statusEl: HTMLElement | undefined = $state();
	let selectedId = $state<string | null>(null);
	let pending = $state(false);
	type Phase = 'idle' | 'failed' | 'auth';
	type SettledResult = Extract<SubmitResult, { kind: 'confirmed' | 'conflict' }>;

	let phase = $state<Phase>('idle');
	let message = $state('');
	let notice = $state('');
	let localOutcome = $state<Outcome | null>(null);
	let lastKey: string | undefined;
	let mounted = true;
	let activeController: AbortController | undefined;

	const outcome = $derived(serverOutcome ?? localOutcome);
	const selected = $derived(
		selectedId !== null && question.choices.some((c) => c.id === selectedId) ? selectedId : null
	);
	const shown = $derived(outcome?.state === 'answered' ? outcome.choiceId : selected);
	const locked = $derived(pending || outcome !== null || !authenticated || phase === 'auth');
	const cannotSubmit = $derived(
		!authenticated || phase === 'auth' || outcome !== null || selected === null
	);
	const statusText = $derived(computeStatus(outcome, notice, message, authenticated, question));
	const buttonLabel = $derived(computeButtonLabel(pending, phase));

	/** Use the choice label only when it belongs to the displayed question. */
	function describeOutcome(q: Question, o: Outcome): string {
		if (o.state === 'answered') {
			const c = q.choices.find((x) => x.id === o.choiceId);
			return c ? `Answer recorded: ${c.label}.` : 'Answer recorded.';
		}
		if (o.state === 'closed') return 'This question is no longer open.';
		return 'This question changed. Load the latest version before answering.';
	}

	/** Prefer a confirmed result over transient progress or sign-in messages. */
	function computeStatus(
		currentOutcome: Outcome | null,
		currentNotice: string,
		currentMessage: string,
		isAuth: boolean,
		q: Question
	): string {
		if (currentOutcome) {
			return [currentNotice, describeOutcome(q, currentOutcome)].filter(Boolean).join(' ');
		}
		if (currentMessage) return currentMessage;
		return isAuth ? '' : 'Sign in to answer this question.';
	}

	/** Distinguish a retry from the first attempt and an in-flight submission. */
	function computeButtonLabel(isPending: boolean, currentPhase: Phase): string {
		if (isPending) return 'Submitting…';
		return currentPhase === 'idle' ? 'Submit answer' : 'Retry';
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
		return el.contains(document.activeElement) || document.activeElement === document.body;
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
				phase = 'idle';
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
				if (phase === 'auth') {
					phase = 'idle';
					message = '';
				}
			});
		}
	});

	// Abort any in-flight submission cleanly on unmount.
	$effect(() => {
		mounted = true;
		return () => {
			mounted = false;
			activeController?.abort();
		};
	});

	/** Clear feedback from the previous choice when the selection changes. */
	function select(id: string): void {
		selectedId = id;
		if (phase === 'failed') {
			phase = 'idle';
			message = '';
		}
	}

	// Selecting an option (including the recommended one) never submits.
	// Enter inside the radio group must not trigger implicit form submission.
	function blockImplicitSubmit(e: KeyboardEvent): void {
		if (e.key === 'Enter') e.preventDefault();
	}

	/** Preserve the server result if a parent view cannot refresh. */
	function notify(fn: (() => void) | undefined): string {
		try {
			fn?.();
			return '';
		} catch {
			return ' Reload to refresh this view.';
		}
	}

	/** Apply a result only to the mounted revision that sent the answer. */
	async function applyOutcome(result: SettledResult, sent: SubmitRequest): Promise<void> {
		const current = question.id === sent.questionId && question.revision === sent.revision;
		if (!mounted) return;
		if (!current) {
			message = 'The question changed while submitting. Review the latest version.';
			return;
		}
		const syncNotice = notify(() =>
			onOutcome?.(result.outcome, result.kind === 'conflict' ? result.question : undefined)
		);
		const hadFocus = rowHasFocus(root);
		notice =
			result.kind === 'conflict'
				? 'Your answer was not applied because the server state changed.'
				: '';
		notice = (notice + syncNotice).trim();
		localOutcome = result.outcome;
		message = '';
		if (hadFocus) {
			await tick();
			if (mounted) statusEl?.focus();
		}
	}

	/** Separate recoverable submission errors from definitive outcomes. */
	async function settle(result: SubmitResult, sent: SubmitRequest): Promise<void> {
		if (!mounted) return;
		if (result.kind === 'unauthenticated') {
			phase = 'auth';
			message = 'Your session has ended. Sign in again, then retry. Your selection is kept.';
			message += notify(onAuthRequired);
			return;
		}
		if (!isSettledResult(result)) {
			throw new Error('unrecognized submit result');
		}
		await applyOutcome(result, sent);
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
		const controller = new AbortController();
		activeController = controller;
		pending = true;
		phase = 'idle';
		message = 'Submitting your answer…';
		try {
			const result = await submit(sent, controller.signal);
			await settle(result, sent);
		} catch {
			if (mounted && question.id === sent.questionId && question.revision === sent.revision) {
				phase = 'failed';
				message = 'Could not confirm your answer. Your selection is kept. You can retry.';
			}
		} finally {
			if (activeController === controller) activeController = undefined;
			if (mounted) pending = false;
		}
	}
</script>

<article
	class="q"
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
			<legend id="{uid}-q">{question.text}</legend>
			{#if question.rationale}
				<p class="why" id="{uid}-why">{question.rationale}</p>
			{/if}

			{#if question.choices.length === 0}
				<p class="none">No options are available for this question.</p>
			{/if}

			{#each question.choices as c, i (c.id)}
				{@const base = `${uid}-c${i}`}
				<label class="choice">
					<input
						type="radio"
						name="{uid}-choice"
						value={c.id}
						checked={shown === c.id}
						onchange={() => select(c.id)}
						onkeydown={blockImplicitSubmit}
						aria-labelledby="{base}-l"
						aria-describedby={choiceDescribedBy(base, c)}
					/>
					<span class="body">
						<span class="name" id="{base}-l">{c.label}</span>
						{#if c.recommended}<span class="badge" id="{base}-r">Recommended</span>{/if}
						{#if c.description}<span class="desc" id="{base}-d">{c.description}</span
							>{/if}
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
		min-width: 0;
		max-inline-size: 48rem;
		padding: var(--space-3) var(--space-4);
		background: var(--color-card);
		color: var(--color-card-foreground);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-card);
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
