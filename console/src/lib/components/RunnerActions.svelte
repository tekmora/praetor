<script lang="ts">
	import {
		confirmAction,
		listActions,
		listRecentRequests,
		type RecentRequest,
		queuePreview,
		refreshPreview,
		registerPasskey,
		type Preview,
		type RunnerAction
	} from '#lib/data/action-requests.ts';
	let actions = $state<RunnerAction[] | undefined>(undefined);
	let current = $state<Preview | undefined>(undefined);
	let busy = $state(false);
	let problem = $state('');
	let fingerprint = $state('');
	let recent = $state<RecentRequest[] | undefined>(undefined);
	/** Allow one action at a time and surface its service or browser error in the panel. */
	async function run(operation: () => Promise<void>) {
		if (busy) return;
		busy = true;
		problem = '';
		try {
			await operation();
		} catch (error) {
			problem =
				error instanceof Error ? error.message : 'The runner service could not be reached.';
		} finally {
			busy = false;
		}
	}
</script>

<section aria-labelledby="runner-actions-heading">
	<h2 id="runner-actions-heading">Runner actions</h2>
	<button
		type="button"
		disabled={busy}
		onclick={() =>
			run(async () => {
				actions = await listActions();
			})}
		>{actions === undefined ? 'Show available actions' : 'Refresh available actions'}</button
	>
	<button
		type="button"
		disabled={busy}
		onclick={() =>
			run(async () => {
				recent = await listRecentRequests();
			})}>{recent ? 'Refresh recent requests' : 'Show recent requests'}</button
	>
	{#if recent}<ul aria-label="Recent runner requests">
			{#each recent as entry (entry.id)}<li>
					{entry.action} on {entry.runner} · {entry.phase} · {entry.state}
					{entry.status} <code>{entry.id}</code>
				</li>{:else}<li>No requests yet.</li>{/each}
		</ul>{/if}
	{#if actions}
		{#each actions as action ([action.runner, action.action].join('/'))}
			<p>
				{action.runner} · {action.title}
				<button
					type="button"
					disabled={busy}
					onclick={() =>
						run(async () => {
							current = await queuePreview(action);
						})}>Preview {action.title}</button
				>
			</p>
		{:else}
			<p>No accepted runner offers an action that can be previewed without inputs.</p>
		{/each}
		<details>
			<summary>Operator passkey</summary>
			<button
				type="button"
				disabled={busy}
				onclick={() =>
					run(async () => {
						fingerprint = await registerPasskey();
					})}>Register a passkey for this console</button
			>
			{#if fingerprint}<p role="status">
					Registered passkey <code>{fingerprint}</code>. The runner must trust this
					fingerprint before it can apply actions.
				</p>{/if}
		</details>
	{/if}
	{#if current}
		<p role="status">
			{current.title} on {current.runner} · {current.phase} · {current.state}{current.status
				? ` · ${current.status}`
				: ''}
		</p>
		<p>Request <code>{current.id}</code></p>
		{#if current.output}<pre>{current.output}</pre>{/if}
		<button
			type="button"
			disabled={busy}
			onclick={() =>
				run(async () => {
					if (current) current = await refreshPreview(current);
				})}>Refresh request</button
		>
		{#if current.canApply || current.state === 'awaiting-confirm'}
			<button
				type="button"
				disabled={busy}
				onclick={() =>
					run(async () => {
						if (current) current = await confirmAction(current);
					})}>Apply {current.title} with passkey</button
			>
		{/if}
	{/if}
	{#if problem}<p role="alert">{problem}</p>{/if}
</section>

<style>
	section {
		margin-block: var(--space-4);
	}
	h2 {
		font-size: 1rem;
	}
	button {
		min-height: 44px;
	}
	pre {
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
</style>
