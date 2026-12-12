<script lang="ts">
	import {
		confirmAction,
		listActions,
		listRecentRequests,
		queuePreview,
		refreshPreview,
		registerPasskey
	} from '#lib/data/action-requests.ts';
	import type { RunnerSession } from '#lib/view/runner-session.svelte.ts';

	let { session }: { session: RunnerSession } = $props();
</script>

<section aria-labelledby="runner-actions-heading">
	<h2 id="runner-actions-heading">Runner actions</h2>
	<button
		type="button"
		disabled={session.busy}
		onclick={() =>
			session.run(async () => {
				session.actions = await listActions();
			})}
		>{session.actions === undefined
			? 'Show available actions'
			: 'Refresh available actions'}</button
	>
	<button
		type="button"
		disabled={session.busy}
		onclick={() =>
			session.run(async () => {
				session.recent = await listRecentRequests();
			})}>{session.recent ? 'Refresh recent requests' : 'Show recent requests'}</button
	>
	{#if session.recent}<ul aria-label="Recent runner requests">
			{#each session.recent as entry (entry.id)}<li>
					{entry.action} on {entry.runner} · {entry.phase} · {entry.state}
					{entry.status} <code>{entry.id}</code>
				</li>{:else}<li>No requests yet.</li>{/each}
		</ul>{/if}
	{#if session.actions}
		{#each session.actions as action ([action.runner, action.action].join('/'))}
			<p>
				{action.runner} · {action.title}
				<button
					type="button"
					disabled={session.busy}
					onclick={() =>
						session.run(async () => {
							session.current = await queuePreview(action);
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
				disabled={session.busy}
				onclick={() =>
					session.run(async () => {
						session.fingerprint = await registerPasskey();
					})}>Register a passkey for this console</button
			>
			{#if session.fingerprint}<p role="status">
					Registered passkey <code>{session.fingerprint}</code>. The runner must trust
					this fingerprint before it can apply actions.
				</p>{/if}
		</details>
	{/if}
	{#if session.current}
		<p role="status">
			{session.current.title} on {session.current.runner} · {session.current.phase} · {session
				.current.state}{session.current.status ? ` · ${session.current.status}` : ''}
		</p>
		<p>Request <code>{session.current.id}</code></p>
		{#if session.current.output}<pre>{session.current.output}</pre>{/if}
		<button
			type="button"
			disabled={session.busy}
			onclick={() =>
				session.run(async () => {
					if (session.current) session.current = await refreshPreview(session.current);
				})}>Refresh request</button
		>
		{#if session.current.canApply || session.current.state === 'awaiting-confirm'}
			<button
				type="button"
				disabled={session.busy}
				onclick={() =>
					session.run(async () => {
						if (session.current) session.current = await confirmAction(session.current);
					})}>Apply {session.current.title} with passkey</button
			>
		{/if}
	{/if}
	{#if session.problem}<p role="alert">{session.problem}</p>{/if}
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
