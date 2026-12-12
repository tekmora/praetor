// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import type { Preview, RecentRequest, RunnerAction } from '#lib/data/action-requests.ts';

/** Keep the active request and its pending browser operation for the lifetime of one console page. */
export class RunnerSession {
	actions = $state<RunnerAction[] | undefined>(undefined);
	current = $state<Preview | undefined>(undefined);
	busy = $state(false);
	problem = $state('');
	fingerprint = $state('');
	recent = $state<RecentRequest[] | undefined>(undefined);
	/** Allow one action at a time and surface its service or browser error in the panel. */
	async run(operation: () => Promise<void>) {
		if (this.busy) return;
		this.busy = true;
		this.problem = '';
		try {
			await operation();
		} catch (error) {
			this.problem =
				error instanceof Error ? error.message : 'The runner service could not be reached.';
		} finally {
			this.busy = false;
		}
	}
}
