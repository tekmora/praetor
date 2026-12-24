// Reactive holder for the three data files. Stale-while-revalidate: a refresh that fails keeps
// the last good data and records the error beside it, so a tab shows both.
import { loadFile, type LoadError, type LoadOptions, type LoadResult } from './load.ts';
import { DATA_FILES, type DataFile, type FileShapes } from './types.ts';

/** What one read of one file got. `read` numbers the reads of that file in the order they left. */
export type FileAnswer<K extends DataFile = DataFile> = LoadResult<K> & { file: K; read: number };

export class FileSlot<K extends DataFile> {
	readonly name: K;
	data = $state<FileShapes[K] | undefined>(undefined);
	error = $state<LoadError | undefined>(undefined);
	/** When the last good copy arrived (client clock). */
	lastGoodAt = $state<number | undefined>(undefined);
	loading = $state(false);
	#sequence = 0;

	constructor(name: K) {
		this.name = name;
	}

	/** True before the first load has finished either way: show a skeleton. */
	get pending(): boolean {
		return this.data === undefined && this.error === undefined;
	}

	/**
	 * Resolves to what this read applied. A read that a newer one replaced applies nothing, but the
	 * file or the sign-in answer it got was still given, so that is resolved too, under its number.
	 */
	async refresh(
		opts: LoadOptions,
		now: () => number = Date.now
	): Promise<FileAnswer<K> | undefined> {
		const read = ++this.#sequence;
		this.loading = true;
		const result = await loadFile(this.name, opts);
		const answer = { ...result, file: this.name, read };
		// A slower, older request must not overwrite a newer answer.
		if (read !== this.#sequence) {
			return result.ok || result.error.kind === 'signin' ? answer : undefined;
		}
		this.loading = false;
		if (result.ok) {
			this.data = result.data;
			this.error = undefined;
			this.lastGoodAt = now();
		} else {
			this.error = result.error;
		}
		return answer;
	}
}

export class ConsoleData {
	readonly cards = new FileSlot('cards');
	readonly graph = new FileSlot('graph');
	readonly status = new FileSlot('status');
	readonly options: LoadOptions;

	constructor(options: LoadOptions = {}) {
		this.options = options;
	}

	slot(name: DataFile): FileSlot<DataFile> {
		return this[name] as FileSlot<DataFile>;
	}

	/** What the reads of this call said. A slot may still hold an older file's error. */
	async refresh(names: readonly DataFile[] = DATA_FILES): Promise<FileAnswer[]> {
		const reads = names.map((name) => this.slot(name).refresh(this.options));
		return (await Promise.all(reads)).filter((result) => result !== undefined);
	}
}
