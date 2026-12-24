// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// What the model check puts in place of the host: a clock with its timers, AbortController and a
// way to let one event run to its end. For the calls the app makes they behave as the real ones do,
// at a fraction of the cost, which counts over millions of replayed events.

/** A date far from zero, as a real clock is: the store counts its pauses from zero. */
const START = 1_800_000_000_000;

interface Timer {
	at: number;
	run: () => void;
}

const timers = new Map<number, Timer>();
let now = START;
let made = 0;

/** Set a timer and return its number, as setTimeout does. */
function setTimer(run: () => void, delay = 0): number {
	timers.set(++made, { at: now + delay, run });
	return made;
}

/** Take a timer out; an unknown number or none changes nothing, as with clearTimeout. */
function clearTimer(id: number | undefined): void {
	if (id !== undefined) timers.delete(id);
}

/** The timer that runs next: the earliest one, among equals the one that was set first. */
function nextTimer(until: number): [number, Timer] | undefined {
	let next: [number, Timer] | undefined;
	for (const entry of timers) {
		if (entry[1].at <= until && (!next || entry[1].at < next[1].at)) next = entry;
	}
	return next;
}

export const clock = {
	/** No timer is set and the time is the start again. */
	reset(): void {
		timers.clear();
		now = START;
	},
	/** How many timers are set. */
	count(): number {
		return timers.size;
	},
	/** Let this much time pass and run what falls due, also what that sets within the time. */
	advance(ms: number): void {
		const until = now + ms;
		for (let due = nextTimer(until); due; due = nextTimer(until)) {
			const [id, timer] = due;
			timers.delete(id);
			now = Math.max(now, timer.at);
			timer.run();
		}
		now = until;
	}
};

/** Why an aborted request failed; one object for all, so that no stack is taken each time. */
export const ABORTED = new DOMException('aborted', 'AbortError');

class Signal {
	aborted = false;
	reason: unknown;
	#listeners: (() => void)[] = [];

	/** Add a listener; it hears only an abort that comes after this call. */
	addEventListener(_type: 'abort', listener: () => void): void {
		this.#listeners.push(listener);
	}

	/** Take a listener out, each time it was added. */
	removeEventListener(_type: 'abort', listener: () => void): void {
		this.#listeners = this.#listeners.filter((other) => other !== listener);
	}

	/** Throw the reason of the abort if there was one. */
	throwIfAborted(): void {
		if (this.aborted) throw this.reason;
	}

	/** Each listener hears the abort once, in the order in which they came. */
	abort(reason: unknown): void {
		if (this.aborted) return;
		this.aborted = true;
		this.reason = reason;
		const listeners = this.#listeners;
		this.#listeners = [];
		for (const listener of listeners) listener();
	}
}

class Controller {
	readonly signal = new Signal();

	/** Abort the signal, with `ABORTED` when no reason is given. */
	abort(reason: unknown = ABORTED): void {
		this.signal.abort(reason);
	}
}

/** Put the clock and the controller in place; the returned call takes them out again. */
export function installHost(): () => void {
	const real = {
		setTimeout: globalThis.setTimeout,
		clearTimeout: globalThis.clearTimeout,
		AbortController: globalThis.AbortController,
		now: Date.now
	};
	Object.assign(globalThis, {
		setTimeout: setTimer,
		clearTimeout: clearTimer,
		AbortController: Controller
	});
	Date.now = () => now;
	return () => {
		const { now: realNow, ...globals } = real;
		Object.assign(globalThis, globals);
		Date.now = realNow;
	};
}

/**
 * Run every microtask that is waiting, and those they bring. A tick asked for from a microtask
 * comes only once the microtask queue is empty, so this holds however long a chain is.
 */
export async function settled(): Promise<void> {
	await null;
	await new Promise<void>((done) => process.nextTick(done));
}
