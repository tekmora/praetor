// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
// One keyboard rule for a framed part of the page: when a change of the page takes the focused
// element away (removed, moved or disabled), the focus goes to the first successor that takes it.
// Focus that the operator moved elsewhere, or dropped, stays where it is.
import type { Attachment } from 'svelte/attachments';

export type Successors = readonly (Element | null | undefined)[];

/** Still on the page and not disabled. */
function usable(element: Element): element is HTMLElement {
	return element.isConnected && !element.matches(':disabled');
}

/** True when a change took the element out of the tree, even to put it back elsewhere. */
function displaced(changes: readonly MutationRecord[], element: Element): boolean {
	return changes.some((c) => Array.from(c.removedNodes).some((n) => n.contains(element)));
}

/** Give the focus to the first candidate that takes it. Following a moved element never scrolls. */
function focusFirst(candidates: Successors, lost: Element): void {
	for (const candidate of candidates) {
		if (!candidate || !usable(candidate)) continue;
		candidate.focus({ preventScroll: candidate === lost });
		if (document.activeElement === candidate) return;
	}
}

/**
 * `place` notes where a focused element sits while it is there; `successors` names what may take
 * over from it, best first.
 */
export function keepFocus<P>(
	place: (element: HTMLElement) => P,
	successors: (element: HTMLElement, at: P) => Successors
): Attachment<HTMLElement> {
	return (frame) => {
		let held: { element: HTMLElement; at: P } | undefined;
		const hold = (element: HTMLElement) => (held = { element, at: place(element) });
		const onFocus = (event: FocusEvent) => hold(event.target as HTMLElement);
		/**
		 * A blur that leaves the element usable is the operator's. Some browsers announce one for a
		 * move as well, so judge after the change has been repaired.
		 */
		const onBlur = (event: FocusEvent) => {
			const left = event.target as HTMLElement;
			setTimeout(() => {
				if (held?.element !== left || document.activeElement === left) return;
				if (usable(left)) held = undefined;
			});
		};
		const observer = new MutationObserver((changes) => {
			if (!held) return;
			const { element, at } = held;
			if (usable(element) && !displaced(changes, element)) hold(element);
			else if ([element, document.body].includes(document.activeElement as HTMLElement))
				focusFirst(successors(element, at), element);
			else held = undefined;
		});
		observer.observe(frame, { childList: true, subtree: true, attributeFilter: ['disabled'] });
		frame.addEventListener('focusin', onFocus);
		frame.addEventListener('focusout', onBlur);
		return () => {
			observer.disconnect();
			frame.removeEventListener('focusin', onFocus);
			frame.removeEventListener('focusout', onBlur);
		};
	};
}
