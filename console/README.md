<!-- SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me> -->
<!-- SPDX-License-Identifier: EUPL-1.2 -->

# Console

The static console for Praetor (Latin for a magistrate, pronounced “PREE-tor”) reads `cards.json`, `graph.json` and `status.json` beside `index.html`. Development, tests and screenshots use only the synthetic files in `fixtures/`. Production deployment supplies its own three files; the build contains no fleet data.

When an authenticated backend serves same-origin `GET /api/v1/questions`, the Decisions tab also renders interactive operator questions and posts explicit replies to `POST /api/v1/questions/{id}/answer` (`{ questionId, revision, choiceId }`). On a static deployment where `/api/v1/questions` returns `404`, existing `status.json` decisions remain usable without an error alert. A `404` after a list has arrived counts as a withdrawn service instead: the private rows are dropped, an error line says so while the page is signed in and background reads slow to at most one in five minutes. While an answer is under way the rows stay until it ends without a reply, or until the next read. A search edited on the Decisions tab may quote a question, so it stays out of the address and of `localStorage` until the box is empty. Private question payloads and answers stay in memory only and are never written to public JSON fixtures, static files, `localStorage`, URL queries, Service Workers or console logs.

Signed in or out is decided in one place, `session()` in `src/lib/data/session.ts`, which carries the table of every case. The question store (`src/lib/data/questions.svelte.ts`) numbers every request as it leaves and every sign-in answer, of a file or of the service, as it arrives, keeps what still counts and obeys the function.

Two rules always hold. A sign-in answer of `cards.json`, `graph.json` or `status.json` counts only while no newer read of the same file has been good, however many reads of that file are under way. A list, or the reply to a submitted answer, covers the file sign-in answers that had arrived when its request left.

While the service is there, it decides:

- A sign-in answer of the service signs the page out as it arrives, whatever was asked: the list, an answer, the read-back of a lost reply or the read before a retry. The page then reads the list once at once. If that read fails or is refused, the next one waits for a change notice or timer tick, a Retry or the header Refresh, or an update that brings a file after that read had left. If it gets a `404`, the files decide: the service counts as withdrawn when the page has had a list from it before, and as a static install, which is not read again on its own, when it never has.
- The page is back in only on a list or a reply whose request left after the newest of those sign-in answers had arrived, and after every counting file sign-in answer had arrived. A sign-in answer that arrives late, after a newer good list, therefore signs a working operator out until that one read is back. A late `401` on one question also cuts the answers under way on others: whether the server applied them is unknown, and a notice says so.
- A read of the list that left after a file's sign-in answer had arrived signs the page out when it fails, with anything but a `404`, while that answer counts and nothing covers it. One `503` or timeout there signs out an operator whose session is fine. The read before a retry and the read-back of a lost reply do not count here: their failure signs nobody out.

The rest follows from that:

- A file's sign-in answer that nothing covers makes a signed-in page read the list at once, or right after a read that is under way. The private rows stay until a read that left after the answer ends: at most the read under way and one more, each cut off after 15 seconds. The header Refresh and a reply to an answer can cut the read under way, and the read that follows starts its 15 seconds again. The Retry of the error line does not: it does nothing while a read is under way.
- A list or a reply that left before a file's sign-in answer arrived makes the page read once more, and a page that is signed out stays so until then.
- A signed-out page reads again when an update that brought a file ends after the last read of the list, or the refused request, had left, unless a counting file sign-in answer arrived after that update left.

Without the service, on a static deployment or after a withdrawal, the files decide: a counting sign-in answer shows the banner at once. The banner goes when every counting sign-in answer has either been ended by a newer good read of its file or arrived before an update left that brought a file. A withdrawn service whose read fails with anything but a `404` is there again, and the rules above apply.

On the Decisions tab a change of the data does not leave the keyboard behind (`src/lib/view/keep-focus.ts`). When an update removes, moves or disables the focused element, the focus goes to the first of these that can take it: the element itself, the jump target of the same name, the status line of its row, the Dismiss button now in its place, the notice area (only when it lists an ended answer, which the sign-in rejection notice alone is not, and the element was not one of its buttons), the list heading and, last, the notice area again. Focus that you moved or dropped yourself stays where it is.

Use Node.js 24 or newer and pnpm 10.28.0. From `console/`:

```bash
pnpm install --frozen-lockfile
pnpm dev
```

Build and preview the static output with synthetic data:

```bash
pnpm build
pnpm fixtures:copy
pnpm preview
```

`fixtures:copy` explicitly copies the three JSON fixtures into `build/`. Preview serves the built files without a fixture middleware, so missing copies surface as loading errors. Rebuild before production deployment to remove fixture copies.

Run the quality gates:

```bash
pnpm lint
pnpm check
pnpm test
pnpm build
pnpm fixtures:copy
pnpm budget
pnpm exec playwright install --with-deps chromium
pnpm test:a11y
pnpm test:a11y:planted
```

`pnpm test` includes the planted bundle overrun: Vite builds an entry importing a large synthetic module, then the test requires the budget CLI to exit 1. To run that proof alone:

```bash
pnpm test scripts/bundle-budget.test.ts
```

The bundle gate counts executable inline scripts, script sources, modulepreloads and their static module imports from `build/index.html`, deduplicating URLs. Literal imports in the inline bootstrap also count. It compresses each resource separately with gzip level 9 and fails above 153600 bytes. Missing modules, external JavaScript and missing entry modules fail closed.

The Chromium accessibility suite scans all six tabs at 390×844 and 1440×900 in light and dark themes with axe's WCAG 2.0/2.1 A/AA and 2.2 AA tags, including contrast. It also checks keyboard order, arrow navigation, a 3 px focus outline, the command palette and zero motion under the reduced-motion preference. Automated axe checks cover machine-testable criteria; manual assistive-technology review remains necessary for a full accessibility assessment.

Every tab scan saves a fixture screenshot to `screenshots/<tab>-<theme>-<phone|desktop>.png`. The 24 PNGs are review artifacts covered by the root `REUSE.toml`; full axe results are attached to `test-results/a11y-results.json`. Tests start a fresh preview server and copy fixtures automatically. The planted suite uses a separate Vite HTML build (`tests/planted/` → `build-planted/`) at `/__a11y-planted/`; no planted route enters `build/`. Its wrapper succeeds only when the real zero-violation assertion fails with both `image-alt` and `color-contrast` findings. Browser crashes, server failures and an unexpectedly passing page fail the proof.

Playwright uses its pinned Chromium revision by default. To use a preinstalled Chromium explicitly, set `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` to its executable path when running either accessibility command. The suite prints the executed browser version. Set `CONSOLE_TEST_PORT` to a dedicated loopback port if the defaults (4173 for pages, 4174 for the planted build) are occupied. An occupied port always fails; tests never reuse an existing server.

The palette uses the component library's command registry and combobox. Concordia (Latin for harmony, pronounced “kon-KOR-dee-ah”), from Aegis-OS (“EE-jis”, a protective shield), supplies the colour, type, spacing and 3 px focus tokens in `src/concordia-tokens.css`; `src/app.css` maps those tokens to the component library and supplies dark-theme overrides. The copied file records the upstream path, commit and EUPL-1.2 notice; `docs/credits.yaml` records its source.
