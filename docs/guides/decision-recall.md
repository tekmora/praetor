# Decision recall

`praetorctl decisions` exports this repository's architectural decision records
as a pinned AsDecided corpus and serves that corpus over MCP stdio. The exporter
reads Markdown records from `docs/adr`, skips `README.md` and
`0000-template.md`, and writes each record as `adr-<stem>.md`. Output goes below
`.standards/cache/decisions/` unless `--out DIR` names another directory. The
managed `.gitignore` block keeps this generated cache out of Git.

| Folder below the output directory | Written by | Content |
| :--- | :--- | :--- |
| `decisions/adr/` | `export`, adoption | The records of the last export |
| `.served/<digest>/decisions/adr/` | `serve` | One folder for each set of records |

```bash
praetorctl decisions export --path .
praetorctl decisions pin-check
```

Conversion changes the supported option headings to `Alternatives Considered`; a
status line that starts with `Proposed`, `Accepted`, `Superseded` or
`Deprecated` and has extra text becomes a bare status plus a `Status Note`. The
remaining Markdown is copied unchanged.

`pin-check` requires `decided-mcp` on `PATH` and checks version 0.31.2 against
the SHA-256 recorded in `internal/decisions/decisions.go`. The pin comes from
the [AsDecided v0.31.2 release](https://github.com/asdecided/core/releases/tag/v0.31.2);
the release checksum list was checked on 2026-10-16. A missing or mismatched
binary exits 1 and names the expected pin and release.
The supplied binary checksum is for Linux x86-64. Other operating systems and
architectures fail closed until their release binary hashes are independently
verified and added to the pin table.

## Serving

```bash
praetorctl decisions serve --path .
```

`serve` verifies the executable first, so a missing binary writes nothing. It
then publishes the records to `.served/<digest>/`, where the digest names the
records, and starts `decided-mcp --root` on that folder with stdin, stdout and
stderr connected to the client. It does not write `decisions/`.

- The folder is built under a temporary name and renamed once. Praetor writes no
  file in it afterwards, so a running server reads one set of records until it
  ends, on every platform.
- A server keeps the records it started with. Restart it to see changed ADRs; an
  `export` does not change what it serves.
- `serve` starts `decided-mcp` with `DECIDED_NO_CACHE=1`. Its cache in the home
  directory knows a record by its content and opens the file it read first, which
  can lie in another folder or another checkout.
- A start on unchanged records uses the same folder and writes no record.
- A folder that holds something else than the records of its digest (edited by
  hand, or half written when the host stopped) is left as it is, and the start
  uses `<digest>-1`, `<digest>-2` and so on. When eight folders are used up, the
  start fails: remove them when no server runs on them. Names that begin with a
  dot do not count.
- A server runs for 24 hours at most. A folder that no start has used for seven
  days is removed when a new one is published. The exception is a host that is
  suspended for six days or more while a server runs.
- `decided-mcp` 0.31.2 reads no name that begins with a dot, so a server that you
  point at the output directory itself reads `decisions/` and not `.served/`.

## Exporting

An export builds a complete new `decisions/` folder beside the old one and puts
it in its place. It writes nothing when the folder already holds exactly the
records, and an export that fails leaves the old folder as it was, with the one
exception in the table. Two records whose names differ only in case fail the
export on a filesystem that ignores case. In the output
directory it manages `decisions/`, `.decisions.*` and `.served/` and leaves every
other name alone. Exports and server starts on one output directory take turns,
and a process that is killed gives up its turn.

How the folder is replaced depends on the platform:

| Platform | Replacement | What a reader of `decisions/` can meet |
| :--- | :--- | :--- |
| Linux x86-64 and arm64, where the kernel and the filesystem can exchange two names (tested on btrfs and tmpfs) | One `renameat2` call | The old folder or the new one |
| Linux where that call is refused | Two renames and a warning | No folder for a moment |
| Linux in a container whose image holds the folder (a lower layer of an overlay) | Removal, one rename and a warning | Part of the old folder, then none for a moment |
| macOS, Windows and other Linux architectures | Two renames | No folder for a moment |

Except in that container the folder is never partly filled. A process that is
killed between the steps leaves no `decisions/` folder until the next export.

A reader that lists the folder and then opens files by name can meet a newer
export in between: a file is gone, or holds the newer text. A reader that holds
the folder open reads one version: the replaced folder stays as
`.decisions.old-*`, and the first export that writes something after seven days
removes it. After an
export that was killed at the moment of the exchange, the next one that writes
removes the replaced folder at once.

Windows refuses to move a folder while a file in it is open. The export waits up
to one second for the reader, then fails and leaves the old folder. The
`.decisions.lock` file that stays on Windows blocks nothing after its process has
ended.

## Adoption

Adoption adds an `asdecided` project server to Claude's `.mcp.json`, Gemini's
`.gemini/settings.json`, OpenCode's `opencode.json`, and Continue's
`.continue/mcpServers/praetor.yaml` when at least one ADR record exists. It
preserves unrelated settings, leaves a conflicting user entry untouched, and
reports the conflict. Codex keeps its native CLI-managed config; AGY's MCP file
is host-local and Git-ignored, so both are reported as skips. The merge and
re-adoption cases are covered by `internal/adoptclients/asdecided_test.go`.

## Tests

The tests are in `internal/decisions/`:

| File | Covers |
| :--- | :--- |
| `export_test.go` | Conversion, record limits and cancellation |
| `readers_test.go` | Readers during an export, equal records, turns |
| `generation_test.go` | Server folders, case-only renames, mixed states |
| `corpus_test.go` | Failed writes and renames, fallback, age, locks |
| `lock_windows_test.go` | The Windows lock |
