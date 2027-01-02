# Issue inventory and synchronization integrity

`forge.SyncIssues` requires a complete bounded inventory before changing issues.
Its existing signature and identity rule remain: titles match exactly after
trimming surrounding whitespace. Matching is case-sensitive. This is declarative
title matching, not semantic duplicate detection or upstream contribution approval.

A planned mutation batch may contain at most 1,000 issues. Its trimmed titles must
be unique. The complete inventory may contain up to 2,000 entries, and sync checks
all of them, including entries beyond the mutation batch limit. If a selected title
matches multiple existing entries, the whole batch fails before any mutation.
Duplicate existing titles unrelated to the planned batch do not block that batch.

GitHub listing requests at most 20 pages of 100 items. Pull requests count toward
pagination even though they are omitted from the returned issues. A short page
establishes completion. A full twentieth page does not prove completion and returns
an error with no partial issue result, even when the inventory might contain
exactly 2,000 items. Oversized pages, `null` arrays, invalid issue numbers and empty
titles are rejected rather than treated as absent issues.

Callers can inspect `*forge.IssueListIncompleteError` and
`*forge.IssueTitleConflictError` with `errors.As`. The latter identifies the trimmed
title and whether the conflict is in `planned` or `existing` issues. These errors
must stop mutation; retrying creation without a complete inventory can duplicate
issues. Transport errors retain their existing wrapped context.

`praetorctl issue reconcile` reconciles the repositories `--repos` names. Without the
flag it reads `forge.reconcile_repos` from the operator settings that `--fleet-config`,
`--workstation-config` and `--manifest` select ([effective policy](effective-policy.md)),
and without that the repository in the working directory, identified by
`config.ResolveRepositoryIdentity`. With none of them it refuses, as it refuses an
explicit empty `--repos=`. A bare entry such as `kit` is qualified with `--owner`, else
the working directory's `repository.owner` or origin remote owner, else
`forge.default_owner`; with no owner the entry is refused by name. No owner or
repository list is built in (`TestIssueReconcile_Positive_ScopeChain` and
`TestIssueReconcile_Negative_NoInventedOwnerOrScope` in
`cmd/standardsctl/forge_owner_test.go`).

`praetorctl issue reconcile` accepts at most 256 comma-separated repository entries
(`config.MaxReconcileRepos`, the same cap as `forge.reconcile_repos`); larger selections
fail before authentication or network reads instead of being truncated. It loads every selected repository before reconciling or applying transitions. Any listing failure returns an error naming that
repository, including in dry-run mode. It cannot report a successful fleet
reconciliation from partially fetched input. Complete inventories retain normal
dry-run and apply behavior.

## Planning sync: parents, epics and milestones

`praetorctl issue reconcile` also keeps the planning state on the forge in step with the work
that landed (issue #837). Without `--apply` every run is a dry run: it reads the issues and
milestones of each selected repository, prints every write it would make and makes none. The
first run on a repository is no exception, so existing drift is always listed before anything
repairs it:

```bash
# list the writes and the drift, write nothing (the default; --dry-run says the same)
praetorctl issue reconcile --repos=acme/example
# make the listed writes
praetorctl issue reconcile --repos=acme/example --apply
```

`--dry-run=false` still applies, as it did before `--apply` existed; `--apply` together with
an explicit `--dry-run` is refused. Applying needs a token with `issues: write`; a dry run
needs read access to issues and milestones.

### What the sync writes

The engine is the same `forge.ReconcileEngine` that unblocks dependencies
(`PlanPlanning` and `ApplyPlanning` in `internal/forge/reconciler.go`). It makes three kinds of
write, and never unticks a box or reopens an issue or a milestone:

| Write | When |
| :-- | :-- |
| Tick | A parent's task-list box names a child issue that is closed. Only that box changes; every other byte of the body is kept. |
| Close parent | An open parent carrying the `epic` or `tracking` label names at least one child, and every child is closed: each task item, and each GitHub sub-issue its `sub_issues_summary` counts. |
| Close milestone | An open milestone holds closed issues and no open one. |

A parent is an issue that carries the `epic` or `tracking` label, names a child in a task list,
or has sub-issues. A child is a task item whose text opens with the reference: `- [ ] #12`,
`- [ ] owner/repo#12` or `- [ ] https://github.com/owner/repo/issues/12`. A reference later in
the item, or inside a fenced code block, makes no child (`forge.ParseTaskItems`). A child in a
repository outside `--repos` has no known state, so its parent is never closed.

Before each write the sync reads the issue or milestone again. For a parent it first reads each child that
the write rests on and that the listing showed as closed, in the child's own repository: the children whose
boxes it would tick, and for a close every child of the task list. Then it reads the parent once more,
directly before the write, so a change that somebody makes meanwhile is kept
(`TestPlanningSync_ParentChangesWhileChildrenAreRead`). A child that is reopened after its own
reading, while the others are read, still counts as closed. One write has at most two minutes, and the whole
command eight. A box someone ticked meanwhile, a child that was reopened, a parent that lost its label or
gained an open child, and a milestone that gained an open issue are skipped with the reason, not written. A child
that cannot be read fails the write, and a parent whose tick failed is not closed
(`TestPlanningSync_RereadsTheChildren`).

### The write log and the findings

The run summary lists every write with its outcome, then every finding:

```text
=== Planning Sync (applied): 4 writes, cap 3 | 1 findings ===
  [APPLIED] acme/example#1 tick the boxes of closed children acme/example#2, acme/example#3
  [APPLIED] acme/example#5 close parent "Tracking": every child is closed (1 task-list, 0 sub-issue)
  [SKIPPED] acme/example milestone #1 close "Done": 1 open issues since the listing; left open
  [DEFERRED] acme/example milestone #2 close "Beta": 0 open, 4 closed issues (write cap 3 reached)
  [DRIFT] acme/example#1 ticked-open-child: box ticked for acme/example#4, which is open; left ticked
```

A dry run prints `[PLAN]` where an applied run prints `[APPLIED]`; a write the forge refused is
`[FAILED]` and fails the command. `[DRIFT]` lines are drift the sync leaves as it is:

| Finding | Meaning |
| :-- | :-- |
| `ticked-open-child` | A ticked box names an open child. |
| `closed-parent-open-child` | A closed parent has an open child or open sub-issue. |
| `untracked-child` | A child lives in a repository outside `--repos`. |
| `parent-without-children` | An `epic` or `tracking` issue names no child and has no sub-issues. |
| `complete-parent-without-label` | Every child of an open parent is closed, but it carries neither label, so it stays open. |
| `empty-milestone` | An open milestone holds no issue at all; it may be waiting for its first one. |
| `unreadable-task-list` | The body exceeds 2,000 lines or names more than 100 children; the parent is not reconciled. |

### Bounds

`--max-planning-writes` caps the writes of one run: 50 by default, at most 500. Writes beyond
the cap are printed as `[DEFERRED]` and the next run makes them; a parent's close is never made
before its tick. Reads are bounded by the listings themselves: 2,000 issues and 5,000
milestones per repository, an incomplete listing failing the run before anything is planned.
A milestone that this run's parent closes empties is closed by the next run.

### Task lists, not sub-issues

The sync writes task lists and reads both task lists and sub-issue progress. A task-list line
is plain Markdown in the parent's body: it renders wherever the body is shown, the sync ticks
it with the one body edit it already makes, and GitHub ticks the box itself when the child
closes ([About tasklists](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/about-tasklists)),
so the sync is the backstop for a box GitHub did not tick. Writing sub-issues would need one
request per child against the issue's database id rather than its number
([REST API endpoints for sub-issues](https://docs.github.com/en/rest/issues/sub-issues)) and
works on GitHub alone, so it is left to a later slice. Sub-issue progress is read from the
`sub_issues_summary` every listed issue carries, at no extra request.

`needs epic --publish` writes the task lines: once every child exists, the parent's body names
each one as `- [ ] #N`, ticked when the child is already closed
([migration candidates and epics](needs-capability-evidence.md#migration-candidates-and-epics)).

It finds its issues by a marker, and not by their titles:

```text
<!-- praetor-issue: pre-migration-epic/example.com/acme/service/task-2 -->
```

- **A line of its own** in the body, starting in the first column. The last one outside a code block counts, so an issue
  can show the marker of another in a code block or a quote.
- **At most 100 levels.** An issue with a marker line and a line that opens more than 100 quotes or list items stops the publish with its
  number, since reading such a body takes minutes.
- **Titles may change**, by hand or with a later release, and the same issue is still found
  (`TestPublishPreMigrationEpic_KeepsItsIssuesUnderNewTitles`).
- **It names the repository** the epic is for. One forge repository can therefore hold the epics of several
  (`TestPublishPreMigrationEpic_TwoRepositoriesInOneForge`). After a repository has got a new name, put it into the marker lines before
  you publish again, or the epic is published a second time. The marker holds the name in lower case. A name longer than 80
  characters is cut, any sign but letters, digits, `.`, `_`, `-` and `/` becomes `-`, and both get a digest (`epicKey` in
  `internal/needs/epic.go`).
- **An issue without a marker**, published by an earlier release, is found by its title once and gets the line. The whole body is
  sent again for that, so one at the size limit of the forge, or one the check of public texts refuses, stops the publish.
  A body that takes no marker, such as one with a line of more than 100 levels, stops it before anything is written.
- **An edit by a person** made while a publish runs is kept: the marker, and the lines of the tasks in the parent, go into the
  body that is read directly before the write. GitHub takes no condition with that write, so an edit in the moment between the
  two is lost. Where the parent ends in a code block that starts at the beginning of a
  line and never closes, the lines of the tasks go above it, with an empty comment between them and the body.
- **How task lines are read:** a code block begins and ends at a line of three or more backticks or tildes, with any blanks in
  front. The forge does not take such a line as an end when it stands more than three columns behind the edge of the text of its
  list item, a tab reaching to the next multiple of four, when it stands in another list level, or when a no-break space stands
  behind it. The program then writes the lines of the tasks below, and the forge shows them as code. It counts them all the same and does not
  write them twice. Close a block at the column where it opens.
- **Two issues with one marker** stop the publish before anything is written, and the error names both. Remove the line
  from the one that is not the planned issue. Two publishes at the same moment can cause this.
- **A marker behind a code block that never closes** stops the publish as well when no other issue shows it, since nobody can
  tell whether it is a quote. The error names the issue: close the block, or remove the line. The blocks are read as
  CommonMark, as the forge renders them.

- **An issue that was deleted** on the forge is created again. The lines an earlier publish wrote get its new number: the task
  list of the parent, the `Depends-On` line of the task behind it, and the epic each task names when the parent is new
  (`internal/needs/epic_gone.go`). Only a line that the program would write again just so is changed, the letter case of the
  repository and blanks at the end of the line aside, outside code blocks and raw HTML as the forge reads them, and only when
  the forge shows no issue of that number. Another reference stays as you left it: in the parent a task item in the form
  `- [ ] #7` or `- [x] owner/name#7`, in a task a gone issue directly behind `Depends-On:` or a comma there, or a line that
  begins with the words of the backlink. The publish creates and links every issue, and then fails with the numbers in each run
  until you correct or remove the line. A task item with another list sign, in a quote or with an address in place of the number
  is not seen. Other references and words are not searched for numbers, such as a `Depends-On` in the parent or a task
  item in a task. The name in a reference is compared with the name the scan found for the repository, so one that names the
  forge's repository by another name is not seen. A backlink with the address of a repository of another name stays, so after
  a rename you correct it by hand. One with your repository's name under another owner can be a fork or your repository before
  it moved, so the publish names it and leaves it to you. A hand-written `- [ ] #7` alone on its line looks like one the publish
  wrote and is treated as one. Text in raw HTML is not searched. In an issue that the publish corrects, a reference that you add
  while it runs is looked up too. The issue is read again after that, so the write still follows directly on a reading. When each of
  five readings shows another reference, the last one is not looked up, and the publish fails with its number. In an issue it does not
  correct, the next publish finds it. One issue may name 100 others, over all readings. A task that this publish does not plan is not read, so its lines stay as they are. An issue
  that moved to a repository the token cannot read looks like a deleted one; one that moved and can still be read counts as
  present.

Apart from that, an existing issue keeps its title, text, labels and state.

### The scheduled run in this repository

`.github/workflows/planning-sync.yml` runs `issue reconcile --apply` on this repository when an
issue closes and daily at 04:17 UTC, with `issues: write`, and writes the output into the run
summary. A manual dispatch is a dry run unless its `apply` input is set. Like the other
scheduled workflows it runs in the canonical repository only
([operational sync](operational-sync.md)). Adopter repositories do not get this workflow from
`praetorctl adopt` yet; adoption emits it in a later slice.

The behaviour is covered by `internal/forge/planning_sync_test.go` and
`cmd/standardsctl/issue_planning_test.go`.

## Limits

Duplicate planned titles are rejected. If an intended existing title is
ambiguous, resolve that ambiguity before syncing it. Large or incomplete
inventories require a separately reviewed lookup strategy; increasing a local
bound or treating a partial result as empty does not establish completeness.

Partial inventories and partial success summaries are not evidence of a
complete reconciliation; rerun affected checks after obtaining complete inputs.

Preflight failures cause no mutations. Later provider failures can still leave an
explicitly reported partial batch, and simultaneous independent sync processes are
not serialized. There is no distributed idempotency mechanism and no MCP
mutation tool for sync.
