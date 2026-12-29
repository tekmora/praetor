# Workflow trigger audit

`praetorctl audit` and the MCP `standards_audit` read every workflow under `.github/workflows`
and report broad push triggers, draft work and events that can cancel required checks.
This is the HISS-18 (CI efficiency) check on a repository's own workflows. One adopter
measured more than 1,000 daily runs from broad push triggers and draft work (#817).

The check is one function, `forge.AuditWorkflowTriggers` in
`internal/forge/workflow_trigger_audit.go`, and both audits call it
(`auditWorkflowTriggers` in `cmd/standardsctl/audit.go`, `auditGates` in
`cmd/standards-mcp/audit_tools.go`). Findings are warnings: the audit passes and lists them
([Why findings warn](#why-findings-warn)).

## What the audit reports

Each finding names the workflow file, the line of the trigger or job, and what starts the run:

| Finding | Why it costs runs | Test |
| :--- | :--- | :--- |
| `push` with no `branches` or `tags` filter, in any of its three shapes (`on: push`, `on: [push]`, a `push:` mapping) | Every push to any branch or tag starts the workflow, before a pull request exists. A `paths` filter alone does not narrow the branches. | `TestAuditWorkflowTriggers_Negative_ReportsEachWastedRun` |
| `push` with only a `branches-ignore` filter | Every branch the filter does not name starts it. | same |
| `push` with a `branches` pattern made of asterisks alone, such as `'**'` or `'*'` | `'**'` matches every branch name, and `'*'` every branch name without a slash. | same |
| A job a `pull_request` run starts whose first step is not the draft step | A draft runs the whole job, and runs it again on every push to the draft. | same |
| A job whose condition reads `github.event.pull_request.draft` | GitHub reports a job its condition skipped as successful, and a required check accepts that, so a draft marked ready can merge on the skip. The one exception is the opt-in draft skip, accepted behind a proven aggregate ([below](#the-opt-in-draft-skip)). | same |
| A job that needs a job held back on a draft, whatever its condition and its own first step | GitHub skips a job whose need failed or was skipped unless its condition runs it after one, and reports the skip as successful, which a required check accepts, so a draft passes the job without its work; its own draft step never runs. The check does not read the status functions in the condition ([Limits](#limits)). Each job of a chain is reported, naming the need that holds it back. | `TestAuditWorkflowTriggers_JobsSkippedThroughNeeds`, `TestAuditWorkflowTriggers_NeedSkipWhateverTheCondition`, `TestAuditWorkflowTriggers_NeedsChainAtTheJobBound` |
| Jobs whose `needs` form a cycle, or need a job on one | No order runs them, so the check cannot say what they do on a draft. One finding names them all, on the line of the first of them. | `TestAuditWorkflowTriggers_ReportsNeedsCycle` |
| A `pull_request` trigger whose jobs stop on a draft but that does not list `ready_for_review` in `types` | Marking the draft ready starts no run, so its failed check stands until the next push. | same |
| Two events share a workflow concurrency group that can drop required checks | A new run can replace a pending run even with in-progress cancellation disabled. See [Required checks per event](#required-checks-per-event). | `TestRequiredCheckCancellationBoundaries`, `TestWorkflowConcurrencyQueues`, `TestWorkflowConcurrencyPartialContexts` |
| A step in a `pull_request` workflow or branch-`push` workflow running a full-tree command without a guard limiting it to default branch, tags or schedule | Commands such as `pre-commit run --all-files`, `prek run --all-files`, `lefthook run <hook> --all-files`, any `--all-files` flag, `molecule test --all`, or `pre-commit/action` without `extra_args` (its default is `--all-files`) scan the entire repository on every pull request or branch push instead of scoping to changed files. A job or step condition counts as a guard only when it names the default branch, a tag or `schedule` and carries no `\|\|`, `!=` or negation, which could run the step on a pull request again. | `TestAuditWorkflowTriggers_FullTree_Negative_PullRequestPreCommitAllFiles`, `TestAuditWorkflowTriggers_FullTree_Negative_MoleculeAll`, `TestAuditWorkflowTriggers_FullTree_PushFilters`, `TestAuditWorkflowTriggers_FullTree_Negative_WideningConditions`, `TestAuditWorkflowTriggers_FullTree_PreCommitAction` |

The draft check excludes `pull_request_target` and `issue_comment` triggers. The permission audit covers
them (`forge.AuditPullRequestPermissions`).

## What passes

The accepted shape is the one the hosted gates Praetor ships already use, defined once in
`internal/ghworkflow/hostedgate.go` ([When the workflow runs](api-compatibility.md#when-the-workflow-runs)):
`push` filtered to the default branch, `pull_request` on `opened`, `synchronize`, `reopened` and
`ready_for_review`, and a job whose first step, `Stop on a draft pull request`, fails a draft
with an error annotation. The step names `shell: bash`, because a step without a shell runs
under PowerShell on a Windows runner, or under a `defaults.run.shell`, which cannot read its
script and so prints no annotation; a draft step without it is reported like a missing one.
The check reads that step through `ghworkflow.DraftStepFault`, the
function the hosted gate check uses, so the audit and the emitter cannot disagree
(`TestAuditWorkflowTriggers_EngineWorkflowsPass`, `TestDraftStepFault`).

An optional job passes too. A job with `continue-on-error: true` is no required check:
`requiredJob` in `internal/forge/workflow_checks.go` leaves it out of the required contexts, so
its success on a draft lets nothing merge. Such a job may stop a draft in its first step, or skip
it with the job condition, and is no finding; it is still one when it runs its work on a draft
(`TestAuditWorkflowTriggers_Positive_OptionalJobMayStopOrSkipADraft`). A code scanning job that
must not block a merge takes this shape.

Each job that does work begins with the draft step itself rather than needing another job that
does. A job also passes when:

- it calls a reusable workflow of this repository (`uses: ./.github/workflows/<file>`) whose
  jobs, judged with their needs like the caller's, each begin with the draft step and need no job
  held back on a draft, or never start on a pull request, as long as at least one of them does
  start; or whose jobs all never start on a pull request, so nothing runs on a draft. A job that
  needs such an idle caller is judged on its own, because the check does not read how GitHub
  reports the caller (`TestAuditWorkflowTriggers_FollowsNeedsInsideLocalCallee`,
  `TestAuditWorkflowTriggers_CalleeNeedsChain`);
- it calls a reusable workflow of another repository pinned to a full commit SHA
  (`uses: <owner>/<repo>/.github/workflows/<file>@<40-hex SHA>`) whose jobs meet the same test as
  those of a reusable workflow of this repository.
  `praetorctl audit` reads the called workflow at that commit from the forge, read only and under
  a deadline (`forge.ReusableWorkflowReader`). It shares verified
  [Horistes workflow reads](licensing-gates.md) at commits other than the engine pin with the
  ruleset audit, and reads a commit that audit refuses on its own, since the draft check only
  warns (`TestAuditWorkflowTriggers_RefusedByTheRulesetAudit`). The MCP trigger check uses the
  verified reads alone and skips other external calls. When a trigger check cannot read a file, including offline
  or without a token, a `[SKIP]` line names the call, commit and reason. The job is then
  omitted from the draft check. Required-check discovery fails when it cannot read a callee or the
  callee declares no jobs. Only an offline audit of a committed ruleset goes on, and names the
  checks it did not compare in a `[SKIP]` line ([licensing gates](licensing-gates.md)). It resolves a nested `./` call at the commit of the file
  containing that call (`TestNestedWorkflowOrigin`). A workflow without a
  `pull_request` trigger has none of its callees read. A call to a moving ref of another
  repository, such as `@main` or `@v1`, is reported, since the jobs it runs can change without a
  change in the calling repository (`TestAuditWorkflowTriggers_ExternalReusable_PinnedPasses`,
  `TestAuditWorkflowTriggers_ExternalReusable_UnpinnedWarns`,
  `TestAuditWorkflowTriggers_ExternalReusable_CalleesNilSkips`,
  `TestAuditWorkflowTriggers_CLI_ExternalReusable`);
- a `pull_request` run never starts it, such as a deploy job guarded by
  `github.event_name != 'pull_request'`, or it has no condition of its own and needs such a job,
  which skips it on every pull request and not only on a draft.

A `push` filtered to named branches, such as `[main, 'release/**']`, or to tags alone passes.
`TestAuditWorkflowTriggers_Positive_HostedGateShapePasses` covers each of these.

## The opt-in draft skip

The opt-in draft skip is accepted by shape in any workflow, including managed hosted gates
rendered with `hosted_gates.draft: skip`: the gate carries exactly
`github.event_name != 'pull_request' || github.event.pull_request.draft == false`, and a proven
aggregate in the same workflow needs it, runs under `always()` alone and fails when it is skipped
(`forge.DraftSkipFault`, using `internal/forge/workflow_aggregate.go`). Jobs that need the gate
are also accepted when that same aggregate needs and proves failure coverage for each of them;
an omitted dependent is still reported, as is a dependent whose own condition reads the draft
flag. An aggregate that passes on the gate's skip proves none of these jobs
(`TestAuditWorkflowTriggers_DraftSkipFanout`).

The check orders a workflow's jobs by their needs (`util.DependencyOrder`, Kahn's algorithm) and
decides each job once, after every job it needs, from the job itself and the decisions of its
needs. The names of the jobs therefore never change a verdict
(`TestAuditWorkflowTriggers_VerdictIndependentOfJobNames` renames one workflow every way).

## Workflows Praetor writes and runs

Every workflow Praetor ships follows the shape, so a fresh adoption and Praetor's own audit report
no finding:

- **Flavor CI workflows.** The `ci.yml` that `praetorctl flavor apply` (and so `praetorctl adopt`)
  scaffolds for the Go, Rust, Node, JVM and Flutter flavors renders the shape from the same
  constants through the template functions `hostedGateOn`, `hostedGateDraftStep` and
  `hostedGateStepIf` (`templates/hostedgate.go`): it runs on a push to `main` and on the four
  pull request types, its first step is the draft step, and every later step carries
  `github.event.pull_request.draft != true`. Each rendering passes `ghworkflow.HostedGateFault`
  (`TestCIWorkflowTemplatesRenderTheHostedGateShape` in `templates/hostedgate_test.go`), and a
  fresh adoption of each flavor audits clean
  (`TestAdoptThenAuditReportsNoFlavorWorkflowTriggerFinding` in
  `cmd/standardsctl/audit_workflow_triggers_test.go`).
- **Superseded runs and checkout credentials.** Every emitted gate (the flavor CI workflows,
  the Go Security Scan, `praetor-api.yml`, `praetor-docs.yml` and `reuse.yml`) carries
  `ghworkflow.HostedGateConcurrency` right after its trigger block: the group is the workflow
  plus `github.event.pull_request.number || github.run_id`, and `cancel-in-progress` is true
  only for `pull_request`. A new push to a pull request cancels that pull request's older run.
  The gates leave review events to a separate workflow. Pushes, merge groups and dispatches
  get their own run IDs because GitHub's default queue replaces the older pending run of
  a group whenever a newer one joins, even without `cancel-in-progress`. A group keyed on the
  branch would drop queued pushes to `main`. Workflows without a `pull_request` trigger
  (Praetor's own `adopt.yml`, `adopt-comment.yml`, `release-binaries.yml`, `wiki-sync.yml`) carry
  no group, since a run-id group would change nothing there. Every `actions/checkout` step in an emitted gate sets
  `persist-credentials: false`, since no gate pushes and the default leaves the job token in
  `.git/config` for every later step (zizmor `artipacked`). `ghworkflow.HostedGateFault`
  refuses a gate without the exact group or with a checkout that keeps the token
  (`TestHostedGateFault_Negative_RequiresConcurrency`,
  `TestHostedGateFault_CheckoutCredentials` in `internal/ghworkflow/hostedgate_test.go`).
- **Updating an adopted copy.** Every text the CI templates rendered before is recorded
  (`internal/flavor/ci_prior.go`, `.txt` fixtures in `internal/flavor/testdata/ci-prior` using
  `flavor.CIWorkflowPriorExtension`), so a plain
  `praetorctl adopt` or `praetorctl flavor apply` refreshes an unedited `ci.yml` without
  `--force` and an edited one stays until `--force`
  (`TestCIWorkflowApply_Positive_RefreshesAnEarlierText`,
  `TestCIWorkflowApply_Negative_KeepsAnEditedCopy` in `internal/flavor/ci_prior_test.go`).
- **Praetor's own workflows.** `ci.yml`, `compliance.yml`, `pages.yml`, `portability.yml` and
  `security.yml` run on `ready_for_review` and begin every job a pull request starts with the
  draft step. Their schedule, dispatch and protected-branch push triggers stay.
  `pull-request-governance.yml` runs the required **Release & Bot Configuration Validation** check.
  On a pull request it reads the current text for the event head, validates the signed
  receipt and checks documentation drift.
  Title and description edits leave the original code checks running. The configuration
  check verifies that the latest code run matches the pull request, source repository,
  exact commit and target branch. After changing the target, reopen the pull request
  or push a new signed commit to run the checks against that branch. Returning to the
  previous target also needs a run created after the most recent branch change.
  Both `ci.yml` and `pull-request-governance.yml` run on pushes to
  `checkpoint/**`, the hosted run behind the lighter checkpoint pre-push policy
  ([remote checkpoints](git-hooks.md#remote-checkpoints)). A push carries no pull request, so the
  draft step never stops that run. Beside a checkpoint's draft pull request it reports the same
  contexts as the draft run, and the checkpoint planner, which keeps the newest run of each job
  (`_latest_runs` in `.config/lefthook/scripts/checkpoint_publication.py`), reads the pair as draft pending
  or as the push run's own result (`test_review_checkpoint_push_run_beside_draft_run` in
  `.config/lefthook/scripts/test_checkpoint.py`). A matrix step that runs after a failure
  (`!cancelled()`) carries the draft term too. Every context the committed ruleset requires keeps
  its name and fails a draft in its draft step (`TestEngineRequiredContextsFailOnADraft` in
  `internal/forge/workflow_draft_contexts_test.go`).

On a draft, each required check therefore fails with the annotation the checkpoint planner reads
as `draft_pending` ([checkpoint cadence](checkpoint-cadence.md)); marking the pull request ready
starts the run that replaces the failure on the same head commit.

## Required checks per event

Keep the required platform jobs on `pull_request`. A submitted or dismissed review carries
the same pull request number. If it starts the same workflow in the same
[concurrency group](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#concurrency),
it can cancel the PR run and repeat the matrix. A green review run can leave the cancelled
PR checks blocking merge. Check the event and commit on the run when
[troubleshooting required checks](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks).

**Recovery.** Resolve open threads and wait for bot reviews to finish. The
[release workflow](../standards/hiss-21-platform-neutrality.md#review-hold-before-heavy-work)
looks at the newest `pull_request` run on the current head. Each scheduled scan visits open
PRs newest first and attempts at most one cancelled run. A cancellation qualifies only on
attempt 1, even if no job started. The PR must be open, ready for review and free of merge
conflicts. If GitHub is still computing mergeability, the next scan checks again. A run whose
hold step failed can still be released on every qualifying PR in the scan.

After resolving the last thread, a maintainer can dispatch `review-hold-release.yml`
on the default branch. Set `pull_request_number` and `expected_head_sha` to the PR
number and its full lowercase commit SHA. The job checks only that pull request.
It ignores stale heads, closed pulls and drafts, and rechecks the head before a
rerun. A targeted dispatch only retries a failure caused by the review hold, and only
when GitHub links the run to that single pull request. A fork and commit alone
cannot distinguish two pull requests against different base branches.
Leaving both inputs empty scans all open pull requests.

Submitting or dismissing a review checks only that pull request. A new inline
comment can arrive with a review submission. The submission starts the check
once. Editing or deleting a comment still starts a separate check. An inline
comment without a review submission waits for the next trigger.
[GitHub selects the workflow at the event ref](https://docs.github.com/en/actions/concepts/workflows-and-actions/workflows).
[Reviews](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_review)
and [review comments](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request_review_comment)
use the PR merge ref, which can include edits to the release workflow. The read-only job
reports deferred runs. The default branch's schedule runs every 15 minutes. If the forge
cannot identify a trusted ref, reviews stay read-only. A workflow guard cannot enforce
policy against a branch that removes the guard itself.

**Manual recovery.** For a later cancellation, open the original PR run in Actions and choose
**Re-run all jobs**. Automation stops at 29 days from run creation, leaving a day before
[GitHub's 30-day rerun limit](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs).
For `needs new head`, push a new commit. The scan does not replace legacy
`pull_request_review` results. If one still blocks merge, start a fresh head.

**Forks.** The release workflow checks `PRAETOR_CANONICAL_REPOSITORY`. Setting
`PRAETOR_FORK_PORTABILITY=enabled` alone enables the matrix without automatic release
or recovery. In that case use manual recovery for both held and cancelled runs.

**After a green review gate.** Another bot check or pending status on the same head does
not reset the green result. The release workflow cannot hold merge on that signal.
[Rerunning the gate also reruns its dependent jobs](https://docs.github.com/en/rest/actions/workflow-runs#re-run-a-job-from-a-workflow-run),
including the platform matrix, so reviews leave successful runs alone.
The main and LTS rules in `.github/rulesets/main.json` require thread resolution. That
rule covers new unresolved threads only. At the landing gate, check the current head again,
[wait for pending checks and statuses](agent-hooks.md#own-pull-request-review-check-and-background-wait)
and address review findings, including review bodies without threads. A green platform result
alone cannot establish that review is complete.

The audit uses the repository's required-context selector and compares `pull_request` with
each other trigger at workflow level. It recognizes literal groups and substitutions for
`github.workflow`, `github.event_name`, `github.run_id`, and the nested PR number or head SHA
with an optional run-ID fallback. It also recognizes `github.ref` and `github.sha` for review
and review-comment events. A push ref and an open PR merge ref are distinct. Cancellation
may be a boolean or an expression comparing
`github.event_name` with a literal using `==` or `!=`, optionally joining two comparisons with
`||`. Either incoming event can cancel its counterpart. A proven shared group warns even
when cancellation is false, omitted or dynamic. The default queue replaces a pending run.
Include `${{ github.event_name }}` in the group or separate the triggers.
The audit accepts [`queue: max`](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#concurrency)
because it keeps pending runs. The queue holds up to 100 and cannot be combined with
`cancel-in-progress: true`. An unknown
group expression or an unread call with no independently proven required context gets a
`[NOTE]`. An unread call cannot hide a proven sibling job. Ruleset generation still
requires the complete inventory. `TestEmittedWorkflowConcurrency` covers adopter renderings.

## Platform Neutrality pull request scope

The three legs in [the Platform Neutrality workflow](https://github.com/cordanaLLM/praetor/blob/main/.github/workflows/portability.yml)
keep their required status names. On `pull_request`,
`.config/lefthook/scripts/ci_scope.py` compares the base branch's merge base with the checked-out
head, logs `changed files: N`, and records the scope and each step's run or skip reason in the
step summary. `push` on `main` or `lts-*` and `workflow_dispatch` run every step and package.

The helper reuses `checks.py`'s `go_packages(..., reverse=True)`: Go sources, cgo inputs,
fixtures and embedded files select their packages and reverse importers. Build and vet exclude
test-only packages; tests retain those packages. The test step keeps its four invocations:
ordinary packages, `internal/adopt`, and the two `cmd/standardsctl` halves. Each empty partition
prints why it skipped; a failure still allows the later selected partitions to run and fails
the step.

- Workflow and hook configuration, pinned tool modules, `scripts/portability_selftest.py`, `scripts/print_test_output.py`, Go
  configuration, a removed Go package directory (its importers match no listed package) and any
  unclassified path select the full scope.
- Documentation selects the figure checks. Changelog fragments, root Markdown other than
  `README.md`, licence files and `REUSE.toml` select no optional step unless Go embeds them.
- The selected CLI package or a change under `scripts/` selects the harness and its toolchain.
  The schema oracle runs for its own nested module or a selected package in its test dependency
  graph; its Go files do not select main-module packages.
- Figure, interfig and Markdown tool inputs select their respective checks. Node setup runs
  when any of those checks needs it.

Building the CLI and checking documentation references run on every scope. A failed diff or Go
listing reports an explicit full-run fallback. If even the full package listing fails, the
helper writes `./...` with that reason; the workflow must resolve it before testing, so a
persistent Go failure cannot turn into a successful empty run. An unreadable diff reports that
the changed-file count is unavailable.

The temporary-repository fixtures in `.config/lefthook/scripts/test_ci_scope.py` cover these
paths and execute the workflow's shell commands against a Go stub. The forge guards retain the
CLI split, draft exclusion, tool ordering, platform coverage and documentation reference checks.

## Merge group triggers (merge_group)

A GitHub merge queue tests pull requests before merging them into a protected branch by creating a
temporary merge group branch (`gh-readonly-queue/<branch>/pr-<number>-<sha>`) and raising a
`merge_group` event (`checks_requested`).

Every workflow that reports a required status check on the target branch must trigger on `merge_group`:

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  push:
    branches: ['main']
  merge_group:
    types: [checks_requested]
```

### Why required status checks must trigger on merge_group

When a branch protection rule or ruleset enforces a merge queue, GitHub requires status checks to
pass on the merge group branch before merging. If a workflow owning a required status check does
not trigger on `merge_group`, GitHub never runs the check for the group. The merge group waits until
the queue's check timeout and is removed without merging. The timeout is 360 minutes in a queue praetor
creates; a queue that exists keeps its own value, and GitHub's default is 60 minutes.
A workflow without the trigger also keeps the merge queue off that is otherwise
[on by default](../adoption.md#on-by-default).

Without an active merge queue configured on the repository, adding the `merge_group` trigger has
zero runtime effect: GitHub never raises the event.

### How workflows behave under merge_group

1. **No paths filtering:** In GitHub Actions, the `merge_group` trigger does not support a `paths`
   filter. Workflows that filter steps by path (such as `.github/actions/changed-paths`) determine
   the change base from `github.event.merge_group.base_sha` and head from `github.event.merge_group.head_sha`.
   Jobs that skip their payload steps when no matching paths changed exit successfully (`0`),
   ensuring required status contexts are reported cleanly to the queue.
   The gate workflows praetor writes take the base from the same field
   (`TestEmittedGates_TakeTheBaseOfAMergeGroup`, item 5).
2. **Draft stops pass:** In `merge_group` runs, `github.event.pull_request` is not set. Steps guarding
   against draft pull requests (`if: github.event.pull_request.draft == true`) evaluate to false
   and do not stop execution.
3. **Matrix runs:** In Platform Neutrality (`portability.yml`), `.config/lefthook/scripts/ci_scope.py`
   treats any non-`pull_request` event as requiring the full matrix, running all platform legs
   (Linux, macOS, Windows).
4. **DCO 1.1 sign-off:** The DCO sign-off gate (`scripts/dco_check.sh`) evaluates the commit range
   `base_sha..head_sha` provided by the event. Commits introduced in the merge group are verified
   for valid `Signed-off-by:` trailers. Automated merge commits generated by GitHub (`web-flow` or
   `GitHub` author with committer `noreply@github.com`) are excluded from DCO verification, while
   all contributor commits must carry valid sign-offs.
5. **Change base of the hosted gates:** `github.event.pull_request.base.sha` is empty in a
   `merge_group` run, so a gate that compares against a base reads `github.event.merge_group.base_sha`
   too. `praetor-api.yml` and the Rust library CI do, and fail by name when neither is set outside a
   push. `praetor-docs.yml` reads it as well (`ghworkflow.HostedGateBase`); an event that names no base
   gives it `no-base-commit`, which is no revision, and it lints the whole Markdown tree
   (`TestHostedGateBase_ByEvent`, [documentation governance](documentation-governance.md)). Steps of this repository's `ci.yml`
   that read the pull request base run on `pull_request` only.

## Why findings warn

HISS-18's failure action is a CI optimization gate (`internal/hisscatalog/catalog.go`), the one
HISS rule whose failure rejects nothing; the [HISS specification](../standards/hiss-spec.md#hiss-18-diff-aware-ci-efficiency)
describes it as a filter that, when in doubt, runs more rather than blocks. A wasted run costs
minutes, not correctness, so the check prints a `[WARN]` line per finding and the audit passes.

Failing would also block every commit of an adopted repository whose own workflows predate the
shape, or whose `ci.yml` is an edited copy of an earlier flavor rendering that adoption does not
refresh, because the pre-commit hook runs `praetorctl audit --offline`. Such a `ci.yml` is still
reported (`TestAdoptThenAuditReportsNoFlavorWorkflowTriggerFinding` in
`cmd/standardsctl/audit_workflow_triggers_test.go`).

The check does fail when it cannot run: a workflow it cannot parse, more workflows than it reads
(64), or a malformed `HISS-18` exceptions entry
(`TestAuditWorkflowTriggers_SkipsWithoutWorkflowsAndFailsUnread`). A repository without
`.github/workflows` is skipped with that reason stated.

## Declaring a workflow that must run everywhere

A workflow that must run on every branch push or on drafts, such as a branch-preview deployment,
is declared in the top-level `exceptions` list of `.standards.yaml` with rule `HISS-18`:

```yaml
exceptions:
  - rule: "HISS-18"
    path: ".github/workflows/preview.yml"
    reason: "deploys a preview of every branch for review"
    expires: "2026-12-31"
```

The entry names one workflow file directly in `.github/workflows` by `path`; a glob is refused
(`TestValidateExceptionsWorkflowTarget` in `internal/config/exceptions_test.go`). The other keys
follow the [exceptions list rules](clang-tidy-coverage.md#exceptions): one line of reason and an
expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days).

While the entry holds, through its expiry day, the audit prints the workflow's findings under a
`[PASS]` line with the reason and expiry instead of reporting them. From the next day they are
reported again, led by a line naming the expired entry. An entry naming a workflow without
findings is reported as stale until it is removed (`TestAuditWorkflowTriggers_Exceptions`).

## Reading the output

A repository whose workflows all pass gets one line:

```text
[PASS] Workflow triggers (HISS-18): workflows read: 14; no push trigger runs on every branch and no job a pull request starts runs its work on a draft.
```

A finding is one line, and the last line counts them and names both ways out:

```text
[WARN] Workflow triggers (HISS-18): .github/workflows/ci.yml:24: pull_request job verify runs on a draft pull request: its first step is not the draft step "Stop on a draft pull request".
[WARN] Workflow triggers (HISS-18): 1 of 14 workflows start runs this check counts as wasted (findings: 1); reported, not enforced, because HISS-18's failure action is a CI optimization gate. ...
```

## Limits

- The concurrency check compares workflow-level groups within one file. It cannot detect
  job-level collisions or groups shared across workflow files. Check those groups separately.
- A reusable workflow of another repository cannot be read, so a job calling one is reported.
- The audit reads three things from a job condition: whether a `pull_request` run can start the
  job at all, whether it reads `github.event.pull_request.draft`, and whether the job has a
  condition. It does not read the status functions `always()`, `failure()`, `success()` and
  `cancelled()`, so a job that needs a job held back on a draft is reported whatever its
  condition says. A condition can mention `always()`, `failure()` or `cancelled()` and still skip
  the job after a failed need, as `!failure() && !cancelled()` does, so the audit reports by
  default instead of guessing. That includes the aggregate merge gate that begins with the draft
  step and runs with `if: always()`, which does fail a draft through its failed need. Only the
  [opt-in draft skip](#the-opt-in-draft-skip) passes through the proven `always()` aggregate;
  for any other such workflow, declare it in the exceptions list.
- The draft check does not read which jobs the ruleset requires, so every job of a need chain is
  reported, not only the required one.
- A job with a condition of its own that needs a job a `pull_request` run never starts is judged
  alone, as if it had no needs: `always()` runs it on every pull request.
- A reusable workflow that a reusable workflow of this repository calls in turn is not read, so
  the job calling the first one is reported. So is a job calling a reusable workflow of this
  repository whose jobs' needs form a cycle.
- Steps after the draft step are not read: a later step whose condition calls `always()` still
  runs on a draft. Praetor's own required checks are held to that by a test instead
  (`TestEngineRequiredContextsFailOnADraft`).
- The run budget part of #817 (runs and run-minutes per workflow from the forge) and the check
  for a workflow that re-runs on every base-branch push are not implemented.
