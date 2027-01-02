# Licensing gates

A repository that declares its licensing the [REUSE](https://reuse.software/spec-3.3/) way gets
five checks from Praetor:

1. [`reuse lint`](#reuse-lint-in-hooks-and-ci) before every commit and in CI, written by
   `praetorctl adopt` where the root carries `REUSE.toml` or `.reuse/dep5` and the manifest
   does not decline `reuse-gate` (a `LICENSES/` directory alone declares nothing, #1244);
2. the [annotation order check](#annotation-order) of `praetorctl audit`, which fails an
   override in `REUSE.toml` that never takes effect;
3. the [root licence check](#one-root-licence) of `praetorctl audit`, which holds the root to one
   `LICENSE` with the declared licence's text;
4. the [copyright holder format check](#copyright-holder-format) of `praetorctl audit`, which
   verifies that every own copyright line names the declared rights holder in one exact form;
5. the [BPF dual licence and GPL check](#bpf-dual-licence-and-gpl-restrictions) of `praetorctl audit`,
   which requires kernel-loaded BPF sources to carry `EUPL-1.2 OR GPL-2.0-only` and prohibits `GPL-2.0-only`
   in any other own file.

The annotation order check reads `REUSE.toml`, and the root licence check runs where `LICENSES/`
is a directory. A repository with none of these gets none of the checks, and the audit says that
it skipped each. One whose `LICENSES/` and file headers label it the REUSE way without
`REUSE.toml` or `.reuse/dep5` gets an audit warning that names `REUSE.toml`, since adoption
renders no REUSE gate there. No profile writes a `LICENSE` or `LICENSES/` for the repository,
so the checks follow the files, whatever the profile.

## `reuse lint` in hooks and CI

A newer push to a pull request cancels its older `reuse.yml` run, and the workflow's checkout drops the job token after cloning ([concurrency and checkout credentials](workflow-triggers.md#workflows-praetor-writes-and-runs)).

The `reuse.yml` workflow also triggers on `merge_group`, so its check reports for a merge group when the repository declares a merge queue ([Merge queue](../adoption.md#merge-queue)). An unedited copy of an earlier text without the trigger refreshes without `--force`.

Adoption writes two jobs:

- `.github/workflows/reuse.yml`, whose **REUSE lint** job runs `reuse lint` from the image the
  REUSE project publishes, named by digest, within `timeout-minutes: 10`. The job becomes a
  required status check of the branch ruleset adoption renders. `actions/checkout` is pinned by
  full commit SHA with a version comment (the checkout pin from `tools/markdownlint/assets.go`,
  HISS-11). The repository holds no list of versions: see [The pinned image](#the-pinned-image).
  Adoption writes and refreshes it in every repository that declares REUSE, whatever the
  repository's own workflows run ([A licence check of your own](#a-licence-check-of-your-own)).
  Every earlier rendering is
  recorded, so an adopter that holds one unedited, for any default branch, is refreshed on a plain
  adoption (`TestAdopt_RefreshesEarlierReuseGatesAndRemovesTheLock`).
  It has the hosted gate shape every emitted gate shares
  (`internal/ghworkflow/hostedgate.go`): it runs on pull request activity and on a push to the
  default branch that ruleset protects, its first step fails a draft run by design (on `bash`,
  so it behaves the same on every runner), and every later step runs only when the pull request
  is not a draft. The branch is
  `repository.default_branch` of `.standards.yaml`, else the origin HEAD the checkout records,
  else `main` (`forge.RepositoryDefaultBranch`), written as `branches: ['master']`.
  For a repository owned by the `plurano` organisation, adoption renders `.github/workflows/reuse.yml`
  as a reusable workflow caller invoking `plurano/horistes/.github/workflows/licence.yml` pinned by full
  40-hex commit SHA rather than copying the steps into the repository. The byte-lock
  audit accepts any 40-hex SHA pin (enabling Renovate's `github-actions` manager to update it without failing
  drift verification) and refuses unpinned refs or tags. The comment behind the pin names the branch `main`,
  which Renovate can look up. Earlier releases wrote a date there, which it could not. In a caller that is
  otherwise current a plain adoption run replaces the date and keeps the commit (`TestAdopt_PluranoCallerLabel`, `TestAdopt_PluranoRendersLicenceCaller`,
  `TestAdopt_PluranoAcceptsBumpedSHA`, `TestAdopt_PluranoRefusesNonSHACaller` in
  `internal/adopt/reuse_gate_test.go`). A plurano repository holding an unedited copy of the older standalone
  workflow is refreshed to the caller on adoption (`TestAdopt_PluranoRefreshesCopiedReuseWorkflow`);

- a `reuse-lint` pre-commit job in `lefthook.yml` that runs `reuse lint` where reuse 6.x is
  installed, skips with the reason where reuse is not installed, and fails on another reuse
  major, naming the major it needs and the hosted workflow.

### A licence check of your own

A workflow of yours at `.github/workflows/reuse.yml`, or a copy of the gate you edited, stays as it is, also with
`--force`, and the hosted gate is not written there. To get the gate, move your file to another name and run
`praetorctl adopt` again. A check in any other file is judged as follows.

Adoption does not try to recognise one: a wrong guess would take the licence check away. The
hosted gate and the `reuse-lint` hook stay, and nothing in your workflows removes or blocks them.
Only two things change what adoption writes: `reuse-gate` in `adoption.decline` of
`.standards.yaml`, which takes the gate, the hook job and the unedited lock out, and, for a
`plurano` repository, the reusable-workflow caller in place of the steps.

Where a workflow, a composite action or a script holds the word `reuse`, one warning names the
file: two licence gates may run. To keep yours only, add `reuse-gate` to `adoption.decline`; to
keep the Praetor one only, remove yours. The search is plain text, in any case, over
`.github/workflows`, `.github/actions`, shell and PowerShell scripts, `scripts/` and `ci/`
folders, `Makefile`, `*.mk`, `justfile` and `package.json`; files adoption writes do not count
(`internal/adopt/reuse_detect.go`, `TestAdopt_NothingOfTheRepositoryRemovesTheGate`,
`TestAdopt_WarnsOnlyWhereAGateCouldBe`).

A job of yours that reports the check `REUSE lint` reports it under the same name as the hosted
job. The branch ruleset requires that name once (`TestAdopt_OneRequiredCheckForTwoJobsOfTheName`);
rename your job to tell the two apart. Behind a merge queue your job needs no `merge_group`
trigger for that name, since the hosted job reports it for the group
(`TestAdopt_QueueRequiresTheSharedCheckName`).

### The pinned image

The hosted job and the engine's own Compliance workflow run one image:
`docker.io/fsfe/reuse`, by the digest of its `linux/amd64` and `linux/arm64` manifest list.
`ReuseImageVersion` and `ReuseImageDigest` in `internal/supplychain/reuse_lint.go` are the only
place the release is written. The engine's Renovate moves them, an engine release ships them, and
a repository gets them by running `praetorctl adopt`.

The branch in which the bot moves the pin fails until the new gate is recorded beside the outgoing
ones, which is what lets a repository holding one refresh without `--force`: write the rendering to
`internal/adopt/testdata/reuse-workflow/reuse-image-<first 12 digits of the digest>.yml`, add its
digest to `priorReuseWorkflowDigests`, regenerate the emitted fixture, and change no earlier file
or entry (`TestReuseImageGate_IsRecordedUnderItsDigest` names these steps).

The script of the step (`internal/adopt/reuse_image.go`) pulls the image and then runs it:

| Point | What the job does |
| :--- | :--- |
| Registry does not answer | three pulls, then the job fails with an error saying the check did not run; no run skips it (`TestReuseGateScript_PullFailureIsRed`) |
| Network, token, Docker socket | the container gets none (`--network none`, no capability, no variable of the job), so a pull request from a fork gets its files read and nothing else |
| Files | the checkout is mounted read-only, and the tool runs as its owner |
| Files Git ignores | Git's ignore rules apply. Where Git refuses the checkout the tool would read every file without saying so, so the job asks Git first and fails, also where Git answers that there is no work tree, as in a bare repository (`TestReuseGateScript_NeedsAWorkTree`) |
| Submodules | the checkout does not fetch them, and `reuse lint` leaves them out unless asked |
| Git LFS | the checkout does not fetch LFS objects, so the tool reads the pointer file: license an LFS file in `REUSE.toml` or a `.license` sidecar, not in a header |
| File modes, symbolic links | every file of the checkout is readable to its owner; `reuse lint` does not follow symbolic links |

A failed Docker Hub pull once failed an adopter's required check (#1128), which is why the gate
had installed the tool from a lock of PyPI hashes. That lock put a list of versions into every
adopter. No release writes `.config/reuse/requirements.txt` now, and adoption takes it back out
(`internal/adopt/reuse_lock.go`):

- an unedited copy, any text a release wrote, is removed;
- an edited copy is kept, with a warning;
- an unedited copy is kept while another file of the repository names `.config/reuse`, written
  with `/` or `\`, such as a workflow, a `package.json` script, a `Makefile`, a script or a
  document, and the warning names that file (`TestAdopt_KeepsTheLockAnyFileStillNames`,
  `TestAdopt_KeepsTheLockAHardToSearchFileNames`). A tracked link to the lock or to a directory
  above it, and another file of its directory, keep it too (`TestAdopt_KeepsTheLockBehindALink`);
- an unedited copy is kept while Git cannot read a file it searches, and the warning names that file
  (`TestAdopt_KeepsTheLockWhereAFileCannotBeRead`);
- a `REUSE.toml` annotation, a Renovate rule or an exception entry does not keep it; each is named
  for you to drop. What adoption itself wrote does not count.

An unedited copy that is kept stays in the Renovate rule that disables updates on Praetor-managed
files, so the bot does not change its versions (`TestAdopt_TheKeptLockStaysOnTheDisableList`). An
edited copy is yours, and so are its updates.

The lock search covers every checked-out tracked file, whether or not an ignore rule matches it,
and the untracked files Git does not ignore. A file Git takes for binary, by its content or by a
`-diff` or `binary` attribute, is searched too. Submodules, files a sparse checkout leaves out and
untracked files Git ignores are not searched. A path joined in code, reached by two `cd` steps or
stored as UTF-16 text is not found. Such a reader then fails naming the missing file; `git revert`
of the adoption brings the lock back.

`praetorctl audit` fails on an unedited earlier gate that installs from the lock, and warns about
an unedited lock left behind; `praetorctl adopt` clears both (`TestAuditRetiredReuseLock_3D`). A
lock that cannot be read safely, such as a symbolic link, is kept by adoption and passed by audit
with a warning (`TestAuditRetiredReuseLock_AgreesWithAdoptOnALink`).

For a plurano-owned repository with `.github/workflows/reuse.yml`, `praetorctl audit` requires its
sole job to call `plurano/horistes/.github/workflows/licence.yml` at a full commit SHA. It reports
a copied gate or a tag, branch, or short SHA pin with `praetorctl adopt` as the repair.

Required checks follow the exact workflow revision in the caller. Every command of
the CLI and every MCP tool can read it. The CLI sets its reader once, before a command
runs (`forge.UseWorkflowReader`, `TestDispatchGivesEveryCommandTheReader`,
`TestWorkflowReaderCommands`). The MCP server gives each tool call a reader of its own
(`TestServerAuditHoristes`).

For the five known `plurano/horistes` workflows (`licence.yml`, `secret-scan.yml`,
`release-please.yml`, `hook-copy.yml` and `workflow-check.yml`), each engine pin
has an embedded job definition, which also serves the other commits listed below.
Any other full SHA requires a forge read. Praetor compares that commit with the workflow repository's default branch and
reads the file only for an `identical` or `behind` result. Every nested
`./.github/workflows/...` call uses the repository and commit of the workflow
containing it, following [GitHub's reuse rule](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#calling-a-reusable-workflow).
An embedded definition with a nested call fails by name. A callee must declare
`workflow_call` and at least one job (`TestNestedWorkflowOrigin`, `TestAuditHoristes`).

Local sync can read those pins without writing to GitHub. Like audit, it uses
`GITHUB_TOKEN`, `GH_TOKEN` or the GitHub CLI login. With `--remote`, `sync`, `plan` and
`rules audit` use `--endpoint` and `--token` or the environment tokens for workflow
reads, and read only after `origin` names the repository of the manifest. The remote
reader never consults the CLI login (`TestRulesAuditRemoteReadsWithItsFlags`,
`TestRemoteReaderChecksOrigin`).

The definition serves every commit the engine lists as reviewed
(`reviewedWorkflowCommits` in `internal/forge/workflow_reviewed.go`): each pin, for
the licence workflow `5a2700ef` and `87c37408`, and for the hook copy workflow
`c9632c6f` and `c3ff9778`. A commit is listed after someone has read the file
at it and found its inputs and job names in the definition. A listed commit needs no
forge read, so an audit without a token, an offline audit, the merge queue check and
the commands that write a ruleset treat it as they treat the pin
(`TestAuditHoristesFormerPinFindsChangedRoot`,
`TestAuditHoristesFormerPinFindsDeclaredQueueCheck`,
`TestAuditHoristesFormerPinAcceptsQueueOmission`).

A call at any other commit needs a forge read, and commands that write a ruleset
refuse it without one. An online `praetorctl audit` or `standards_audit` without a
forge token (no `GITHUB_TOKEN`, no `GH_TOKEN`, and a GitHub CLI that is absent or says
it has no login) refuses it as `commit not verified, needs token`, since a commit of a
fork looks the same without a read (`TestAuditHoristesWithoutTokenRefusals`). So a
repository that moves past the list before its engine does is red in a job without a
token. A `gh` that fails in another way, or prints no token, is not a missing login:
its line is the refusal (`TestResolveAuthTokenRefusal_TempFailNamesTheReason`).

`praetorctl audit --offline` and the MCP server's `-audit-offline` accept such a call
only where the ruleset file requires a check under the calling job's name
(`<job> / ...`), or where a merge queue leaves its workflow out. The audit takes those
checks from the file without comparing them, names them with the call in a `[SKIP]`
line and the commit in a second one, and compares the rest as always
(`TestAuditHoristesOfflineRuleset`, `TestUnreadCallsComparison`,
`TestAuditHoristesOfflineNamesCommitsNotReviewed`). It does not compare the order of
the listed checks then, the MCP audit counts the gate as skipped, and the merge group
check leaves the call out (`TestQueueFindingsLeaveOutCallsNotRead`). The pre-commit
hook audits offline, so such a call does not block a commit; the pre-push hook and the
hosted check read the workflow. A called workflow whose jobs all run conditionally
reports no required check, so an offline audit fails there; none of the five above has
that shape at its pin.

Praetor's own `renovate.json` raises the five pins to the head of `main`, as the
callers' Renovate raises theirs (`TestRenovateRaisesTheWorkflowPins`). CI skips the
test jobs on the bot's pull request, so a step of the required
`DCO 1.1 & REUSE Compliance Gate`, which runs there, checks that every pin is listed
(`TestPinnedWorkflowCommitsAreReviewed`, `TestComplianceRunsTheReviewedCommitTest`).
It stays red until someone has read each raised file, carried its inputs and job names
into the definition, listed the commit and dropped each listed commit whose file
differs from the definition.

Caller inputs still determine names such as `Licence / REUSE lint (src)`.
A new or renamed required job needs a matching entry in
`.github/rulesets/main.json`. Changes to steps alone need no ruleset edit
(`TestAuditHoristes` in `cmd/standardsctl/audit_horistes_test.go`).

The `reuse-lint` hook job requires the reuse major of `supplychain.ReuseActionVersion`, and
`praetorctl bump` expects the same tag
(`TestReuseActionPinMatchesRegistryAndEngine` in `internal/bump/release_pins_test.go`).

The workflow follows the root on every adoption. Praetor's unedited rendering, for the current
default branch or another one, is refreshed to the current default branch without `--force`.
When the root loses both `REUSE.toml` and `LICENSES/`, adoption removes the unedited workflow,
so the ruleset it renders next stops requiring a check that `reuse lint` would fail on every
pull request, and drops the `reuse-lint` job from an unedited `lefthook.yml`. An edited
`reuse.yml` is kept, `--force` included, and adoption warns that its check now fails
(`TestAdopt_ReuseGateFollowsTheDefaultBranch` and `TestAdopt_ReuseGateRemovedWithTheMarkers` in
`internal/adopt/reuse_gate_test.go`).
[Fast adoption](../adoption.md#what-adoption-scaffolds-automatically) lists how adoption
treats an existing workflow and how to decline it; [git hooks](git-hooks.md) lists the other
pre-commit jobs.

## Annotation order

REUSE 3.3 applies to a file only the last `[[annotations]]` table of a `REUSE.toml` whose
`path` matches it, "exclusively the last matching table in the file", whatever the table's
`precedence`. `precedence = "override"` and `"aggregate"` only decide between a table and the
licensing information inside the file or in another `REUSE.toml`. An override placed before a
whole-tree default table is therefore relabelled by the default, and `reuse lint` still passes,
because every file still carries licensing information.

`praetorctl audit` fails when the paths of later annotations together match every file a path
of an annotation names, and names the later annotation that completes the match:

```text
  - REUSE.toml annotation 1 path "vendor/upstream/**" never takes effect: annotation 2 path "**", after it, matches every file it names, and REUSE applies only the last matching annotation, whatever its precedence; move annotation 1 after annotation 2
[FAIL] REUSE.toml annotation order: 1 path(s) resolve to a later annotation, not their own
```

A default spelled as several globs, such as `path = ["*", ".*", "*/**", ".*/**"]`, is listed
with all of them. When no one later annotation matches every file but several do between them,
the finding names the range, such as `annotations 2 to 4, after it, together match every file it
names`, and asks to move the annotation after the last of them.

Put the default table first and every override after it. Later paths that match only some of an
annotation's files, such as `**/*.md` after `docs/**`, leave the rest in effect and are not
reported. Paths compare as REUSE globs: `*` stops at `/`, `**` crosses it, and `\` makes the
next character literal (`ReuseShadowedPaths` in
[`internal/supplychain/reuse.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/reuse.go)
and `reuseGlobCheck.includes` in `reuse_glob.go`, the one coverage decision every licensing check
uses). Tests: `TestReuseGlobIncludes_3D` and `TestReuseShadowedPaths_*`, `_Union` among them,
in `internal/supplychain/reuse_shadow_test.go`, and `TestAuditReuseRecords_3D` in
`cmd/standardsctl/audit_reuse_test.go`.

### What the audit reads

`REUSE.toml` is parsed as TOML by `github.com/pelletier/go-toml/v2` (`util.DecodeTOML`), so
malformed TOML, a duplicate key included, is refused with the file named instead of being read
line by line, and a multi-line `path` array or an inline annotation table reads as the reuse tool
reads it (`TestDecodeTOMLNegative` in
[`internal/util/toml_test.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/util/toml_test.go)).
Both audit checks read `REUSE.toml` against an allow-list, following what the reuse tool parses
(`ReuseTOML.from_dict` and `AnnotationsItem.from_dict` in `reuse/global_licensing.py`), stepping over
metadata keys and tables while refusing shapes that could define untracked annotations
(`TestReuseOtherKeysAndTablesPositive` in
[`internal/supplychain/reuse_test.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/reuse_test.go)
and `TestAuditLicensing_Issue896` in
[`cmd/standardsctl/audit_reuse_test.go`](https://github.com/cordanaLLM/praetor/blob/main/cmd/standardsctl/audit_reuse_test.go)):

- every top-level key, `version` included, is stepped over whatever its value holds, except
  `annotations` and dotted keys starting with it, which are refused;
- `[[annotations]]` opens an annotation table, while every other table or array-of-tables header
  opens an ignored table whose keys, `annotations = ...` and `annotations.x` among them, are all
  stepped over and never reach the annotation table before it;
- inside each `[[annotations]]` table, `path` and `SPDX-License-Identifier` are read (each a
  single-line string or an array of them), while `precedence`, `SPDX-FileCopyrightText` and other
  keys are stepped over whatever they hold (`util.TOMLValueScan` in
  [`internal/util/toml.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/util/toml.go)).

Header and key lines are tokenized by one function, `util.TOMLKeyPath`, following the key grammar of
TOML 1.0 (toml.io/en/v1.0.0). A key is one or more segments joined by dots; a segment is a bare key
(`A-Z a-z 0-9 _ -`), a basic string without any backslash, or a literal string. Spaces and tabs are
allowed between tokens only, never inside a bare key or a quoted one. A header is `[ key ]` or
`[[ key ]]` with optional spaces and tabs inside the brackets, then nothing or a comment. The
decoded first segment is compared exactly: `[[annotations\t]]`, `[[ annotations ]]` and
`[["annotations"]]` open an annotation table, as REUSE reads them, while `[["annota tions"]]` and
`[[" annotations"]]` name other keys and open ignored tables, as REUSE ignores them
(`TestReuseHeaderTokenizerPositive`, confirmed with `reuse lint` where the tool is installed and
skipped, stating why, where it is not).

Refused shapes fail both checks with the line and the allowed shape: a header or key line that does
not tokenize (an unclosed bracket or quote, text after a header, a bare key character outside the
set above, a backslash in a quoted key, whitespace other than space and tab); `annotations` and
`annotations.*` at top level; `[annotations]`, `[annotations.x]`, `["annotations".x]` and
`[[annotations.x]]`; and dotted `path`, `precedence`, `SPDX-FileCopyrightText` or
`SPDX-License-Identifier` keys inside an annotation table (`TestReuseHeaderTokenizerNegative` and
`TestReuseHeaderTokenizerBoundary` in
[`internal/supplychain/reuse_test.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/reuse_test.go),
`TestTOMLKeyPathNegative` in `internal/util/toml_test.go`).
Annotations written as an inline array of tables, which REUSE accepts, fail this way:

```text
[FAIL] REUSE.toml annotation order not checked: REUSE.toml:2: the top-level key annotations is not one this read follows: write each annotation as a table of its own, opened by a [[annotations]] line and holding one key = value per line, not as an inline array of tables or dotted keys
```

Rewrite each element as an `[[annotations]]` table. Dotted keys, such as `annotations.path`, fail
the same way. A basic string's escape sequences are decoded as TOML defines them, so
`path = "a\\*"`, the escaped star of the REUSE specification, reads as the glob `a\*`, as the
literal string `path = 'a\*'` does. A multi-line string as a `path` or `SPDX-License-Identifier`,
an escape sequence TOML does not define, and a value whose end the read cannot find fail both
checks rather than passing them unchecked (`TestReuseAnnotationTablesPositive` and
`TestReuseAnnotationTablesNegative` in `internal/supplychain/reuse_test.go`, and
`TestAuditLicensing_3D`).

### The comparison bound

Comparing globs explores the product of their automata. Every check spends at most
16,777,216 automaton steps (`maxReuseGlobSteps` in `reuse_glob.go`), one step for each byte one
glob reads, so the bound measures the real cost, not the number of tables: a file listing hundreds
of vendored files, one table each, stays far below it (`TestReuseShadowedPaths_Boundary`). A file
whose comparisons need more is not answered in part: the check fails as not checked, naming the
annotation, the path and the bound (`TestReuseGlobCheck_Budget`,
`TestReuseShadowedPaths_PastTheBound`). Merge its globs into fewer tables, or, while you do, keep
the file unchecked with an exceptions entry in `.standards.yaml`:

```yaml
exceptions:
  - rule: "reuse-annotation-order"
    path: "REUSE.toml"
    reason: "4000 generated vendored file globs; merging them tracked in the backlog"
    expires: "2026-12-31"
```

The audit then prints the order as not checked, with the entry's reason and expiry, and never as a
pass. An expired entry excuses nothing, and an entry for a file the audit checks in full is stale
and fails the check until it is removed (`TestAuditReuseRecords_Bound`).

## One root licence

Forges and package indexes read the licence from the files at the repository root, and the REUSE
specification exempts `COPYING`, `LICENSE` and `LICENCE`, with any `-` or `.` suffix, from
labelling. GitHub's licence detection, Licensee, reads more names as licence files
(`FILENAME_REGEXES` in `lib/licensee/project_files/license_file.rb`). A repository that keeps `LICENSES/` therefore states one licence at its root, and
`praetorctl audit` checks it (`CheckRootLicense` in
[`internal/supplychain/root_license.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/root_license.go)):

- **The declared licence** is the one SPDX identifier of the last `REUSE.toml` annotation whose
  paths cover the whole tree, such as `path = "**"` or
  `path = ["*", ".*", "*/**", ".*/**"]`; without such an annotation, the one text
  `LICENSES/` holds. A whole-tree annotation naming an expression, such as `MIT OR Apache-2.0`,
  or a `LICENSES/` with several texts and no whole-tree annotation, declares no single licence,
  and the check skips, saying so.
- **`LICENSE`** must be a regular file holding the text of `LICENSES/<id>.txt` for that licence.
  The comparison allows one consistent line-ending style, as every other text comparison of the
  audit does, so a CRLF checkout passes; a text with mixed line endings is compared byte for
  byte, and the finding says so. A `LICENSE` that is a symbolic link, such as one to
  `LICENSES/<id>.txt`, or a directory is a finding that asks for a regular copy: an archive or a
  forge may not follow the link.
- **Every other root file named like a licence** fails the check unless the manifest keeps it as
  an upstream notice. Names compare without case, and a name counts when REUSE or Licensee reads
  it as a licence (`licenceNameForms`): `COPYING`, `LICENSE.md`, `LICENCE`, `LICENSE-MIT`,
  `LICENSE_MIT`, `UNLICENSE`, `MIT-LICENSE`, `COPYING_x`, `COPYRIGHT`, `OFL` and `PATENTS`, with
  the extensions Licensee accepts after them. Directories are not read. A notice under another
  name, such as `NOTICE`, is not a licence file, and neither is `copyright.go`, whose extension
  Licensee refuses (`TestLicenceNamed_3D`).

To keep an upstream notice, name it in the top-level `exceptions` list of `.standards.yaml`, one
file per entry, by `path` and at the root, with the reason and an expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days),
as for the [clang-tidy coverage gate](clang-tidy-coverage.md#exceptions):

```yaml
exceptions:
  - rule: "root-license-notice"
    path: "COPYING"
    reason: "upstream GPL notice the fork keeps verbatim"
    expires: "2026-12-31"
```

An expired entry keeps nothing, and an entry that keeps no root licence file is stale and fails
until it is removed:

```text
  - COPYING: a second root licence file; its root-license-notice exception expired on 2026-10-06
  - exceptions entry LICENSE-MIT (root-license-notice): keeps no root file named like a licence; remove the entry
[FAIL] root licence: 2 problem(s) with the one root licence of a repository declaring EUPL-1.2
```

Tests: `TestCheckRootLicensePositive`, `TestCheckRootLicenseNegative` and
`TestCheckRootLicenseBoundary` in `internal/supplychain/root_license_test.go`,
`TestValidateExceptionsRootLicenseNotice` in `internal/config/exceptions_test.go`, and
`TestAuditLicensing_3D` in `cmd/standardsctl/audit_reuse_test.go`.

<!-- Order: engine-fr-rule-checks-20261027 -->
## Copyright holder format

A repository declaring its copyright holder in `.standards.yaml` (`licensing.copyright_holder`) holds every own copyright notice to that exact form:

```yaml
licensing:
  copyright_holder: "example-holder <holder@example.invalid>"
```

`praetorctl audit` verifies every `SPDX-FileCopyrightText` line in tracked files and `REUSE.toml` annotations (`CheckCopyrightHolders` in [`internal/supplychain/holder_check.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/holder_check.go)):

- **Matching own lines**: when the extracted holder name (text before `<`, case-insensitive and trimmed) equals the declared holder name, the line must match the declared string exactly, allowing any preceding year or range (`<year or range> <holder>`).
- **Mismatches fail**: if the email, casing, or name differs, the check fails, reporting the file, line number, found text, and expected form.
- **Third-party notices**: copyright lines naming a different rights holder (such as vendored code or third-party contributors) are untouched.
- **Undeclared holder**: if `.standards.yaml` omits `licensing.copyright_holder`, the audit skips with an explanatory line, never passing silently.

Tests: `TestCheckCopyrightHolders_PlantedCases` and `TestCheckCopyrightHolders_3D` in `internal/supplychain/holder_check_test.go`, and `TestAuditLicensing_CopyrightHolder` in `cmd/standardsctl/audit_reuse_test.go`.

<!-- Order: engine-fr-rule-checks-20261027 -->
## BPF dual licence and GPL restrictions

Kernel-loaded eBPF programs require GPL-compatible licensing for kernel verifier helpers while remaining under the repository's primary license (`CheckBPFLicenses` in [`internal/supplychain/bpf_check.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/supplychain/bpf_check.go)):

- **Kernel-loaded BPF sources**: any file ending with `.bpf.c` or `.bpf.h`, or any C source including `bpf_helpers.h` or `vmlinux.h` and containing a `SEC("` section marker, counts as kernel-loaded BPF.
- **Mandatory dual licence**: all kernel-loaded BPF source files must declare the licence expression `EUPL-1.2 OR GPL-2.0-only` in their SPDX licence identifier line. Any BPF file without this expression fails the audit.
- **GPL-2.0-only restricted**: no other own file in the repository may carry `GPL-2.0-only` (or expressions containing it). Files under `LICENSES/`, vendored directories (`vendor/`, `third_party/`), or covered by REUSE annotations / headers declaring a third-party copyright holder are exempt.

Tests: `TestCheckBPFLicenses_PlantedCases` and `TestCheckBPFLicenses_3D` in `internal/supplychain/bpf_check_test.go`, and `TestAuditLicensing_BPF` in `cmd/standardsctl/audit_reuse_test.go`.
