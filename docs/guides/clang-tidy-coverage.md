# clang-tidy translation-unit coverage gate

A clang-tidy run checks only the files its compile database or file list names. A translation
unit no lane reads is never linted, and nothing reports it: an adopter repository found that
dozens of its GPU sources had never been through clang-tidy. The coverage gate closes that gap.
It fails when git tracks a C, C++, CUDA, HIP or Objective-C++ translation unit that no declared
clang-tidy lane reads and no live exception excuses, and it names each such file.

The gate is `tidycoverage.Check` in
[`internal/tidycoverage/coverage.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/tidycoverage/coverage.go).
The audit runs it, and `praetorctl ci tidy-coverage` runs it on its own.

## Quick start

Declare each clang-tidy run as a lane in `.standards.yaml`, and name the units no lane can read
in the top-level `exceptions` list:

```yaml
clang_tidy:
  lanes:
    - name: "cpu"
      compile_database: "build/compile_commands.json"
    - name: "metal"
      files: ".config/clang-tidy/metal-files.txt"

exceptions:
  - rule: "clang-tidy-coverage"
    path: "src/win32/getopt.c"
    category: "D"
    entered: "2026-10-29"
    reason: "Windows-only unit; no lane configures a Windows build yet"
    expires: "2026-12-31"
```

The audit runs the gate in the pre-commit and pre-push hooks. A `compile_database` lane is a
build output, so the audit judges coverage only where every lane's database is written and
otherwise skips with the lane named ([below](#lanes)). Run the gate that fails closed in the CI
job that has just configured the build:

```bash
praetorctl ci tidy-coverage --dir=.
```

Without that job, a repository with a `compile_database` lane has no run that fails when the
database is missing.

## When it runs

| Where | Runs when | Otherwise | A `compile_database` lane's database is not written |
| :--- | :--- | :--- | :--- |
| `praetorctl audit` | the resolved policy's `linters` name `clang-tidy`, as the `native-gpu-systems` profile does, or `.standards.yaml` declares `clang_tidy` | prints `[SKIP] clang-tidy translation-unit coverage not checked:` with the reason, neither a pass nor a failure | skips with that `[SKIP]` line, naming each such lane |
| `praetorctl ci tidy-coverage [--dir=.]` | always | — | fails closed |

`auditTidyCoverage` in `cmd/standardsctl/tidy_coverage.go` makes the choice
(`TestAuditTidyCoverage_Boundary_EnablementAndSkips`). The audit runs in the pre-commit and
pre-push hooks adoption writes, so every adopter of a profile that declares `clang-tidy` gets
the gate without further wiring. The `linters` key is consumed for this one name only
(`.config/archetype-coverage.yaml`).

A repository that tracks no translation unit is skipped with the reason
`the repository tracks no C, C++, CUDA, HIP or Objective-C++ translation unit`, whatever it
declares (`TestCheck_Boundary_SkipAndEdges`).

## What counts as a translation unit

A path `git ls-files --cached` lists whose suffix is `.c`, `.cc`, `.cpp`, `.cxx`, `.c++`,
`.cppm`, `.cu`, `.hip` or `.mm`, compared without case. Headers are read through the units that
include them and are not counted. An untracked file is not counted until it is staged. A file
named like a unit that clang has no mode for, or that only an include reads, needs an
exceptions entry.

## Lanes

`clang_tidy.lanes` lists 1 to 64 lanes (`config.ValidateClangTidy` in
`internal/config/clang_tidy.go`). Each lane has a unique `name` and exactly one source, a clean
repository-relative path:

| Key | Reads |
| :--- | :--- |
| `compile_database` | A [JSON compilation database](https://clang.llvm.org/docs/JSONCompilationDatabase.html), the `compile_commands.json` CMake and Meson write. Each entry's `file` is resolved against its `directory`; entries outside the repository, such as dependencies built in the same tree, are left out. A repository root reached through a symbolic link is matched in both forms. |
| `files` | A text file with one repository-relative path per line; blank lines and lines starting with `#` are skipped. A line that leaves the repository is an error. |

A lane whose source is missing, unreadable, not a compilation database, empty, or holds an entry
without a `file` fails the gate closed, with the lane named. It never counts as a lane that reads
nothing (`TestCheck_Negative_UnreadableLaneFailsClosed`).

One case differs between the two runs. A compile database is a build output, and the hooks run
the audit in checkouts that have not been built. So when a `compile_database` lane's database
does not exist, the audit skips the gate rather than judge coverage without that lane:

```text
[SKIP] clang-tidy translation-unit coverage not checked: no compile database written in this checkout for lane cpu (build/compile_commands.json); praetorctl ci tidy-coverage judges coverage where a build writes it.
```

The audit still reads the other lanes first and fails on any of their inputs that is unreadable,
and it fails on a compile database that exists but is malformed or empty. A `files` list is
tracked, not built, so a missing one fails the audit too. `praetorctl ci tidy-coverage` fails
closed on a missing compile database as on every other unreadable input
(`tidycoverage.Options.SkipUnbuilt`, `TestCheck_Boundary_SkipUnbuiltCompileDatabase`,
`TestAuditTidyCoverage_Boundary_UnbuiltCompileDatabaseSkips`). A developer who has built a lane
locally gets the full gate from the audit. To judge coverage in the hooks without a build, use a
tracked `files` lane, such as the units a clang-tidy run last measured.

## Exceptions

The top-level `exceptions` list is the repository's one declared per-file exception list
(AGENTS.md rule 14). The gate reads the entries whose `rule` is `clang-tidy-coverage`; the
credits gate of a Praetor checkout reads those whose `rule` is `credits`
([Credits & Acknowledgements](../credits.md#how-this-page-is-kept)).
The Security stage reads `gosec` entries with one exact `path`, a `gosec_rules` list,
`reason`, explicit `category`, `entered` and `expires`. It removes matching live findings before
the ratchet, reports a count per entry, and rejects stale entries; expired entries excuse
nothing ([gosec guide](gosec.md)).
The Node Security stage reads `node-audit` entries keyed by `ghsa`, with `path: package.json`
and the same category and date validation. Listed high or critical advisories and configured
package-manager ignores require live entries; see [Node advisory exceptions](#node-advisory-exceptions).
For a HISS rule and language cell decided by the invariant scanner (`hisscatalog.Rule.Scanner`,
`hisscatalog.ScannerDecides`, `config.Exception.AppliesToHISSScanner`), an undelegated live entry
removes only matching findings from the touched-file and new-finding ratchet checks. The audit
prints each excused finding with its reason and expiry. Expired entries excuse nothing, an entry
matching no finding in its file and function is stale and fails the audit, and an entry targeting a
rule/language cell the scanner does not decide or naming another decider via `tool` stays out of
the scanner route (`applyHISSExceptions` in `cmd/standardsctl/audit_exceptions.go`;
`TestAudit_HISSException*`, `TestAudit_HISSScannerExceptions_EndToEnd`).
For files identified by content, stale detection covers only files the scanner admitted and
examined: a scanner claims such a file after its admission bound (for example the 64-workflow
limit) and a completed scan, so an entry for a file past that bound or one the scanner declined is
not reported stale (`TestAuditedInfractions_WorkflowAdmission`,
`TestAuditedInfractions_ContentClaims`). C and C++ sources route by extension and take no part in
that check: an entry for one the scanner skipped, for example past the size bound, is still
reported stale (#2067). A
fixed-language glob for a function-scoped rule is refused with the rule, the glob and the remedy.

| Key | Rule |
| :--- | :--- |
| `rule` | A rule some gate reads from the list: the HISS registry IDs `HISS-01` through `HISS-21` (`hisscatalog.RuleIDs()`), `clang-tidy-coverage`, `renovate-engine-bumps` for a Renovate configuration whose findings the adopter keeps on purpose, `credits` (`config.ExceptionRuleCredits`), `test-timeout` for a workflow, or the root `Makefile`, that sets a test timeout above the 30-minute per-package bound (`forge.AuditTestTimeouts`, #1381; a `test-timeout` entry may name `Makefile`, every other workflow-scoped rule names a workflow file), `job-timeout` for a workflow job missing timeout-minutes or exceeding measured/static bounds (`forge.AuditJobTimeouts`), `root-license-notice` for the [root licence check](licensing-gates.md#one-root-licence), `reuse-annotation-order` for a `REUSE.toml` too large for the [annotation order check](licensing-gates.md#annotation-order), `api-compatibility` (`config.ExceptionRuleAPICompatibility`) for a Go module the API compatibility gate cannot build ([A module that cannot be built even so](api-compatibility.md#a-module-that-cannot-be-built-even-so)), `declared-linters` (`config.ExceptionRuleDeclaredLinters`) for a declared linter no workflow runs yet ([Declared linters](effective-policy.md#declared-linters)), `mutants` for a tracked mutation-tool config that excludes mutants, `codespell` (`config.ExceptionRuleCodespell`) for an adopter's codespell skip of one engine-emitted file ([Codespell skips for emitted files](documentation-governance.md#codespell-skips-for-emitted-files)), `backlog.caps.*` for a backlog category over its cap ([Exceptions for backlog caps](effective-policy.md#exceptions-for-backlog-caps)), `ui-latency-source` (`config.ExceptionRuleUILatencySource`) for a missing `ui.input_latency_source` while measurement evidence publication is pending ([Shared screen and accessibility matrix](adoption-verification.md#shared-screen-and-accessibility-matrix)), or `go-test-netns` (`config.ExceptionRuleGoTestNetns`) for a Go module, named by its `go.mod`, whose test binaries the race stage runs without the loopback wrapper ([Modules whose tests need host ownership](adoption-verification.md#modules-whose-tests-need-host-ownership)). HISS-11 names a release workflow with a supply-chain gap ([Declaring a gap](releasing.md#declaring-a-gap)); HISS-10 names a workflow with build lanes that cannot use warnings as errors ([Build-warnings gate](build-warnings.md#exceptions)); HISS-18 names a workflow that must run on every branch push or draft pull request ([Workflow trigger audit](workflow-triggers.md#declaring-a-workflow-that-must-run-everywhere)); HISS-12 names one file and one gitleaks rule id (`tool`), optionally pinned by a fingerprint, for the history secret scan (`internal/secretscan`); HISS-19 names one repository file with duplicate function blocks ([HISS-19: Reuse Before Writing](../standards/hiss-spec.md#hiss-19-reuse-before-writing)); `S603` (`config.ExceptionRuleRuffS603`) names one hook script whose single process start carries the dated `# noqa: S603` line ([The hook scripts themselves run on Windows](git-hooks.md#the-hook-scripts-themselves-run-on-windows)); `python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit` (`config.ExceptionRuleSemgrepSubprocessAudit`) names one hook script whose single process start carries the `# nosemgrep:` comment for that Semgrep rule (same section); `shell-unread` (`config.ExceptionRuleShellUnread`) names one shell script or workflow, by path, whose shell units no rule runs over ([A touched shell unit that was not read](adoption-verification.md#a-touched-shell-unit-that-was-not-read)). |
| `gosec_rules` | For `rule: gosec`, a nonempty list of distinct IDs matching `G` plus three digits; invalid on other rules. |
| `ghsa` | For `rule: node-audit`, one exact `GHSA-xxxx-xxxx-xxxx` identifier; invalid on other rules. Requires `path: package.json`, explicit `category`, `entered`, `reason` and `expires`. |
| `path` or `glob` | Exactly one, except for `declared-linters`, the backlog cap rules, and `ui-latency-source` (which may omit `path` or set `.standards.yaml`). Undelegated HISS scanner exceptions (`config.Exception.AppliesToHISSScanner`) and `HISS-11`, `S603`, Semgrep subprocess audit (`config.ExceptionRuleSemgrepSubprocessAudit`) and `shell-unread` entries use one `path`; no glob. A `HISS-11` entry names the release workflow whose declared supply chain falls short, or the file holding a container image reference without a digest pin (a Dockerfile, a compose or Kubernetes file, a workflow, a source file). `path` names one clean repository-relative file without glob characters. Other glob entries follow the `docs_surfaces` glob rules: `*` stays inside one segment and a `**` segment spans any number. |
| `function` | Optional for an undelegated HISS exception in a rule and language cell the invariant scanner decides (`config.Exception.AppliesToHISSScanner`, `hisscatalog.ScannerDecides`). Matches the scanner finding's function symbol or `fn:` anchor and narrows that file's exception; omitted means the entry covers matching scanner findings anywhere in that file. |
| `fingerprint` | For `HISS-19`, an 8–64 hexadecimal character prefix of the clone group's reported version-2 hash, matched case-insensitively: required to excuse foreign `jscpd` clone groups (`config.DedupeExceptionForForeign`) and optional for Go AST clone groups (`config.DedupeExceptionFor`). One older version-1 foreign hash remains readable and prints `old hash; write new one` once per manifest entry. For `HISS-12`, the existing optional finding fingerprint. |
| `lines` | Optional for `HISS-19` only: `"START-END"`, positive 1-based inclusive bounds on a clone location's start line. Malformed or reversed ranges are refused. When both `fingerprint` and `lines` are present, both must match. Omitting `fingerprint` retains whole-path or `lines`-only matching for Go AST clones only; an entry matching no scoped location stays stale. |
| `tool` | Required for `declared-linters` (the linter name), backlog cap rules (`backlog`), and `HISS-12` secret-scan entries (the gitleaks rule id); optional on HISS scanner rule IDs (`hisscatalog.ScannerRuleIDs()`) to delegate an entry to another decider such as `golangci-lint` or `semgrep` so the invariant scanner route does not judge it. Neither `declared-linters` nor backlog cap rules set `path` or `glob`, and no other rule takes `tool` (`config.ValidateExceptions`). |
| `reason` | One line, at most 1024 bytes. |
| `expires` | An explicit `YYYY-MM-DD` date within the category's rectification interval: `B` allows at most 3 days, `C` 10 days, `D` 120 days, and `A` its stated interval up to 90 days (`rules.CategoryDays` in `tools/secrets/rules/rules.go`). Legacy uncategorised entries keep the 90-day bound. The entry holds through its expiry day. |
| `category` | Rectification category (`A` stated interval up to 90 days, `B` 3 days, `C` 10 days, `D` 120 days). Set `category` explicitly or begin `reason` with `category A`, `category B`, `category C` or `category D` (case-insensitively; the explicit field takes precedence). One parser reads it, `rules.ResolveCategory` in `tools/secrets/rules/rules.go`: `Exception.expiryCategory` (`internal/config/exceptions.go`), the adoption renderer of `SECRETS_EXCEPTIONS` and the emitted secrets gate all call it, so an entry `praetorctl audit` accepts is accepted by the gate. Every exception with `entered` on or after `2026-10-29` (`rules.CategoryRequiredFrom`, re-exported as `config.CategoryRequiredFrom`), or with `entered` omitted and `expires` after `2026-11-28` (`rules.UncategorizedGraceUntil`, re-exported as `config.UncategorizedGraceUntil`, the D-free grace window so existing short-lived entries run out), must carry a category (`rules.CategoryExpiryProblem`, `TestCategoryExpiryCaps` in `tools/secrets/rules/expiry_test.go`, `TestValidateExceptionsCategoryCaps` in `internal/config/exceptions_expiry_test.go`). Existing uncategorised entries entered before `2026-10-29`, or without `entered` expiring on or before `2026-11-28`, keep the 90-day cap until they expire or are renewed. The `codespell`, `ui-latency-source` and `go-test-netns` rules always require a category (`TestValidateExceptionsCodespell`, `TestException_UILatencySource`, `TestValidateExceptionsGoTestNetns`), while `mutants` keeps its existing handling (`uncategorizedExceptionExpiryProblem` in `internal/config/exceptions.go`, `TestValidateExceptionsCategories`). |
| `entered` | Optional `YYYY-MM-DD` date anchoring the expiry cap. When omitted, the cap is measured from today. The maximum expiry is `entered` (or today) plus the applicable interval; an earlier expiry is allowed. |
| `arrived` | Written by `praetorctl adopt`, or by hand under review: the row of the arrival register (`internal/rulearrival/arrivals.yaml`) for a rule newer than the previous engine pin. It needs the row's rule and category, or a shorter one, an `entered` day no later than today, an `expires` at most one interval after it and `sha256`, the digest of the file on the day of the update with its engine pin values blanked; any other change voids it. It may stand beside an ordinary entry for the same file: each excuses other findings. Its gate warns with the expiry from the first run, and an unused one only warns until the next adoption removes it ([rules that arrive with a pin update](../adoption.md#rules-that-arrive-with-a-pin-update), `TestExceptionArrived_Negative_UnboundedEntries`). |

The `mutants` rule names one tracked mutation-tool configuration by `path`, such as
`.cargo/mutants.toml`. Its category covers all exclusions in that file. The audit reads cargo-mutants
`exclude_re` and `exclude_globs`; mutmut's `only_mutate`, `do_not_mutate` and
`do_not_mutate_patterns` in
`pyproject.toml` or `setup.cfg`; Stryker JSON config (`mutate` negations, `ignorePatterns` and
`mutator.excludedMutations`); PIT Maven `pom.xml` (`excludedClasses`, `excludedMethods` and
`avoidCallsTo`); Gremlins `.gremlins.yaml` (`unleash.exclude-files`); and go-mutesting configs
named `go-mutesting.yaml`, `.mutesting.yaml` or `mutesting.yaml` (`exclude_dirs`,
`disable_mutators`, `enable_mutators` and `ignore_source_lines`). Nonempty exclusion settings need a live categorized
entry; empty settings need none. Stryker JavaScript/TypeScript config files and PIT Gradle build
scripts are not read because they execute code or use a dynamic DSL; go-mutesting configurations
at arbitrary paths are not discoverable because the tool loads them only when passed by flag.
Source attributes, comments and command-line-only exclusions are outside this file audit. For
example, an exception entered 2026-10-16 in category D expires 2027-02-13:

```yaml
exceptions:
  - rule: mutants
    path: .cargo/mutants.toml
    category: D
    entered: 2026-10-16
    reason: generated code is not yet mutation-tested
    expires: 2027-02-13
```

`LoadManifest` refuses a malformed entry, and the gate applies the same validator,
`config.ValidateExceptions` in `internal/config/exceptions.go`
(`TestValidateExceptionsNegative`, `TestValidateExceptionsBoundary`). An expired entry is still
a valid declaration: the gate treats it as missing and fails on its files. The audit's last step
also fails every expired entry, whatever its rule, so an entry its own gate never refuses (a
backlog cap under its cap, a reported-only rule such as HISS-18) cannot stay expired, and
`praetorctl exceptions` exits 1 while any entry has expired (`auditExpiredExceptions` in
`cmd/standardsctl/audit_exceptions.go`; `TestAudit_ExpiredBacklogCapEntryFailsTheAudit`). An entry that
excuses no unit every lane leaves unread, because a lane now reads the file or the file is gone,
is stale and fails until it is removed (`TestCheck_Negative_ExpiredAndStaleExceptions`).

The audit also fails every entry whose `path` names a file that does not exist, or whose `glob`
matches none, the same way it fails an expired entry, and the message names the rule, the entry
and the missing path (#1259; `auditExceptionsExpiry` in `cmd/standardsctl/audit_exceptions.go`).
One planned file is the exception: the `HISS-11` entry adoption writes for the adopter's release
workflow `release.yml`, still to be added, passes while no workflow writes provenance. The audit asks the code that writes that entry, and once a provenance workflow
exists the entry fails like any other stale one.
A `HISS-12` entry is not checked against the tree either: its finding lives in history, where the file
may no longer exist, and the secret gate fails an entry no finding uses
(`TestAuditExceptionTargets_SecretsHistoryPath`).

Inspect declared exceptions and their remaining validity with `praetorctl exceptions list`
(`cmd/standardsctl/exceptions.go`, `TestExceptionsList_Positive_ListsEntries`):

```bash
praetorctl exceptions list
```

Filter entries due to expire soon by passing `--expiring-within=<days>`
(`TestExceptionsList_Positive_FiltersByExpiringWithin`, `TestExceptionsList_Boundary_ExactDaysAndZero`):

```bash
praetorctl exceptions list --expiring-within=14
```

### Generated foreign-copy exceptions

A repository that comes to this check with thousands of old copies keeps their exceptions in the
tracked root file `.dedupe-exceptions.json`, apart from the 1024 entries of `.standards.yaml`. The
writer makes it:

```bash
praetorctl dedupe exceptions write --reason="two generated bindings share one protocol" --category=C
praetorctl dedupe exceptions write --reason="two generated bindings share one protocol" --category=C --apply
```

The first call shows the numbers and writes nothing. Each entry holds one file of one clone group:
`path`, the `group` hash, the number of `places` of that group in the file, `reason`, `category`,
`entered` and `expires`, under the date, category and reason rules of `.standards.yaml`. The reader
refuses unknown or repeated keys, wrong types, entries out of order, a second entry for the same
file and group, a hash with capital letters, more than 20,000 entries and more than 16 MiB. The
writer writes no file that the reader would refuse. `path` is one exact file, so `app/[id]/page.py`
needs no escape.

The hash comes from the copied text, the names of the files, and the number of copies and of their
lines in each file. It holds no line numbers, so an edit above a copy or between two copies with other
text between them changes nothing. Copies that stand right below each other count as one place: a new
line between them parts them, and the writer has to run again. These fail the scan
(`TestForeignExceptionHoldsForItsCopiesAlone`): a copy in another file, one copy more
or fewer in the same file, also one pasted right below another, an expired entry, and an entry that
excuses nothing any more. An entry of `.standards.yaml` with this hash holds for the same copies.

A second run keeps the reason and the dates of the entries that still apply and removes the others.
A group with another number of copies is a new group, so its entries get the reason of that run. On
an unchanged tree it writes the same bytes. A copy that `.standards.yaml` excuses gets no entry;
where both name one, the generated entry is stale. Where such an entry of `.standards.yaml` has expired
and a live generated one names the same copy, the scan passes and `praetorctl audit` fails. The writer needs the pinned jscpd and writes
nothing without it. `praetorctl audit` does not warn before a generated entry expires; the scan fails on the
day after. A reason names why the copy exists, such as
generated bindings, a compatibility shim or a retained fixture. Go function duplicates are never
excused here.

Before this file the hash held line numbers as well. An entry of `.standards.yaml` with such a hash
still holds in this version, and the scan says `old hash; write new one` beside a group that such
entries excuse. A later version reads the new hash alone.

### Migrate legacy exception metadata

Use one command to fill `category` and `entered` on entries missing both fields, including a manifest whose legacy expiry currently fails validation:

```bash
praetorctl exceptions migrate --config .standards.yaml
praetorctl exceptions migrate --config .standards.yaml --write
```

The default is a dry run. `--write` applies resolvable proposals through the shared YAML encoder, preserving comments and mapping order. Entries with either field already populated are left alone. `entered` comes from the entry line's Git blame commit date in UTC; an uncommitted line or unavailable history falls back to today and explicitly names that fallback. `--today YYYY-MM-DD` controls that fallback and the validation date for replay (`PlanExceptionMigration` in `internal/config/exceptions_migrate.go`).

A leading `category X` in `reason` determines the proposal. Otherwise the migration tries categories by increasing interval: B (3 days), C (10), A (stated interval, at most 90), then D (120). Every proposal must pass the engine's `rules.CategoryExpiryProblem` with the existing expiry unchanged. An entry no category admits, or whose reason category cannot admit its expiry, remains unresolved and is never rewritten. The command exits nonzero when any entry is unresolved; `--write` still applies the resolvable entries. `TestExceptionMigrationCategoryBoundaries`, `TestExceptionEnteredBlame`, `TestExceptionsMigrateDryRunAndWrite` and `TestExceptionsMigrateUnresolved` cover these contracts.

Each legacy entry produces one line with manifest path, rule, target (file, glob or tool), existing expiry, proposed category, entered date, provenance and status, for example:

```text
path=.standards.yaml rule=declared-linters target=semgrep expires=2027-02-01 category=D entered=2026-11-02 source=today (git history unavailable) status=proposed
```

A broken manifest alone does not refuse a forge write without an active foreign reference; the hook reports the defect as a finding, allowing the repair PR to be created and merged ([hook behaviour](agent-hooks.md#forge-text-foreign-reference-guard)).

The governance audit (`praetorctl audit`) warns before an exception expires: 14 days
for uncategorized entries (`config.ExceptionExpiryWarningDays`), or a per-category
window of `min(14, interval/2)` days for categorized entries (category B: 1 day, C: 5 days,
D: 14 days, A: half the declared interval up to 14 days; `entry.WarningDays()`,
`cmd/standardsctl/audit_exceptions.go`, `TestAuditExceptionsExpiry_3D`,
`TestAudit_ExceptionsExpiryWarning_Integration`), prompting maintainers to address
or renew the debt before the owning gate fails upon expiry:

```text
[WARN] Exceptions: the exceptions entry (rule HISS-11, .github/workflows/rel.yml) expires on 2026-10-24 (14 days left): Level 2 builder
```

### Node advisory exceptions

The engine's Node audit stage reads this same exception list, using one entry per GHSA:

```yaml
exceptions:
  - rule: node-audit
    path: package.json
    ghsa: GHSA-fc5q-39xc-vjpf
    reason: Await the dependency fix
    category: C
    entered: 2026-11-17
    expires: 2026-11-27
```

Category B permits up to 3 days from `entered`, C permits 10, D permits 120, and A permits
the stated interval up to 90 days. Category, entry date, reason and expiry are required.
The exception remains valid on its expiry day; the next day the stage fails, naming the
GHSA, expiry and `.standards.yaml`. These are the shared rules implemented by
`internal/config/node_audit_exceptions.go` and `internal/config/exceptions.go`.

The stage evaluates pnpm's `advisories` map and npm 7+'s `vulnerabilities` map, including npm's
transitive `via` references. Every advisory, package and `via` object must carry a severity from
the allow-list (`info`, `low`, `moderate`, `high`, `critical`): a null entry, a missing, empty or
unknown severity, or conflicting severities for the same advisory ID in either `advisories` or
`via` objects fails the stage closed, repeated records for one advisory ID with the same severity
are counted once, and `via` objects are validated and judged regardless of the severity of the
package that carries them. In npm's `vulnerabilities` map, a `high` package must reach a `high` or
`critical` advisory and a `critical` package must reach a `critical` advisory. A listed high or
critical advisory needs its own live exception; lower severities do not fail this stage. A
non-zero audit run passes only when its report is covered and the package manager exited with the
documented findings status (`1`); any other exit status, signal termination, launch error or
stream-capture overflow fails the stage before advisory parsing. Network failures are classified
from command diagnostics rather than from fields of a valid findings report. For older reports
without either map, metadata high and critical counts retain their previous behavior and cannot be
waived by GHSA.
In pnpm 12.14.0, `pnpm audit --json` removes configured ignored advisories from the
`advisories` map but keeps them in the metadata severity totals. The JSON names no omitted
advisory; text output reports the ignored count and severities, such as `2 ignored: 2 high`.
Each omitted advisory contributes one to the summary gap, even when it affects multiple
installed versions. The stage accepts a high or critical summary gap only up to the number
of configured ignored IDs absent from the listed advisories or vulnerabilities, comparing the
high gap first and the critical gap against the remaining allowance. A listed ignore never counts,
regardless of its severity. A larger gap fails with an unidentified-advisories error naming
the gap and the number of configured ignores that can explain it.

This count cannot establish the identity of an omitted advisory: the report names none,
and pnpm omits only configured IDs. Two unlisted configured ignores with live exceptions
can therefore explain a gap of two; the report cannot distinguish those IDs from other
omitted IDs. Every configured ignore must have an unexpired exception before any gap is
accepted. A zero gap still permits listed advisories with live exceptions.

For pnpm 12, declare ignores in `pnpm-workspace.yaml`, using `auditConfig.ignoreGhsas`
or its newer replacement `audit.ignore`; the latter takes precedence, including an empty
list. For pnpm 12.15 and later, `include` accepts a list of setting names or the string `'*'`
([pnpm config includes](https://pnpm.io/config-includes)). A list reserves its settings even
when its file omits them; a local `'*'` file owns the settings it defines. The engine reads
files delegated `audit` or `auditConfig` and every `'*'` file, leaving unrelated list
delegations unread. Local sources must start with `./` or `../`, name one `.yaml` or `.yml`
file, and stay inside the repository. Different sources cannot own `audit` and its deprecated
`auditConfig` spelling; both forms in one source retain the precedence above. The engine
refuses malformed include values, duplicate audit owners, nested `include`, invalid or escaping
paths, unreadable or oversized files, and multiple YAML documents, naming the source where
applicable. Config dependencies may own unrelated settings, but delegating audit policy to
one fails with a diagnostic naming the dependency: the engine does not read dependency policy.
At most 64 include entries and 16 `'*'` files are accepted; exceeding either bound fails
before any include file is read. The engine also reads the legacy
`pnpm.auditConfig.ignoreGhsas` in `package.json` when no workspace file
exists. Every policy file is read through a pinned `os.Root` handle (`util.ReadLimitedIn`),
refusing symlinks or paths that escape the repository root; `pnpm-workspace.yaml` and any
included YAML policy file must decode as a single YAML document (`util.DecodeYAMLDocument`),
while `package.json` is validated by `nodemanifest.ParseManifest`. Every configured ignored GHSA requires a live exception for every report shape,
even if the report's summary already excludes ignored findings. The engine reads only
repository files and never queries package-manager user configuration. An ignore alone
cannot waive a finding. See [pnpm audit configuration](https://pnpm.io/cli/audit#configuration)
and the frozen report tests in `internal/gating/node_audit_exceptions_test.go`.

## Data paths

When a repository tracks test data files with translation-unit suffixes (for example, `.hip` sample inputs a parser reads, never compiled), declare their repository-relative directories under `clang_tidy.data_paths`:

```yaml
clang_tidy:
  lanes:
    - name: "cpu"
      compile_database: "build/compile_commands.json"
  data_paths:
    - "tests/data"
```

Use `data_paths` for files that are never compiled as translation units. The declared paths form an explicit allow-list: tracked files lying under a declared path are skipped as data, and the gate reports how many it skipped. Like the exceptions list, it fails on stale configuration: any declared data path under which no tracked translation unit lies is reported as a finding (`data path X holds no tracked translation unit; remove it from clang_tidy.data_paths`). If every tracked unit in the repository lies under declared data paths, the gate skips with `every tracked translation unit lies under a declared data path`.

## Reading the output

A pass names what each lane read, including any skipped data units:

```text
[PASS] clang-tidy translation-unit coverage: all 120 tracked translation units read by a lane (cpu: 98, metal: 14) or excused by a live exception (8), 5 under declared data paths.
```

A failure lists one line per file or entry before the summary:

```text
  - src/planted.cc: read by no clang-tidy lane and named by no exceptions entry
  - src/win32/getopt.c: read by no clang-tidy lane; its exception expired on 2026-10-05
  - exceptions entry src/gone.c (clang-tidy-coverage): excuses no translation unit that every lane leaves unread; remove the entry
  - data path tests/empty holds no tracked translation unit; remove it from clang_tidy.data_paths
```

A gate that cannot run reports
`[FAIL] clang-tidy translation-unit coverage could not run:` with the cause, such as
`clang-tidy lane cpu: compile database build/compile_commands.json cannot be read`.

## Not yet on this list

Two older exception mechanisms keep their own formats: the npm audit gate reads
`.config/security/npm-audit-exceptions.json` (`scripts/npm_audit_gate.py`), and the HISS-01
cleanup-`goto` exception is declared under `hiss.exceptions` with its own document. Both could
move onto the top-level `exceptions` list as further rules; neither is migrated yet.
Like `.standards.yaml` exceptions, `scripts/npm_audit_gate.py` warns 14 days before an
active npm audit exception expires (`EXCEPTION_EXPIRY_WARNING_DAYS`).

Category cap boundaries, the 90-day bound of category A and reason-prefix precedence are covered by `TestValidateExceptionsCategoryCaps` in `internal/config/exceptions_expiry_test.go`. The separate npm audit exception list retains its own 90-day bound.
