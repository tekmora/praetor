# Local Git hooks

Missing tools fail closed with their names and restore advice. The native hook adapters report `lefthook not found on PATH` and suggest `go -C <repo>/tools/lefthook install github.com/evilmartians/lefthook/v2`, followed by `lefthook version` for read-back. The security gate builds `govulncheck` and `gosec` itself where `tools/go/go.mod` names them as tools and shows the error of the go command when that fails. Where the file only requires the module, it reports a missing scanner with an install through `tools/go`, to be run in the directory the gate ran in, and otherwise with `go install <package>@<version>` at the version Praetor pins, which works in any folder (`flavor.GovulnInstallGuide`, `flavor.GosecInstallGuide`, `TestScannerInstallHints_Positive_RunInAnEmptyFolder`). These commands select the repository's versions or the engine's pins; `scripts/test_checkpoint_hooks.py` and `TestRequireScannerRestore_3D` in `internal/gating/gating_test.go` cover the diagnostics.

Install Lefthook 2.1.14 or newer, then run `make hooks` and `make hooks-check`.
The configuration is tested with 2.1.14. Python 3.10 or newer, GNU Make, Git, a POSIX `sh`
and the repository Go version are required. The hooks find the interpreter and `make`
themselves, from fixed names, and prove each before they run it
([the interpreter the hooks run](#the-interpreter-the-hooks-run),
[the make the hooks run](#the-make-the-hooks-run)).
Install `yamllint`, `shellcheck`, `actionlint` and `hadolint`
when editing their file types; applicable checks fail if their tool is missing
or older than its floor ([linter version floors](#linter-version-floors)).
The engine also checks staged text with `codespell`, using the root `.codespellrc`.
Install its pinned release into an isolated virtual environment with the hash-locked
Python tools and invoke its `codespell` executable, as CI does:

```bash
python3 -m venv "$HOME/.local/share/praetor-tools/hook-lint"
"$HOME/.local/share/praetor-tools/hook-lint/bin/python" -m pip install --require-hashes -r .config/hook-lint/requirements.txt
mkdir -p "$HOME/.local/bin"
ln -sfn "$HOME/.local/share/praetor-tools/hook-lint/bin/codespell" "$HOME/.local/bin/codespell"
"$HOME/.local/share/praetor-tools/hook-lint/bin/codespell" --config .codespellrc .
```

Keep `$HOME/.local/bin` on `PATH` so pre-commit hooks find `codespell`. CI runs the
same spelling configuration over the tree, including documentation-only
changes. Generated schemas, vendored code, testdata, dependency locks, encoded source
bundles, the bundled player and the changelog archive are skipped. The shared ignore
list contains valid names and identifiers; deliberate malformed test inputs use
line-local `codespell:ignore` comments. Vendored hook policies enable this check
when their repository supplies `.codespellrc`; an enabled check fails if codespell
is missing or older than 2.4.3. Regression coverage: `.config/lefthook/scripts/test_spelling.py`.

Before building, this repository checks each pushed commit range with the gitleaks
version pinned in `tools/go/go.mod`. The scan includes checkpoint pushes, merge
diffs and commits that introduced a secret and removed it again before the tip.
Existing refs use the destination's previous commit. For a new ref the hook
asks the push destination for its current HEAD. If it cannot verify the base,
it scans the pushed commit and all its ancestors. Local replacement objects
and Git's root display and color settings do not change the scan.
The scanner reads its module pin, configuration and ignore file from the
pushed snapshot. Local edits cannot change which findings it reports.

Fetch full history if a shallow checkout prevents verification of a root.
The hook prints only a finding count. An incomplete scan stops the push
even if the scanner wrote a partial report. The hook checks the exit of
the scanner's Git process using a temporary Git Trace2 event file. CI
still scans all refs.

Strict source pushes also require `gosec`, `govulncheck` and `semgrep`. Pushes touching nested tool
modules (`tools/*/go.mod` or `go.sum`) also scan those directories with Trivy at CI severity
(`HIGH,CRITICAL`), skipping with a stated notice when Trivy is not installed. Golangci-lint runs
from the pinned `tools/lint/go.mod` tool directive when present, or from a matching directive
in `tools/go/go.mod`. The hook refuses Go pushes when neither module pins it; add a golangci-lint
tool directive to `tools/lint/go.mod` before pushing. Adoption does not currently create that pin.
Every golangci-lint run passes `--allow-serial-runners`: a lint that starts while another run on
the same machine holds golangci-lint's lock waits for it instead of failing the push (#855).
`tools/go/go.mod` pins `gosec`, `govulncheck` and `gitleaks` as tool directives, which Renovate
keeps current: `make sec`,
`make vuln` and `make secrets` run exactly those versions through `go tool -modfile` (`make vuln`
hands govulncheck to `praetorctl security govuln`, the
[Go vulnerability gate](adoption-verification.md#go-vulnerabilities-and-the-openvex-document)), and
`make secrets` hands gitleaks to `praetorctl security secrets` reading merge commits via `--log-opts="--ignore-missing --full-history --branches --tags --remotes=origin -m <commit of HEAD> --"` (all that the repository's own branches, tags, `origin` remote refs and `HEAD` reach; refs of any other remote are no starting point, so a commit that only they reach belongs to that repository's own scan, unless `HEAD` stands on it). Each run first resolves `HEAD` and passes its commit id, never the name, which a file, folder, tag or branch called `HEAD` can take over. A `HEAD` without a commit is left out. Where git cannot resolve `HEAD`, outside a repository too, the run ends without a verdict (exit 2).
In hosted CI, the secrets history scan runs as an emitted standalone gate:
`go run -tags=secretsgate ./tools/secrets/gate`
which executes the pinned gitleaks detector with the same `--log-opts`, resolves `HEAD` the same way, reads HISS-12 exception entries from the `SECRETS_EXCEPTIONS` environment variable (a JSON list rendered by adopt from `.standards.yaml`), and judges findings with the shared rules package, exiting with status 3 on any finding not excused or any stale or expired entry. An entry's category is its `category` field or, when that is empty, a reason that opens with `category A`, `B`, `C` or `D`; the gate, the adoption renderer and `praetorctl audit` read it through the one parser `rules.ResolveCategory` (`tools/secrets/rules/rules.go`), so an entry the audit accepts is accepted by the gate.
`go install -modfile=tools/go/go.mod golang.org/x/vuln/cmd/govulncheck github.com/securego/gosec/v2/cmd/gosec`
writes their pinned binaries to `GOBIN`, or `GOPATH/bin` when `GOBIN` is unset
(`go env GOBIN GOPATH` shows both). This directory must be on `PATH` for the hooks.
For gitleaks, use
`mise use --global gitleaks@<version>`, replacing `<version>` with
`toolpins.GitleaksVersion` from `internal/toolpins/pins.go`
without its leading `v`, or install the release archive binary of that same pinned version.
A Go-built gitleaks lacks the version stamp and shadows the pinned binary when earlier
on `PATH`, for example in `~/go/bin`.

`make verify-all` also runs `make semgrep-test`, which checks the real matcher on
temporary positive, negative and boundary fixtures. The engine version comes from
`.config/semgrep/requirements.txt`; missing or mismatched engines fail the check.
This is rule regression coverage, not a replacement for repository source scans.
For an isolated installation, install the release that file pins into a directory named after
it (tested with Python 3.14 locally):

```bash
SEMGREP_VERSION="$(sed -n 's/^semgrep==//p' .config/semgrep/requirements.txt)"
PRAETOR_TOOL_DIR="$HOME/.local/share/praetor-tools/semgrep-$SEMGREP_VERSION"
python3 -m venv "$PRAETOR_TOOL_DIR"
"$PRAETOR_TOOL_DIR/bin/python" -m pip install -r .config/semgrep/requirements.txt
mkdir -p "$HOME/.local/bin"
ln -s "$PRAETOR_TOOL_DIR/bin/semgrep" "$HOME/.local/bin/semgrep"
semgrep --version
```

Keep `$HOME/.local/bin` on `PATH`. The symlink command deliberately refuses to
replace an existing executable. Renovate moves the pin, so `make semgrep-test` fails with
"semgrep X is required by requirements.txt; installed version is Y" after a bump until the new
release is installed: run the block again, which installs it beside the old one, and replace
the link with `ln -sfn "$PRAETOR_TOOL_DIR/bin/semgrep" "$HOME/.local/bin/semgrep"`. See the
[Semgrep package installation guidance](https://pypi.org/project/semgrep/).

On stop, `checkpoint.py` also judges the linked worktrees changed in the last 24 hours that the
stopping session touched (recorded per session from its tool calls; without a session id, every
recent worktree, and the finding says ownership is unknown). Gate scratch
(`.standards/worktrees/gate-<pid>-<time>` under any checkout of the repository) is skipped only
while that pid is a live `praetorctl gate` or `standardsctl gate` process, read from
`/proc/<pid>/cmdline` or, on Windows, from the system, and started before `<time>`
(on Linux up to two seconds after it, on Windows not); a reused or unreadable pid fails closed. Abandoned gate scratch counts whichever session made it, and the
finding names the dead gate pid. Unfinished work in a judged worktree that
`.workingdir/OPEN.md` does not name keeps the stop due, and a branch whose change already landed
in the remote base counts as finished, as does one a merged pull request carried: its exact HEAD,
or its change in the base that pull request names. The pull request state of the pushed branches comes from
one repository-wide listing, tried up to three times with a bounded backoff (1 s, then 2 s) inside
the worktree check budget; a listing that still fails keeps the stop due with one line naming the
lookup error and the count of pushed branches left unverified, instead of one finding per
worktree.

Go sends the remaining seconds in `PRAETOR_CHECKPOINT_BUDGET` and the end time
in `PRAETOR_CHECKPOINT_DEADLINE_MS` before session preparation and again before
evaluation. The fallback adapter sends both values before launching the shared job.

| Stop phase | Clock and limit |
| --- | --- |
| Launch and Python startup | The evaluator subtracts the current wall time from the Unix deadline in milliseconds. It refuses a spent deadline or a remainder above the grant. |
| Evaluation | One monotonic deadline limits all reads to the smaller of the remaining time and the grant, capped at 30 seconds. Later wall clock changes cannot extend it. |
| Older caller or standalone run | Without an absolute deadline, the monotonic timer starts in Python with the supplied duration or a 30-second default. |

Malformed or spent grants block the stop before Git starts. Older evaluators
continue to use the duration alone.

The linked-worktree scan gets up to 22 seconds within that deadline. It leaves 0.5 seconds
for checkout stability and 0.5 seconds to report. Each deadline includes up to 0.05 seconds
to stop a child and another 0.05 seconds to reap it; on Windows, where `taskkill.exe` has to
start first, both are 0.5 seconds (`CHECKPOINT_GRACE`). A timeout names the step, the limit
and up to four command words (`run_bounded` in `.config/lefthook/scripts/common_process.py`).

One `git worktree list --porcelain -z` supplies the scan. Within the 1 MiB output limit,
the evaluator checks up to 1,024 entries. It counts and names unread worktrees when
the list or the scan exceeds its limit. A tool call records ownership against every listed
entry, so this limit does not leave a session's ownership unknown. Earlier findings remain
due, including an unsuccessful pull request lookup and the number of affected pushed branches.
The report shows up to 20 unfinished records, with a count of the remainder.
See `test_827_worktrees_and_named_overflow` and `test_slow_workers_keep_findings_and_stability`
in `.config/lefthook/scripts/test_checkpoint.py`.

For the ledger naming rules, see the
[checkpoint cadence guide](checkpoint-cadence.md).

The configured remote, configured base and each merged pull request's base must be strings of
1–200 characters. Before calling Git, the planner rejects leading dashes, NULs, surrogates
outside U+DC80–U+DCFF (on Windows every surrogate) and names it cannot pass as process arguments. It rejects `HEAD` as a
base but allows it as a remote.

The planner runs `git check-ref-format` on `refs/heads/<base>` or `refs/remotes/<remote>/x`.
With no output, exit status 0 accepts the name and 1 rejects it. The planner reports an
invalid configured name and skips an invalid merged base. Any output or other exit status
means the check failed. Ref checks and reads ignore Git trace variables.
The planner compares the ref names from `git ls-remote` byte for byte, including nonbreaking
spaces. Each Git call that checks whether a change landed uses the remaining worktree budget.
If time runs out, the worktree stays unfinished. See `_landed_by_pull_request`
in `.config/lefthook/scripts/checkpoint_landed.py` and `_remote_refs` in
`checkpoint_publication.py` beside it.

`make verify-all` also runs `make hooks-lint` (`scripts/test_emitted_hook_lint.py`). It lints
the Praetor-owned canonical hook sources: `.config/lefthook/scripts/checkpoint.py`,
`common.py` and the modules both import ([below](#the-modules-of-the-checkpoint-scripts)), which
adoption copies into a repository, and `.config/lefthook/praetor.yml`, the
vendorable canonical policy. Adoption does not write `praetor.yml`; an adopter vendors it by
hand with its scripts and extends it from their own `lefthook.yml`, as
`.config/lefthook/README.md` describes. These files must pass the linters an adopter's own
hooks may run: black and yamllint with their built-in defaults (yamllint in strict mode) and
flake8 at 100 columns. The gate lints copies in an empty directory with configuration files
ignored, and checks negative and boundary fixtures so the policy is proven to be on.
The same run covers every managed asset adoption writes, enumerated from the registry by
`go run ./internal/managedasset/export` and not by a list kept in the script: the documentation
gate's workflow and YAML, the figure engine's Python and the API compatibility gate's Go program.
Audit holds an adopter's copies byte-equal, so an adopter cannot fix a finding in them. They are
held to black, flake8, yamllint, `ruff check` and `ruff format --check` (Python), gofmt, gofumpt
and `go vet` (Go) and shellcheck (shell); the policy is in the script's docstring and in the
[figures guide](figures.md#locked-assets-and-linters). The checkpoint scripts adoption copies are
held to ruff S603 and S607 as well (all but `checkpoint_landed.py` also to `RUF100` without `S`), with no
configuration, as an adopter's rules read them, and to one program start with one Semgrep
suppression on it ([below](#the-hook-scripts-themselves-run-on-windows)).

The gate also lints the hook files adoption renders from templates in `internal/adopt`: the
root `lefthook.yml` (`buildLefthookYAMLFor`), `.config/agent/hooks/block_evasion.py`
(`blockEvasionTemplate`) and `shell_words.py` beside it (`evasionShellWords`), and the two shell scripts it
writes, `.config/lefthook/engine.sh` and `.lefthook/commit-msg/praetor-message.sh`. Their renderings are
committed under `internal/adopt/testdata/emitted`, at the paths adoption writes them, and
`TestEmittedHookFixturesMatchTheRendering` fails when a fixture differs from the rendering.
After a template change, regenerate them with
`PRAETOR_UPDATE_EMITTED_FIXTURES=1 go test ./internal/adopt -run TestEmittedHookFixturesMatchTheRendering`.
The rendered `lefthook.yml` opens with a document start and folds every `run` line longer than
80 columns into a `>-` block, which YAML reads back as the same one-line command
(`TestLefthookRendering_Positive_FoldsWithoutChangingValues`). The rendered interceptor splits
long rule patterns and refusal texts into adjacent string literals laid out as black leaves
them (`internal/adopt/emitted_layout.go`), and every function stays within the 35 lines of
the strictest public dogfood policy (`TestVendoredCheckpointSourcesFitStrictAdopterLOC`).
A `lefthook.yml` an earlier release rendered with unfolded lines is still recognised and
migrated on the next adoption (`priorLefthookDigests` in
`internal/adopt/lefthook_identity.go`).

The tools come from the hash-locked `.config/hook-lint/requirements.txt`, which Renovate
recompiles from `requirements.in`:

```bash
python3 -m venv "$HOME/.local/share/praetor-tools/hook-lint"
"$HOME/.local/share/praetor-tools/hook-lint/bin/python" -m pip install --require-hashes -r .config/hook-lint/requirements.txt
PRAETOR_HOOK_LINT_BIN="$HOME/.local/share/praetor-tools/hook-lint/bin" make hooks-lint
```

gofumpt is pinned in `tools/go/go.mod` instead, the one version source for Go tools; install it
into the same directory with
`GOBIN="$HOME/.local/share/praetor-tools/hook-lint/bin" go install -modfile=tools/go/go.mod mvdan.cc/gofumpt`.
`go`, `gofmt` and `shellcheck` come from `PATH`.

Without `PRAETOR_HOOK_LINT_BIN` the gate takes the tools from `PATH`, and each check skips
with its reason when its tool is missing or is not the pinned version. With the variable set,
as CI sets it, a missing or mismatched tool fails the gate.

`make hooks-lint` also runs `scripts/test_emitted_yaml_lint.py`, which reuses that gate's tool
resolution to run `yamllint --strict -d default` over the other YAML Praetor writes into a
repository:

- `.config/labels.yaml`, linted as praetor's own copy, which `internal/forge/labels_test.go`
  holds byte-equal to `forge.DefaultLabelTaxonomy`;
- every profile and facet under `.config/archetypes`, which adoption copies byte for byte into
  the adopter's pinned catalog;
- the `.standards.yaml` rendering (`config.RenderManifest`, which adoption, `praetorctl init` and
  onboarding share), from `internal/adopt/testdata/emitted/.standards.yaml`, which
  `TestEmittedHookFixturesMatchTheRendering` keeps equal to the rendering of the declarations in
  `internal/adopt/testdata/manifest/prior.standards.yaml`;
- every `.yml` and `.yaml` body under `templates/` that flavor apply scaffolds, and every
  template `internal/flavor/definitions.go` checks with a YAML validator whatever its name
  (`.clang-format` and `.clang-tidy`, which the Visual Studio editor target also writes), with
  its leading template comment dropped as rendering drops it
  (`test_every_yaml_validated_flavor_template_is_linted`). A body whose actions branch on the
  repository (the Node CI job per package manager, the Dart analyzer config per lint package) is
  linted from its committed renderings under `templates/testdata/rendered/`, one per distinct
  body. `TestBranchingYAMLTemplateRenderingsAreCommitted` (`templates/branching_test.go`) renders
  every combination of the facts the template reads and keeps those files equal to the result.

Each path comes from the Go constant that names it. The gate also appends an overlong line to
every file and requires yamllint to reject each one, so the rule is proven to be on.

| Git stage | Work performed |
| --- | --- |
| `pre-commit`, `pre-merge-commit` | Audit the live private ledger, then check the exact index for whitespace, conflict markers, Python/JSON syntax, YAML, shell, workflow and Docker lint; Go formatting and vet on changed packages; verify affected generated agent instructions. |
| `prepare-commit-msg` | Add an instructional comment to a fresh empty message. |
| `commit-msg` | Verify the live state synchronization after Lefthook restores partially staged worktree files, then apply the commit message policy (`praetorctl forge check-message`: a conventional subject, Git merge/revert subjects accepted, the HISS-14 `Migration:` footer on a breaking change, refusal of tool attribution trailers and footers, and an offline warning for ambiguous closing references; explicit pull request URLs require `Closes-own: <reference>`) and require a DCO sign-off. |
| `pre-push` | Audit and verify live state before inspecting each actual pushed commit. Verify commit signatures when `commit.gpgsign` is `true` in the repository or user config; repos without signing enabled skip the check, and a push without a known base skips because CI and forge rulesets cover the merge path. The checked set is the pushed range minus commits reachable from the tracking refs of any other configured remote (an upstream or another fork) and from the push target's default-branch tracking ref (`target_default_ref`: the branch the remote's `HEAD` symref advertises, else the local `refs/remotes/<remote>/HEAD` symref; the forge's default-branch ruleset verified those commits, and its squash merges carry the forge's key, which this clone cannot verify), plus every pushed commit whose committer matches local `user.email`, because this clone can re-sign its own commits, not other people's. The push target is never another remote: neither the named remote nor, for a push to a URL, a remote whose `url` or `pushurl` equals it; a push without a known target leaves nothing out. When the target's default branch cannot be established (no configured remote or several sharing its URL, a push URL that differs from the fetch URL, no advertised `HEAD` symref and no local one inside the remote's namespace, a symbolic or `checkpoint/*` tracking ref, or a missing tracking ref) the hook prints why, naming the remote and never a URL's user information, and leaves nothing of the target out. With `user.email` unset the hook prints that own published commits are left out with upstream ones. Every commit in the checked set must carry a valid signature (`git log --format=%H\ %G?` status `G`); a left-out published commit needs none. The checked set is capped at `MAX_SIGNATURE_COMMITS` (500): a checked set over the cap or an unparseable log line fails closed, while a longer pushed range passes when at most 500 commits remain checked. Each log and the total count read at most 501 commits, so the printed count of left-out commits is exact through 500 pushed commits, says "at least" above that, and is omitted when the checked set exceeds the cap. A concurrent fetch that moves the tracking refs repeats the check, at most three times. Code: `signature_log_lines`, `check_signature_range` and `with_stable_remote_refs` in `.config/lefthook/scripts/hooks.py`; tests in `.config/lefthook/scripts/test_hooks.py`: `test_signature_other_committer_published_unverifiable_commit_exempt`, `test_signature_own_published_unsigned_commit_refused`, `test_signature_range_bound_applies_to_remaining_commits`, `test_signature_check_refuses_range_exceeding_limit`, `test_signature_large_total_reports_at_least_true_exclusions`, `test_signature_filtered_over_cap_prints_no_exclusion_count` and `test_signature_ref_snapshot_retry_checks_newly_published_set`. Run `praetorctl forge refactor-check --base=<base> --head=<head>` over the pushed range for the REF-02 assertion lock and `praetorctl docstrings check --base=<base> --head=<head> --own-functions` for diff-scoped docstring coverage; a push without a known base skips both with that reason, and CI checks the pull request range. Run `praetorctl merge-check` over the pushed range to refuse merge commits dropping first-parent work (Order: engine-dropped-hunk-gate-20261027). Run `praetorctl forge check-commits` over the pushed range to enforce the commit message policy (Conventional Commits, Migration footer, and 72-column body line wrapping), passing tracking ref object names through `--exclude-file` to exempt history already published on other remotes or on the push target's default branch (own commits, whose committer is the local `user.email`, that the target's default branch reaches are each checked on their own with `--first-parent`, from their parent or, for a root commit, from the pushed base; the walk starts at the merge bases of the pushed head and the target, so its bound of `MAX_COMMIT_MESSAGE_COMMITS` (500) counts only those commits, and more than 500 merge bases refuse; the check excludes the target commit the own-commit list was built from, never the live tracking ref, so a fetch during the check cannot leave an own commit unjudged; with `user.email` unset the target's default branch is not exempted); CI runs the check on main pushes with `--first-parent` so history brought in by merge commits is left to pull request or upstream checks; a push without a known base skips with that reason. `checkpoint/*` destinations run file checks, affected Go builds and race tests. Other destinations also require lint, security, vulnerability, governance, flavor and signed-receipt gates. The signed gate runs Go race tests only for the affected packages and reverse dependents; an empty selection records `not_applicable: no affected Go package`. Pushes changing hook sources (`.config/lefthook/scripts/` or `.config/agent/hooks/`) or `scripts/test_emitted_hook_lint.py` run the hash-locked hook lint CI suite (`scripts/test_emitted_hook_lint.py`); tools come from a cached venv built from the hook-lint lock like CI, failing closed if provisioning fails or required pinned tools are absent or mismatched. |
| `post-commit` | Synchronize and read back the private state for the new commit, then print the dedupe cadence reminder when due. Sync failures are reported. |
| `post-checkout`, `post-merge`, `post-rewrite` | Warm changed module dependencies in an isolated clone, rebuild the local CLI for source changes, verify affected agent outputs, report governance changes. `post-merge` then runs `praetorctl workstation install --if-stale`, which rebuilds a lagging engine install from this checkout on the update branch and otherwise skips silently ([refresh a lagging install](workstation-update.md#refresh-a-lagging-install)). It prints one more line with the reason when older backups of the install could not be removed, and one when the clean-up after the install failed. File-only checkouts do nothing. |
| `pre-rebase` | Check the hook environment before replay begins. |

`praetorctl forge check-commits --base=<ref> [--head=HEAD] [--exclude=REV] [--exclude-file=PATH] [--first-parent]` accepts a regular file with one excluded revision per line. Repeated `--exclude` values come first, followed by file entries in file order; duplicates are accepted and count toward the combined limit of 4,096 revisions (`maxCommitExcludeRevisions` in `cmd/standardsctl/forge.go`). Blank lines are ignored, CRLF is accepted, and the final newline is optional. A line may contain at most 4,096 bytes (`util.MaxExecArgLen`); the file may contain at most 1 MiB (`maxCommitExcludeFileBytes`). Invalid revision lines report their line number; unreadable, oversized or nonregular sources report the file path. The shared 256-token CLI argument limit still applies to actual arguments, including repeated `--exclude` flags.

Each message or signature check resolves the target's default branch name once. For a direct URL push, the URL must match a configured push destination, and every push destination must match the fetch URL. A second fetch URL alone cannot establish publication there.

Before and after each attempt, `with_stable_remote_refs` compares the other remotes' object IDs and the target's tracking ref and commit. The pinned target counts toward the same 500-ref limit as the other tracking refs, before duplicate object IDs are removed. The message check walks own commits once per attempt and excludes exactly the target commit used for that walk. A concurrent fetch that changes either part of the snapshot discards a pass or a policy refusal. After three changing attempts the hook asks you to retry the push. See `test_message_fetch_rewind_discards_stale_pass` and `test_message_fetch_advance_discards_stale_refusal` in `.config/lefthook/scripts/test_hooks.py`.

The pre-push hook writes each attempt's exclusions to a temporary file for `--exclude-file` and removes it after the check. One 180-second deadline covers creation, writing, the check and cleanup, including stalled filesystem calls; the command draws from the remaining budget with time reserved for process shutdown. Cleanup failures refuse the push with an explicit diagnostic. Both the message checker and signature query feed individual excluded revisions to `git log --stdin` as caret-prefixed negative revisions, one per line; an already-negative revision becomes a plain inclusion. No option is sent on standard input, preserving compatibility with Git versions before 2.42 without introducing a Git minimum. Dotted ranges (`A..B` or `A...B`) cannot be negated by a caret prefix, so the message checker keeps those expressions on the command line between `--not` toggles and refuses a Git invocation over the existing 256-argument limit. Tracking-ref object IDs all use standard input, so their counts do not grow Git's argv. `TestForgeCheckCommits_ExcludeFile300` in `cmd/standardsctl/forge_commits_test.go` compares 300 exclusions against independent Git walks using small argument chunks; `CommitExcludeTransport` in `.config/lefthook/scripts/test_hooks.py` checks ordered delivery, cleanup failures, blocked file operations, empty input and option-free signature transport. `TestForgeCheckCommits_RevisionPayload` and `CommitExcludeTransport.test_signature_revision_payload_matches_argv` pin the option-free payload; the Go and Python revision fixtures compare it with command-line exclusions, including an excluded tip that is an ancestor of another.

Strict push retries reuse `<head>.json` from the directory resolved by `git rev-parse --git-path praetor-receipts` only after `praetorctl forge verify-receipt` verifies its pinned Ed25519 signature, the gate's own command, the exact pushed commit and its clean tree, and the affected race-test package scope. When the push affects Go packages, the certified race stage must be `passed`, including for unscoped or `./...` receipts; skipped, not-applicable or absent race stages retain the full gate. A push with race scope `none` keeps the existing scope and evidence rules without requiring race execution. The hook always exports the pushed commit before checking the receipt; unrelated dirty work in the operator checkout never supplies the checked tree. A verified receipt skips only the signed gate run. File checks, auxiliary source checks, commit-message and signature policies, private-history checks, and whitespace and conflict-marker checks across the pushed range still run. Missing or rejected receipts retain the full gate. The hook prints `receipt verified for <head>: gate skipped` or `no verified receipt for <head>: full gate`; the `PushedReceipt` cases in `.config/lefthook/scripts/test_hooks.py` exercise both paths through the real engine verifier.

Pre-commit exports the index into a temporary directory. Unstaged edits, untracked
files and the index remain unchanged. Formatting is a read-only gate: run `gofmt`
and stage your chosen hunks explicitly. The export pins `core.autocrlf=false`, so
the isolated checks inspect the bytes in the index instead of rewriting them to the
operator checkout's line endings. Deleted files are included when computing
scope and skipped by per-file linters. Paths are read with NUL delimiters and
passed as process arguments, including filenames containing spaces or shell text.
A missing required tool or a failed subprocess blocks the operation.

`yamllint` covers every staged `.yml` and `.yaml` file except a Helm chart template: a file
at any depth under a `templates/` directory whose chart root holds `Chart.yaml`. Helm renders
`templates/` recursively, so `<chart>/templates/rbac/role.yaml` is as much a template as
`<chart>/templates/service.yaml`. Those files are Go templates that render YAML, so a YAML parser
rejects `{{- if }}` before a single rule can run. The chart's own `Chart.yaml` and
`values.yaml` are ordinary documents and stay linted, and a `templates/` directory with no
`Chart.yaml` beside it is not a chart at all.

A staged change to `lefthook.yml`, a native client hook file (`.claude/settings.json`,
`.codex/hooks.json`, `.gemini/settings.json`), the AGY plugin's `hooks.json` or guard copy
under `.agents/plugins/praetor/`, anything under `.config/lefthook/`, `.config/agent/` or
`.config/semgrep/`, or one of the two hook test scripts runs the harness self-tests
(`.config/lefthook/scripts/checks.py`): `lefthook validate`, `test_hooks.py`,
`test_security_scope.py`, `test_ci_scope.py`, `test_checkpoint.py`, `scripts/test_checkpoint_hooks.py`, and
`scripts/test_praetor_hook.py`. The last one runs the tracked agent-hook strings through
`sh -c` against the skew guard `.config/agent/hooks/praetor_hook.py` and its AGY plugin copy
([Agent hooks](agent-hooks.md#rollout-engine-skew-never-blocks-a-client)). `make hooks-test`
runs the same scripts.

`test_hooks.py` runs as eight commands, `--part=1/8` to `--part=8/8` (`SELF_TEST_PARTS` in
`checks.py`). Three commands run at a time and each may take 600 seconds. As one command the
suite could not end inside that bound on Windows. The `SuiteParts` cases of `test_hooks.py`
check that the parts hold every test once. Without `--part` the script runs the whole suite.

The entire `/.workingdir/` directory is private, Git-ignored workstation state.
Git metadata checks reject staged additions and changes beneath it, including
forced staging and submodule entries, before exporting the index. Push checks
inspect every outgoing commit, so adding a private file and removing it in a later
commit still blocks publication. The history scan is bounded to 1,000 commits;
an unknown baseline selects the full reachable history, and exhaustion fails.
Removing previously tracked entries is allowed and preserves local
files when done with `git rm --cached`. Previously published content remains in Git
history. Put cluster connection guides and backend notes in this ignored directory;
publish only reviewed, sanitized documentation under `docs/`.
The root `.dockerignore` also excludes this directory and Git history from local
container builds; Docker applies its [build-context ignore rules](https://docs.docker.com/build/concepts/context/#dockerignore-files)
separately from Git.

## Linter version floors

`shellcheck`, `actionlint`, `hadolint` and `yamllint` run by name from `PATH`, so the hook
checks each one before it trusts its verdict. `.config/lefthook/tool-floors.txt` declares
them, one line per linter in the shape of the `requirements` files beside it:

| Line | The hook requires |
| :--- | :--- |
| `tool>=version` | the linter, at that version or newer |
| `tool` | the linter, at any version |

A floor needs a source in this repository, and each line's comment names it: the
`actionlint` release `.github/actionlint.yaml` measures against, the `shellcheck` release
`.github/workflows/portability.yml` installs and the `yamllint` pin in
`.config/hook-lint/requirements.in`. `hadolint` has no floor. No workflow, container image
or configuration file here installs it or names a version of it, and a version taken from
one workstation would refuse contributors on another without evidence that the verdict
on the root `Dockerfile` differs.

Before any linter runs, `file_checks` (`.config/lefthook/scripts/checks.py`) passes the
linters with files to check to `require_floors` (`.config/lefthook/scripts/toolchain.py`),
which reads each floored one's `--version` in one process bounded to 30 seconds. The commit
or push is refused, with the requirement and the floors file named, when a linter:

- is not installed or does not start;
- prints no version the policy reads, such as an `actionlint` built from an untagged
  checkout, which prints `(devel)`;
- is older than its floor.

A newer release passes: a floor is the oldest version the tree's verdict is known to hold
with, not a pin. A linter is probed only when a file of its type is staged or pushed, so a
missing `hadolint` blocks a commit that stages a `Dockerfile` and no other. A linter the hook
runs without a line in the floors file fails the same way, as does a floors file that is
unreadable or holds a line in any other shape.

```text
praetor hooks: shellcheck >= 0.11.0 is required (.config/lefthook/tool-floors.txt): the shellcheck on PATH is 0.9.0. Restore: download shellcheck v0.11.0 for your platform from https://github.com/koalaman/shellcheck/releases; read-back: shellcheck --version
praetor hooks: hadolint is required (.config/lefthook/tool-floors.txt, any version): it is not on PATH. Restore: install hadolint from a system package or https://github.com/hadolint/hadolint/releases; read-back: hadolint --version
```

Each refusal keeps the requirement first and appends a `Restore:` line from the shared
`missing_tool_line` helper in `.config/lefthook/scripts/common_tools.py`. Its restore table covers
linters without Go module pins:

| Tool | Restore guidance |
| :--- | :--- |
| `actionlint` | `go install github.com/rhysd/actionlint/cmd/actionlint@v<floor>` |
| `yamllint` | `<python> -m pip install --require-hashes -r .config/hook-lint/requirements.txt` |
| `shellcheck` | Download the platform's release at `v<floor>` from <https://github.com/koalaman/shellcheck/releases>. |
| `hadolint` | Install a system package or a platform release from <https://github.com/hadolint/hadolint/releases>. |

`<floor>` comes from `tool-floors.txt`; `<python>` is the interpreter running the hook.
Run the pip restore from the checkout root in the Python environment used for hooks.
Lefthook and the Go scanners retain the repository pins described above. A tool without
a restore-table entry receives generic guidance naming itself and `tool-floors.txt`.

The `ToolFloors` cases in `.config/lefthook/scripts/test_hooks.py` cover each outcome and
replay the version readers against the linters installed on the host. The
`HookToolFloorSources` cases in `scripts/test_portability_selftest.py` hold each floor to its
source: they fail when the `yamllint` pin or the `shellcheck` release falls below its floor,
when `.github/actionlint.yaml` measures against another `actionlint` release than the floor,
and when a workflow or the development container starts to name `hadolint` while its line
still declares no floor. To raise a floor, change its line together with the source its
comment names.

The `HookToolRestores` cases plant a `PATH` without both `actionlint` and `lefthook`,
check every linter's restore guidance, and exercise an `actionlint` stub below and at its
floor. A changed floor fixture ensures restore versions follow the file.

One reader serves every requirement line (`requirement` in `toolchain.py`): the floors file
and the hash-locked lint lock that `scripts/test_emitted_hook_lint.py` installs from are
parsed by it, and `stated_version` is the one version probe behind the linters, the
interpreter and `make`.

## The interpreter the hooks run

No hook command names a Python interpreter, and no environment variable selects one. Every
job in `.config/lefthook/praetor.yml` and the pre-push script start their hook through
`.config/lefthook/python.sh`, which tries a fixed list of candidates in order and runs the
first that proves itself:

| Candidate | Where it is the interpreter |
| :--- | :--- |
| `python3` | the name Linux and macOS give Python 3 |
| `python` | the command an install on Windows provides |
| `py -3` | the `py` launcher an install on Windows provides, asked for Python 3 |

The Windows commands are the ones
[Using Python on Windows](https://docs.python.org/3/using/windows.html) lists.

A candidate proves itself by running a one-line program that prints its version, and the
launcher accepts it only when the answer is Python 3 at 3.10 or newer, the release
`.config/hook-lint/requirements.txt` is compiled for. Finding a file of that name is not
proof. Windows 10 and 11 put `python3.exe` and `python.exe` on the user's `PATH` as App
Execution Aliases for the Microsoft Store: every `PATH` lookup finds them, and started with
arguments they print `Python was not found` and exit nonzero. Such a candidate, a program
that exits 0 without answering and a Python older than the floor are skipped for the next
one. The proven candidate then replaces the launcher's shell, so the status it returns is
the hook's verdict and nothing else's.

With no candidate left the hook fails with status 127 and names what it tried:

```text
praetor hooks: missing dependency: no Python 3.10 or newer interpreter.
Tried: python3, python, py -3; none answered the version probe.
Install Python 3.10 or newer under one of these names.
```

A variable that named the program a hook starts would turn every gate into a pass once it
named a program that exits 0, so none is read. `test_no_variable_selects_the_interpreter`
and `test_no_variable_takes_a_hook_job_off_its_interpreter_or_its_make` set such variables
and require the hook to judge as before.

A hook that starts another Python process, such as the harness self-tests or the command
guard, reuses the interpreter it is running under (`sys.executable`), so a second
interpreter can never run beside the first.

The candidate list exists once per language that needs it and tests hold the copies equal:

| Where | Used by | Held equal by |
| :--- | :--- | :--- |
| `.config/lefthook/python.sh` | every Lefthook job, before any interpreter runs | the two tests below |
| `PYTHON_CANDIDATES`, `PYTHON_FLOOR` and `PYTHON_PROBE` in `.config/lefthook/scripts/toolchain.py` | the report below and `scripts/dev_install.py` | `test_the_launcher_and_the_policy_declare_one_candidate_list`, and `test_candidates_are_tried_in_order_and_held_to_the_floor`, which runs both on the same stand-in programs |
| the `hooks.python` default in `internal/config/operator_sections.go` | the Go checkpoint evaluator ([checkpoint cadence](checkpoint-cadence.md)) | `TestHookLauncherCandidatesAreTheOperatorDefault` in `internal/forge/hook_toolchain_guard_test.go` |

`scripts/dev_install.py` resolves the same list before it installs anything
(`hook_interpreter`, which calls `python_program` in `toolchain.py`). It reports the command
and version the hooks will start under `hook_interpreter` in its install report, stops when
no candidate proves itself, and stores nothing in the environment.

Every line of the launcher ends in a comment sign. `praetorctl adopt` copies the file into
other repositories ([the launcher adoption writes](#the-launcher-adoption-writes)), where a
checkout under `core.autocrlf` may give it CRLF line endings, and a shell reads a carriage
return as part of the last word of a line; behind a comment sign it is part of the comment
(`test_a_crlf_checkout_of_the_launcher_runs_the_hook`).

To see what a host provides, run the declared-toolchain report. It resolves the interpreter
and `make` from their candidates, looks up each program the hooks start by name and reads
each floored linter's version:

```bash
python3 -B .config/lefthook/scripts/toolchain.py
python3 -B .config/lefthook/scripts/toolchain.py --require python,make,sh,shellcheck,yamllint
```

Each declared tool gets one line. Without `--require` the run always exits 0 and a tool that
is missing is reported as `not asserted` with the message a hook would give; with it, a named
tool that is unusable is reported as `UNUSABLE` and the run exits 1. The Platform Neutrality
job runs the second form on every leg before the harness self-tests
([HISS-21](../standards/hiss-21-platform-neutrality.md#enforcement-in-this-repository)).

The `HookInterpreter` cases in `.config/lefthook/scripts/test_hooks.py` cover the launcher,
and `test_a_hook_job_refuses_stand_ins_for_its_interpreter_and_its_make` drives a real
Lefthook job with stand-in programs first on `PATH`. The agent-client registrations
(`.claude/settings.json`, `.codex/hooks.json`, `.gemini/settings.json`) still name `python3`
themselves; see [agent hooks](agent-hooks.md).

### The launcher adoption writes

The `lefthook.yml` that `praetorctl adopt` writes starts its two checkpoint jobs through the
same launcher. Adoption copies `.config/lefthook/python.sh` from the `--lock-source-root`
bundle with the checkpoint scripts (`checkpointBundle` in `internal/adopt/checkpoint_modules.go`), and
each job runs `sh .config/lefthook/python.sh -B .config/lefthook/scripts/checkpoint.py ...`
(`lefthookPythonCommand` in `internal/adopt/hooks.go`).

The generated line holds a script path and plain arguments, with no quote and no expansion.
Lefthook's Windows executor hands a run line to `sh -c` inside one pair of double quotes
without escaping the quotes in it, so a rule stated inline with a quoted variable would lose
its quotes there and split an interpreter path that holds a space.
`TestLefthookPythonCommandStartsTheBundledLauncher` refuses any such character in the line,
and `TestLefthookPythonCommandRunsTheHookThroughTheLauncher` runs it through `sh`, also with
a CRLF copy of the launcher.

A `lefthook.yml` from an earlier release, whose checkpoint jobs named `python3`, is migrated
on the next adoption from a source bundle, and the launcher is installed in the same run
(`TestAdopt_Boundary_Python3ByNameRenderingMigratesToTheLauncher`). A source root without the
launcher installs no part of the bundle and enables no checkpoint job
(`TestCheckpointLauncher_Negative_SourceWithoutItInstallsNothing`).

### The modules of the checkpoint scripts

`checkpoint.py` and `common.py` hold the entry points and import the rest from modules beside
them. An adopter's Codacy reports a file of 500 lines of code or more, and an adopter cannot
change a file Praetor writes, so every Python script of the checkpoint bundle stays below that
number (`TestRenderedPythonScriptsFitTheCeiling` in `internal/adopt/checkpoint_modules_test.go`).
Adoption also writes `block_evasion.py`, which is still longer; the same test names it as the
one exception, with the most lines it may hold. `shell_words.py` is the first part split from it.

A repository that keeps an older `checkpoint.py` and `common.py` needs none of these modules.
Adoption activates its Git hooks when every file the kept scripts import is there
(`TestCheckpointFilesPresent_NeedsWhatTheScriptsImport`).

| Module | Holds |
| --- | --- |
| `common_tools.py` | the hook error and the restore line for a missing tool |
| `common_process.py` | the one process start, its limits and how it is stopped |
| `common_gitenv.py` | the environment a Git call gets |
| `common_session.py` | which session touched which linked worktree |
| `checkpoint_base.py` | the planner's bounded Git and forge calls |
| `checkpoint_policy.py` | reading and checking the policy |
| `checkpoint_tree.py` | the dirty state and the linked worktrees |
| `checkpoint_landed.py` | whether a branch has landed |
| `checkpoint_publication.py` | the remote, the pull request and its checks |

Adoption installs all of them with the two scripts, each before the file that imports it
(`checkpointBundle` in `internal/adopt/checkpoint_modules.go`).

If adoption stops between script updates, the planner can report that `common.py` lacks
`capture_result`. Resolve the original write error and rerun `praetorctl adopt` with the same
verified source root to refresh the bundle. See `test_old_common_reports_incompatible_checkpoint_bundle`
in `.config/lefthook/scripts/test_checkpoint.py`.

An unedited `checkpoint.py` from an earlier release is refreshed on the next adoption, because
every text a release shipped is recorded with its digest (`priorCheckpointDigests` in
`internal/adopt/checkpoint.go`, reproduced by `internal/adopt/testdata/checkpoint`). A change
to the script records its new digest in the same change. The current script judges a re-run of
a hosted check by its latest run on the head, and on a draft reads a hosted gate's failure that
carries exactly the draft annotation as `draft_pending` rather than `failed`, and defers inside a
detached job that has neither a push transport nor a forge token;
[checkpoint cadence](checkpoint-cadence.md#detached-jobs-that-cannot-publish) states these rules.

## The engine the hooks run

Every governance job of the generated `lefthook.yml` and the fallback `pre-commit` hook run
`sh .config/lefthook/engine.sh <arguments>` instead of a `praetorctl` found on `PATH`
(`lefthookGovernedCommand` in `internal/adopt/hooks.go`; the script is
`engineLauncherScript` in `internal/adopt/engine_launcher_script.go`, installed by `praetorctl adopt`).
The `commit-msg` job reaches it through its script (`commitMessageScript` in
`internal/adopt/commit_message_script.go`).
A newer binary on `PATH` therefore never judges a repository that pins an older engine: the hook runs the engine
the repository declares, the one its hosted Standards job installs.

**The pin** is the value of `PRAETOR_REF` declared in any file under `.github/workflows`, as
`PRAETOR_REF: <ref>` or `PRAETOR_REF=<ref>`, a `PRAETOR_COMMIT` value that is exactly 40
lowercase hexadecimal characters, or the `uses:` reference of `praetor-adopt`
(`uses: tekmora/praetor/.github/actions/praetor-adopt@<ref>`) or a reusable workflow under
`tekmora/praetor/.github/workflows/` (quotes, a trailing comment and CRLF line endings
are read past). A ref is a commit id of 7 to 40 hexadecimal digits or a full release tag such as
`v1.2.3` (a tag without patch digits like `v1` or `v1.2` moves under `go install`, and a branch
name moves, so they are no pin). A non-pin `uses:` ref such as `@main` is treated as unpinned (running
the engine on `PATH`). A `PRAETOR_COMMIT` value that is not a full lowercase commit is named in a
note and ignored. Declaring two different pin values across `PRAETOR_REF` and `PRAETOR_COMMIT`
fails closed; declaring the same value through both names is one pin.

**The cache** is `${XDG_CACHE_HOME:-$HOME/.cache}/praetor/engine/<pin>`, one directory per pin.
The first hook run with a pin that is not cached installs it:

```sh
GOBIN=<cache>/<pin> go install github.com/cordanaLLM/praetor/cmd/standardsctl@<pin>
```

The install goes through a scratch directory whose files are renamed into place, so an interrupted run leaves no
half-written engine and parallel jobs on a cold cache cannot remove each other's engine
(`TestEngineLauncher_Boundary_ConcurrentColdInstalls`), and it is bounded by `PRAETOR_ENGINE_INSTALL_TIMEOUT` seconds (default
300, must be an integer >= 1). Later runs find the cached binary and install nothing. Changing the pin selects, and
installs when needed, another directory; old directories stay until you delete them.

**Without a pin** the hook runs the binary on `PATH`, `praetorctl` before `standardsctl`, as
before, and prints `praetor hooks: no PRAETOR_REF pin or full PRAETOR_COMMIT pin under
.github/workflows; running the engine on PATH: <path>` on standard error.

**It never falls back.** A pin that is unusable, declared twice with different values, an unreadable workflow file, or an install that
cannot complete (no Go toolchain, no network, a timeout) fails the hook with one message
that names the pin, the cache directory and the command that fixes it, for example:

```text
praetor hooks: installing the engine pinned by PRAETOR_REF=492a00f930e1 (declared in .github/workflows/standards-gate.yml), engine cache /home/me/.cache/praetor/engine/492a00f930e1 failed (exit 1, timeout 300 seconds); run: GOBIN=/home/me/.cache/praetor/engine/492a00f930e1 go install github.com/cordanaLLM/praetor/cmd/standardsctl@492a00f930e1
```

The launcher is a POSIX shell script that runs under Git Bash on Windows, and every line ends
in a comment sign for the reason given for the [Python launcher](#the-launcher-adoption-writes).

Generated `Makefile`s and adopted `Makefile`s include `.config/praetor/engine.mk` when the hook launcher is installed or planned,
a Praetor-managed file that resolves `$(PRAETORCTL)` through `.config/lefthook/engine.sh`
and provides the `praetor-engine-path` target, aligning Make targets and hooks with the repository's pinned
engine (#906, HISS-19). Adoption installs the launcher and `engine.mk` (and offers the include) independently
of whether it writes `lefthook.yml`: when a repository keeps its own `lefthook.yml`, adoption leaves that
configuration untouched and unactivated, installs the launcher and `engine.mk`, and reports that the kept
hook file does not call the launcher yet, naming the command prefix `sh .config/lefthook/engine.sh <args>` to use (#1172).
To avoid becoming Make's default goal when included before the first target,
`engine.mk` guards `praetor-engine-path` by saving `$(.DEFAULT_GOAL)` before the rule and restoring it afterward.
For an adopter-owned `Makefile`, adoption inserts
`-include .config/praetor/engine.mk` near the top (after leading comments), leaving existing rules in place.
Because the first `?=` assignment wins in Make, any later fallback assignment becomes a
no-op without needing to recognize or edit existing verification blocks. When `engine.mk` is installed or planned,
an adopter's assignment using `:=`, `::=`, `=`, `!=`, `+=`, or `define` is respected and reported as a warning naming the line,
and an assignment using `?=` is shadowed by `.config/praetor/engine.mk` and is reported as a warning advising `:=` or `=` to override.
Where `engine.mk` is neither installed nor planned (such as when `git-hooks` is declined), neither warning is emitted.

**One pin reader.** `.config/lefthook/engine.sh` is also a standalone entry point: an adopter
`Makefile` target or script runs `sh .config/lefthook/engine.sh <arguments>` from the repository
root to get the same pin resolution, cache and refusals as the hooks, and needs no second reader
of `PRAETOR_REF` and `PRAETOR_COMMIT`. When a recipe or rule needs the binary path directly, `--print-path` prints
only the path of the resolved binary, which `.config/praetor/engine.mk` uses:

```makefile
-include .config/praetor/engine.mk
```

Tests (`internal/adopt/engine_launcher_test.go` and `internal/adopt/engine_makefile_test.go`): `TestEngineLauncher_Positive_PinnedEngineWinsOverPath`
runs stub binaries that print their identity with a different `praetorctl` first on `PATH`;
`TestEngineLauncher_Positive_InstallsOncePerPin`, `TestEngineLauncher_Negative_UninstallablePinFailsClosed`,
`TestEngineLauncher_Negative_NoGoToolchainFailsClosed`, `TestEngineLauncher_Boundary_InstallTimeout`,
`TestEngineLauncher_Negative_UnusablePinsFailClosed`, `TestEngineLauncher_Negative_ConflictingPinsFailClosed`,
`TestEngineLauncher_Positive_UsesRefPinsEngine`, `TestEngineLauncher_Boundary_NonPinUsesRefRunsOnPath`,
`TestEngineLauncher_Negative_UnreadableWorkflowFailsClosed`, `TestEngineLauncher_Positive_PrintPath`,
`TestEngineLauncher_Negative_PrintPathFailsClosedOnUnusablePin`, `TestEngineLauncher_Boundary_InstallTimeoutZeroFailsClosed`
and `TestEngineLauncher_Boundary_NoSleepSurvivesInstall` cover the cache, the pin sources, `--print-path` and the refusals;
`TestEngineLauncher_Boundary_NoPinKeepsPathBehaviourAndSaysSo` the unpinned case;
`TestEngineMakefile_Positive_KeptCustomLefthookInstallsLauncherAndEngineMk`,
`TestEngineMakefile_Positive_KeptCustomLefthookCallingLauncherOmitsPrefixHint`,
`TestEngineMakefile_Negative_KeptCustomLefthookWithDeclinedGitHooksGetsNeitherFile`,
`TestEngineMakefile_Boundary_KeptCustomLefthookKeepsEditedLauncherWithWarning`,
`TestEngineMakefile_Boundary_KeptCustomLefthookCommentOnlyMentionGetsPrefixHint` and
`TestEngineMakefile_Positive_OverrideWarningPresentWithEngineMkAbsentWithout` cover kept hook configurations and conditional override warnings (#1172).

## The make the hooks run

The hooks need GNU Make on every platform. `pre-commit`, `commit-msg`, `pre-push` and the
`post-*` hooks build the repository's CLI through the `hook-cli` Make target before they run
it (`cli`, `refresh` and `refresh_install` in `.config/lefthook/scripts/hooks.py`), and a
strict push runs the `state-audit` target (`source_checks` in `checks.py`). They pass
`--always-make` and `--no-print-directory`, which are GNU Make options.

All four calls take the program from `make_program` (`.config/lefthook/scripts/toolchain.py`).
It tries `make`, then `gmake`, then `mingw32-make`, skipping a name that is not on `PATH`,
and uses the first whose `--version` output begins with `GNU Make`. `gmake` is the name GNU
Make has where `make` is another make, as on the BSDs; `mingw32-make` is its name on a MinGW
host. A candidate that exits 0 without stating GNU Make is skipped like one that fails, and
no environment variable selects the program, for the reason given for the interpreter.

Before the CLI is built, `pre-commit` has already run the environment guard, read the staged
paths and checked the index for private state. When no candidate proves itself, the hook
stops at that point, before the CLI is built and before any check that needs it:

```text
praetor hooks: missing dependency: GNU Make, which builds the CLI the hooks run (the hook-cli target). Tried: make (not on PATH); gmake (not on PATH); mingw32-make (not on PATH)
```

Nothing is skipped in that case. A hook that cannot build the CLI would run a stale binary
or none, so a missing `make` refuses the commit or push and says what was tried.

The declared-toolchain report above prints the GNU Make version and the path the hooks would
run. The Platform Neutrality job requires it on every leg before the self-tests; no leg
installs it, each uses the one its image carries
([HISS-21](../standards/hiss-21-platform-neutrality.md#the-hook-toolchain-is-declared-and-the-matrix-asserts-it)).
The `HookMake` cases in `.config/lefthook/scripts/test_hooks.py` cover the resolution, and
the Lefthook job test named above puts stand-ins for all three names first on `PATH`.

## The lefthook.yml adoption writes

`praetorctl adopt` writes a root `lefthook.yml` (`buildLefthookYAMLFor` in
`internal/adopt/hooks.go`). Its governance jobs are the same in every repository:
`compile-context --verify` and `audit --offline` before a commit, `state sync` and the dedupe
cadence after one, and `flavor audit`, `audit` and `gate run` before a push (see
[Offline before a commit, online before a push](#offline-before-a-commit-online-before-a-push)).
The Rust jobs follow the languages the adoption verification plan detects from root markers. Go
jobs are always scaffolded, and discover tracked modules when the hook runs, so adding a nested
module does not require re-adoption:

| Detected | Pre-commit jobs | Pre-push jobs | Each runs only where |
| --- | --- | --- | --- |
| Tracked Go modules (`go.mod` at any discoverable depth) | `gofmt` (`gofmt -w` on staged files), `govet` (`sh .config/lefthook/engine.sh go vet`, one `go vet ./...` per tracked module) | `security` (`sh .config/lefthook/engine.sh security govuln`, one symbol-level scan per tracked module; passes with "no tracked Go modules" where there is none, without needing `govulncheck`, and skips a module without Go packages; for any other it fails and names the install command where the scanner is missing) | Go files are staged for `gofmt`/`govet`; the engine discovers modules at hook time |
| Rust (`Cargo.toml`) | `rustfmt` (`cargo fmt --all --check`), `clippy` (the gate's own `cargo clippy --workspace --all-targets -- -D warnings`, `gating.CargoClippyArgs`) | none: `gate run` runs `cargo audit` for a `Cargo.lock` | Rust files are staged and the root holds `Cargo.toml` |
| no Rust marker | the Go jobs plus governance jobs | the Go security job plus governance jobs | Go jobs statefully skip when Git tracks no discoverable module |

Any other detected language, such as Python, gets the Go and governance jobs; Go discovery happens
when the hook runs rather than when adoption runs. The header comment names the language jobs the
file carries. Tests:
`TestAdopt_Positive_LefthookJobsFollowDetectedLanguages` and
`TestAdopt_Boundary_LefthookJobsForUnknownAndJoblessLanguages` in
`internal/adopt/lefthook_languages_test.go`, and the `TestCargoJobs_*` and `TestGoModuleJobs_*`
cases in `internal/adopt/hooks_gomod_test.go`, which run the job lines against stub tools.

A root that carries `REUSE.toml` or `.reuse/dep5`, in a repository that does not decline
`reuse-gate`, also gets a `reuse-lint` pre-commit
job (`reuseLintCommand`): `reuse lint` with reuse 6, the major of the
[image the hosted REUSE gate](licensing-gates.md#the-pinned-image) adoption writes beside it runs
([what adoption scaffolds](../adoption.md#what-adoption-scaffolds-automatically)). It skips,
saying why, where reuse is not installed or the root has lost both markers, and fails on another
reuse major, naming the major it needs and the hosted workflow. A `lefthook.yml` adoption wrote before the root gained or lost the
markers is migrated without `--force`, keeping its checkpoint jobs.
`TestReuseLintCommand_RunsTheLintAtThePinnedMajor` in `internal/adopt/reuse_gate_test.go` runs
the line against a stub reuse, and `TestReuseLintCommand_Negative_UnlabelledFileFailsTheJob`
against the installed one.

The pre-push `gate` job runs `gate run --path=. --admit-unsupported` (`prePushGateArgs`). A root
with neither `go.mod` nor `Cargo.lock`, such as a Meson, CMake, npm or Python repository, gets no
receipt, because the gate runs no toolchain for it: the job runs every other stage, names the
languages it could not verify and admits the push instead of refusing every one. Where such a root's
makefile declares `verify-all`, the job runs it first, and a failing `verify-all` refuses the push
([A declared `verify-all` runs where no toolchain stage applies](adoption-verification.md#a-declared-verify-all-runs-where-no-toolchain-stage-applies)).
A root with either marker still fails the job when its toolchain stages did not run
([The pre-push hook admits languages the gate has no runner for](adoption-verification.md#the-pre-push-hook-admits-languages-the-gate-has-no-runner-for)).
`TestLefthookGate_Positive_PrePushGateAdmitsUnsupportedLanguages` in
`internal/adopt/lefthook_gate_admit_test.go` runs the job line against a stub.

The `rust-systems` and `rust-library` flavors describe this setting as pre-commit clippy and
rustfmt enforcement, and `flavor audit` holds it to that: `lefthook.yml` satisfies it only when its `pre-commit` run
lines call `cargo fmt` (or `rustfmt`) and `cargo clippy`, in the commands map or a jobs list
(`validRustLefthook` in `internal/flavor/lefthook_setting.go`, tests in
`internal/flavor/lefthook_setting_test.go`). The other flavors accept any non-empty mapping.

An existing `lefthook.yml` is classified before anything is installed (`classifyLefthookConfig` in
`internal/adopt/lefthook_identity.go`):

- **A current rendering** for the repository's languages is verified and activated. A CRLF
  checkout of one is verified and kept without `--force`, and rewritten with its LF bytes under
  `--force`, since activation trusts only those. The rendering without checkpoint jobs gains them
  once the checkpoint lifecycle is installed; the one with them is kept by a run that did not
  install the lifecycle (`internal/adopt/lefthook_keep_test.go`).
- **An earlier rendering** listed in `priorLefthookDigests`, reproduced by
  `internal/adopt/testdata/lefthook/`, is migrated to the current one on a plain run and
  activated. The list holds the two renderings that carried the Go jobs into every repository,
  so those adopters get the jobs of their own languages without `--force`
  (`TestAdopt_Negative_GoEveryRepositoryRenderingMigratesToCargoJobs`). It also holds the
  renderings whose pre-commit audit still read the forge, one per language set with and without
  checkpoint jobs, so those adopters get `audit --offline` before a commit on a plain run
  (`TestAdopt_Boundary_OnlinePreCommitAuditMigratesWithoutForce`), and the renderings whose `gate`
  job ran without `--admit-unsupported`, so a Meson repository's pushes stop being refused on a
  plain run (`TestAdopt_Boundary_StrictPrePushGateMigratesWithoutForce`), the renderings whose
  `security` job demanded `govulncheck` in a repository without a `go.mod`
  (`TestAdopt_Positive_PriorLefthookMigratedAndActivated`), and the Go renderings
  whose `security` job ran `govulncheck ./...`, so a Go repository gets the vulnerability gate on a
  plain run (`TestAdopt_Boundary_PlainGovulncheckMigratesWithoutForce`).
- **Any other file** is the repository's. It is kept byte for byte, `--force` included, and not
  activated. The audit judges what the kept file runs
  ([the hook runner the audit accepts](#the-hook-runner-the-audit-accepts)).
  The skip names the generated jobs the file lacks and the jobs it adds, or says the file does not
  parse as a YAML mapping. A file that extends `.config/lefthook/praetor.yml` is reported as the
  canonical policy instead. Beside a kept file adoption writes only the checkpoint files that
  are absent and refreshes none (`TestAdopt_Negative_ForeignLefthookKeptWithAndWithoutForce`,
  `TestAdopt_Positive_ForceKeepsAdopterExtendsLefthook`,
  `TestAdopt_Boundary_UnparsableLefthookKeptAbsentCreated`,
  `TestAdopt_Positive_KeptLefthookGetsOnlyAbsentCheckpointFiles`).

To regenerate a kept file, remove `lefthook.yml` and re-run adopt, or merge the named jobs by
hand and run `lefthook install`. After changing the template, record the rendering it replaced:
copy it under `internal/adopt/testdata/lefthook/` and add its digest to `priorLefthookDigests`
(`TestPriorLefthookDigests_Positive_ReproducedByFixtures`).

### Offline before a commit, online before a push

The two audit jobs differ on purpose (`preCommitAuditArgs` and `prePushAuditArgs` in
`internal/adopt/hooks.go`):

| Job | Command | Reads the forge |
| --- | --- | --- |
| `pre-commit` `hiss-audit`, and the fallback pre-commit hook | `praetorctl audit --offline` | never |
| `pre-push` `audit` | `praetorctl audit` | when the [live Actions checks](actions-live-checks.md) can run |

A commit reads files only, so it never waits on the network and never fails on a forge
setting. A push runs the live Actions checks when the `origin` remote names the manifest's
repository on github.com and a token is found. That costs up to 130 GitHub API requests: two
for the workflow permissions, and one or two for each of at most 64 workflows. Each request is
bounded at 15 seconds and all of them together at three minutes. Without `GITHUB_TOKEN` or
`GH_TOKEN` the audit also runs `gh auth token` once. A push whose live workflow permissions
have drifted from `overrides.actions` is refused until the setting the verdict names is fixed.
`make verify-all` and CI run the online audit too; whether it reaches the forge there depends
on the token they provide. Tests: `TestLefthookAudit_Positive_PreCommitOfflinePrePushOnline`
in `internal/adopt/lefthook_audit_offline_test.go`.

## The hook runner the audit accepts

Unless `.standards.yaml` lists `git-hooks` in `adoption.decline`, `praetorctl audit` requires
two things in a Git checkout: a hook runner's configuration, and a `pre-commit` hook that this
runner installed. Both checks live in `internal/adopt/hook_runner_audit.go`:

- `AuditGitHookConfig` checks the configuration. `praetorctl audit` and `standards_audit` both
  run it. It judges [lefthook's main configuration](#what-lefthookyml-has-to-run) as verified,
  unverified or missing, and accepts a `.pre-commit-config.yaml` that runs both praetor commands (see below).
- `AuditInstalledGitHook` checks the installed hook. Only `praetorctl audit` runs it, and not in
  CI, which installs no hooks. In CI the audit prints the runner and the configuration file it
  verified instead, or the warning about one it could not verify.

An absent `pre-commit` hook fails with `[FAIL] hooks-not-installed:`, followed by the
hook path and activation advice. The id is `HooksNotInstalledRuleID` in
`internal/adopt/hook_runner_audit.go`; `TestAuditInstalledGitHook_Negative_NotInstalled`
in `internal/adopt/hook_runner_audit_test.go` verifies that a diagnostic reader extracts it.

Adoption writes `lefthook.yml` and never a pre-commit framework configuration. The hook is the one
in the managed hooks directory, `<git-common-dir>/hooks`, which every linked worktree shares.

`core.hooksPath` moves every hook git runs, so a value that leaves this directory skips the
hooks installed for the repository: `/dev/null` skips them all, and a directory elsewhere runs
whatever it holds. The audit therefore fails when `core.hooksPath` is set at any scope git reads
for the repository (system, global, local, worktree, and the `git -c` values that
`GIT_CONFIG_PARAMETERS` or `GIT_CONFIG_COUNT` hand the audit's own process) to a value that does
not name the managed hooks directory, even when that
other directory holds a known runner's hook. A relative value is resolved from the working tree
root, as git resolves it. An existing directory is compared by filesystem identity. A directory
not yet created is compared by its spelling, after the symlinks in its existing parent directories
are resolved on both sides. A checkout reached through a symlink, such as macOS's
`/var -> /private/var`, therefore passes with `.git/hooks` before that directory exists. A value
with a `..` element passes only when it names the existing managed directory, because the
operating system applies `..` after any symlink before it. The failure names each such value,
its scope and the file that sets it, and the command that removes it:

- a value in the file that `git config --<scope>` edits:
  `git config --unset-all --<scope> core.hooksPath`;
- a value in another file, one that an `include.path` or `includeIf.<condition>.path` names, or
  `$XDG_CONFIG_HOME/git/config` while `~/.gitconfig` exists: that file, and
  `git config --file "<file>" --unset-all core.hooksPath`. The `--<scope>` form edits one file
  only, `~/.gitconfig` for `--global` when it exists, and cannot remove the value;
- a `git -c` value: the option or the `GIT_CONFIG_PARAMETERS` or `GIT_CONFIG_COUNT` variable
  that passes it.

Where `lefthook.yml` exists and a local or global value from the file `git config --<scope>`
edits is refused, the failure also names `lefthook install --reset-hooks-path`. Lefthook 2.1.14 then unsets the
local and the global value (`unsetHooksPathConfig` in its
[install command](https://github.com/evilmartians/lefthook/blob/v2.1.14/internal/command/install.go))
and installs the hooks.

The rule is `auditHooksPath` in `internal/adopt/hooks_path_audit.go`. Adoption runs the same
rule before it installs a hook. On such a value it reports the audit's finding, fix included, as
an error, and installs no hook, in a dry run too. It no longer installs the hook in the directory
`core.hooksPath` names, where the next audit refused it. When git cannot read a value at all, for
example a `~user` path for a user that does not exist, adoption reports that read failure
instead, and installs no hook either. No supported runner installs anywhere
else: Lefthook 2.1.14 refuses to install while `core.hooksPath` is set globally, or locally to
anything but `.git/hooks`, and the pre-commit framework 4.6.2 refuses while it is set at all.

The audit reads the configuration that is in effect when it runs. A commit made with a one-off
`git -c core.hooksPath=...` override leaves no configuration behind, so CI re-runs the commit
checks over every commit of a pull request ([commit checks CI re-runs](#commit-checks-ci-re-runs)).

The audit recognises a hook by the marker its runner uses to recognise its own file:

| Runner | Marker | Configuration the runner reads |
| --- | --- | --- |
| Lefthook | the `LEFTHOOK` fingerprint Lefthook 2.1.14 checks for (`isLefthookFile`), together with its template's last line, `call_lefthook run "pre-commit"` | `lefthook.yml`, or another main name lefthook loads |
| Praetor's fallback hook, which adoption writes when lefthook cannot install | `# praetor-managed pre-commit hook` (`fallbackPreCommitMarker` in `internal/adopt/hooks.go`) | none: it runs the two commands itself (`buildFallbackPreCommitScript`). The audit judges lefthook's main configuration beside it, see below |
| The pre-commit framework | an ID the framework counts as its own hook's: the `# ID:` line pre-commit 4.6.2 writes, or an earlier template's (`is_our_script` in `pre_commit/commands/install_uninstall.py`) | `.pre-commit-config.yaml`, which must be the file the hook passes as `--config` |

The hook must also be runnable by git's own rule (`is_executable` in git's `run-command.c`).
On Linux and macOS, that means the owner execute bit is set. Windows has no execute bit, so the
file must start with `#!` there. Any other file fails the audit, and the failure names the path,
the file's size and its first line. A hand-written hook that runs the praetor commands also
fails: install the hook with a runner (`lefthook install`, `praetorctl adopt` or
`pre-commit install`).

When both configurations exist, the installed hook decides which one is checked. Lefthook's hook
is judged by what `lefthook.yml` runs, and `.pre-commit-config.yaml` is not read. The fallback
hook runs both commands itself. `praetorctl audit` judges `lefthook.yml` beside it all the same,
because Lefthook's hook takes its place once Lefthook can install one. The framework's hook
is checked against `.pre-commit-config.yaml`, even though `lefthook.yml` exists.
`standards_audit` and CI read no hook. For them a verified `lefthook.yml` passes; beside any
other one a `.pre-commit-config.yaml` that runs both commands passes and is named; without that
the `lefthook.yml` verdict stands.

### What lefthook.yml has to run

The contract: `praetorctl compile-context --verify` and `praetorctl audit` each have a
`pre-commit` job of their own, as the generated file gives them. The audit reads no shell, so it
answers one of three ways (`judgeLefthook` in
[`internal/adopt/lefthook_governance.go`](https://github.com/tekmora/praetor/blob/main/internal/adopt/lefthook_governance.go)):

| Verdict | When | Audit |
| --- | --- | --- |
| verified, `[PASS]` | each command has a job in the form below, or the canonical policy below runs both | passes |
| missing, `[FAIL]` | no job names the command, as described below | fails |
| unverified, `[WARN]` | everything else | passes, exit 0 |

#### The verified form

Only the main configuration says anything under `pre-commit`, and it is YAML or plain JSON. It is
the file lefthook loads: `lefthook.yml`, or without it `.lefthook.yml`, a `lefthook.yml` in
`.config/`, or one of their `.yaml` and `.json` names. Each command has a job of its own:

```yaml
pre-commit:
  commands:
    context-check:
      run: sh .config/lefthook/engine.sh compile-context --verify
    hiss-audit:
      run: sh .config/lefthook/engine.sh audit --offline
```

- The `run` line is one engine call: `sh` or `bash` with `.config/lefthook/engine.sh`, or
  `praetorctl` or `standardsctl` by name, with `compile-context --verify` or `audit`
  (`--offline` allowed). Comment lines, a trailing comment, one closing `;` and redirections to
  descriptor 1 or 2 or to `/dev/null` may stand beside it.
- The job holds only `name`, `run`, `fail_text`, `priority`, `tags`, `skip: false` and
  `only: true`; the hook only `commands`, `jobs`, `scripts`, `parallel`, `piped`, `follow`,
  `exclude_tags`, `fail_on_changes`, `fail_on_changes_diff`, `skip: false` and `only: true`.
- A group has no `run` or `script` key and holds only `name`, `priority`, `tags` and `group`,
  and the group itself only `jobs`, `parallel` and `piped`. It has a name where `exclude_tags` names
  a group by its number, such as `group (0)`.
- The checkout holds the launcher of a Praetor release, where a run line starts it.
- Lefthook does not refuse the hook. It fails every hook under a `min_version` above its own
  version or in another format; the audit asks the `lefthook` on `PATH` for its version, and
  takes 2.2.2 where none answers. It fails a hook with a job, a skipped one too, that is not one
  run line, one script or one group with jobs, and a hook that is `parallel` and `piped`.
- Lefthook can read every value: the audit decodes each hook and the settings of each file as
  lefthook does. One value it refuses, in any hook, fails every hook. A section with a name of its
  own is a hook when one of the files gives it `commands`, `scripts` or `jobs`.
- Each part of a hook has the form that lefthook's own schema documents, the one `lefthook validate`
  judges with: `jobs` is a list of mappings, `commands` a mapping, `fail_on_changes` one of its
  eight values. A key without a value, a text in the `jobs` list beside a job, a text for `skip` or
  `only`, and one plain value in the place of another, such as a number as a tag, are forms that
  lefthook reads as they stand, so they alone cost no hook its verified state, a job left with
  nothing to run apart. What a `skip` or
  `only` says still counts on the job, group or hook of a governance command: a condition such as
  `skip: merge` warns (`limits` in `internal/lefthookconfig/active.go`), `skip: true` and
  `only: false` switch the command off, and a key without a value changes nothing. A `timeout`
  without a unit is no such form: it counts nanoseconds. The pattern in a `ref` of `skip` and `only` is not checked.
- The hook holds at most 512 jobs and 2048 entries, and groups at most 16 deep.

#### No job names the command

A command is missing where no `pre-commit` job names it, and only where all of this holds:

- every file is read, no file but the main one says anything under `pre-commit`, a main file in
  JSONC or TOML says nothing there either, and no file holds `remotes`, `rc`, `lefthook`, a `hooks`
  mapping, from which lefthook fills its own settings as well, or a setting that lefthook's schema does
  not know. Every other setting of lefthook 2.2.2, such as
  `$schema`, `output` or `source_dir`, and `skip_output` of lefthook 1, leaves jobs as they are;
- every `pre-commit` job that may start is one command of `gofmt`, `goimports`, `golangci-lint`,
  `go build`, `fmt`, `mod`, `test` or `vet`, `prettier`, `eslint`, `biome`, `tsc`, `ruff`,
  `black`, `mypy`, `pytest`, `cargo clippy`, `fmt` or `test`, `shellcheck`, `shfmt`, `yamllint`,
  `actionlint`, `markdownlint`, `codespell`, `gitleaks` or `typos` (`engineFreeTools`). The line
  holds no shell operator or variable, no option that hands the tool a program to start (`-exec`,
  `-toolexec`, `-vettool`, `-extld`, `-shellcheck`, `-pyflakes`, `--python-executable`, `--config` of
  `cargo`), and names no
  `templates` entry; lefthook's file placeholders and a closing `&& git add` are allowed;
- nothing else in the hook runs: no group, script, `setup`, `files`, `root`, `env`, `args` or
  condition command, and no key or shape the audit does not read.

What a listed tool runs itself is not looked at. A repository whose `go test` job runs a test
that calls `praetorctl` fails too: give each call a job of its own.

A hook that runs nothing is missing both commands, so an empty or comment-only `lefthook.yml`
fails (#1077).

#### What a verdict advises

A warning or refusal names a step in one case: one file is the whole configuration, and the audit
verifies that file with the jobs the step adds (`internal/adopt/lefthook_repair.go`). The step is
always the same: add the named jobs, with the named run lines, to `pre-commit.commands` of that
file. The run line starts the launcher where the checkout holds one, else `praetorctl`. In a `piped`
hook a job in front of them that fails still blocks the commit before they run. A refusal
also names `adoption.decline` for a repository that owns its hooks.

One file is the whole configuration when there is no `lefthook-local` file, no second main file
such as `.lefthook.yml` beside `lefthook.yml`, no `.pre-commit-config.yaml`, no `extends` or
`remotes` key, no other setting that hides jobs, and no YAML anchor or merge key in the file.

Every other line names the command, the hook, each file in play and this section, and no step.
Lefthook combines several files by rules of its own, so what a change in one of them does depends
on the others. These are the ways to the verified form:

- Give each command its job in the main file, in YAML or plain JSON, and let no other file say
  anything under `pre-commit`. Run `lefthook dump` before and after the change and compare: every
  job that ran before has to be there with the same settings.
- A `skip`, `only`, `exclude` or `files` on the hook holds for the new jobs too. Put it on the
  jobs that need it.
- `rc`, `lefthook`, `remotes`, `hooks`, a setting the audit does not know and an `extends` entry outside
  the repository keep the warning: the audit cannot see what they run.
- For the canonical policy, let no other file say anything under `pre-push`, and copy the scripts
  the line names from this release. The copy replaces your own changes in them, so compare first.
- `praetorctl adopt` renews an unedited file of an earlier release and replaces its run lines.
- A repository that owns its hooks lists `git-hooks` under `adoption.decline`.

A line names every file read, and at most four reasons and 120 characters of a text from the
configuration.

#### Everything else

A warning, which names what stands in the way. Among others: a job that calls the command with a
filter, a condition or other arguments; a redirection to a descriptor other than 1 and 2; a
script, a task runner, a wrapper or two calls in one line; a value that lefthook cannot read, such
as `parallel: bad`; a hook with more than 512 jobs or 2048 list
entries; another file that sets `pre-commit`, also when it only adds a formatter; a file that cannot
be read; a `lefthook-local` file that runs something where there is neither a main
configuration nor a `.pre-commit-config.yaml`; and an unedited file of an earlier release, which
`praetorctl adopt` renews. The warning says nothing about whether the command runs. Remote
configurations are not read, and `LEFTHOOK_CONFIG` and `LEFTHOOK_EXCLUDE` are neither read nor
reported.

#### The canonical policy

A configuration whose `pre-push` starts `pushed-checks.sh` with `runner: sh` and
`use_stdin: true`, as the vendored
[`.config/lefthook/praetor.yml`](https://github.com/cordanaLLM/praetor/blob/main/.config/lefthook/README.md)
does, is verified when that script, `python.sh`, `hooks.py` and the modules it imports
(`checks.py`, `common.py`, `common_gitenv.py`, `common_process.py`, `common_session.py`,
`common_tools.py`, `privacy.py`, `toolchain.py`) hold the text of the running release, with LF or
CRLF line endings, no other file sets `pre-push`, and the command guard has the files it needs, each a
regular file. A guard that reads `shell_words.py` needs that part too, in the text of a Praetor
release. Otherwise it is unverified and the line names the file, or what filters, conditions or hides
the job.

The script starts the command guard first, `.config/agent/hooks/block_evasion.py`. Without that file
every push ends there, and so it does without `shell_words.py` beside a guard of Praetor that reads
this part, or with that part from an earlier release than the guard. A part with a text that no Praetor
release wrote may stop the push, and so may a missing part that a guard of your own names. The audit
does not judge what a guard of your own decides.

A `pre-push/pushed-checks.sh` of your own in another folder that lefthook reads (`source_dir`,
`source_dir_local`, `.lefthook`, `.lefthook-local`, `.config/lefthook-local`) runs beside the canonical
one. A folder of that name in one of these places leaves the policy unverified, because lefthook does
not run the script then. The canonical policy is not the same gate as a `pre-commit` job: it runs at
pre-push and follows the diff. `audit` runs when the push touches Go packages or governance files of a repository with `.standards.yaml`, and never for a
`checkpoint/` branch. `compile-context --verify` runs when the push touches agent context.

An adopter whose vendored copy is older gets a warning that names the scripts that differ.
`praetorctl adopt` does not write them.

A `.pre-commit-config.yaml` counts when its `repo: local` hooks run
`praetorctl compile-context --verify` and `praetorctl audit` at the `pre-commit` stage. Either
binary name counts, bare or by path, and `args` are appended to `entry`. If a hook sets no
`stages`, it takes `default_stages`, and if that is unset too, the hook runs at every stage.
`commit` is the old name for `pre-commit`. The file is read through `config.ReadYAMLDocument`,
which refuses a second document and duplicate keys. A configuration that passes:

```yaml
repos:
  - repo: local
    hooks:
      - id: praetor-compile-context
        name: praetorctl compile-context --verify
        entry: praetorctl compile-context --verify
        language: system
        pass_filenames: false
        always_run: true
      - id: praetor-audit
        name: praetorctl audit --offline
        entry: praetorctl audit --offline
        language: system
        pass_filenames: false
        always_run: true
```

Tests: `internal/adopt/hook_runner_audit_test.go` covers each runner's hook (positive), the
placeholder and the other hooks the audit refuses (negative), and both configurations together,
`core.hooksPath` and the Windows rule (boundary). `internal/adopt/hooks_path_audit_test.go`
covers the `core.hooksPath` rule: `/dev/null`, a directory outside the repository, one inside
the working tree and one beside the managed directory fail, each holding lefthook's hook, and so
do global, environment, included and `$XDG_CONFIG_HOME/git/config` values; an unset value and the
managed directory pass, under a symlinked checkout path too, before that directory exists. It
also runs the printed fix for an included value and an XDG one, and checks where the
`--reset-hooks-path` hint appears. The `TestAdopt_Hooks_Negative_*HooksPath*` tests in `internal/adopt/adopt_test.go` check
that adoption refuses the same values with the same finding as the audit that follows it.
`internal/adopt/precommit_config_audit_test.go`
covers the configuration rules. It also checks the hooks that `lefthook install` and
`pre-commit install` write, wherever those tools are on `PATH`.
`internal/adopt/lefthook_repair_test.go` covers what a verdict advises: each step is written into
its file, verified, and run before and after with the `lefthook` on `PATH`; every other state
names its files and no step.
`TestAudit_Boundary_HooksGate` and `TestAudit_Positive_PreCommitFrameworkRunner` in
`cmd/standardsctl/audit_cmd_test.go` and `TestServerAuditHookRunner_PreCommitFramework` in
`cmd/standards-mcp/audit_decline_test.go` run the same rules through both audits.

## Commit checks CI re-runs

The hooks prove nothing about a commit made without them: a one-off `core.hooksPath` override,
`--no-verify`, or a configuration the audit only reports afterwards. On every pull request, CI
therefore re-runs each commit check that needs nothing but the commit, over every commit of the
pull request (`.github/workflows/ci.yml`, the two steps after the documentation drift check):

| Hook check | Re-run in CI by | Test |
| --- | --- | --- |
| `commit-msg`: a conventional subject (`build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`, `revert`, `style` or `test`, an optional scope and `!`), or a subject Git wrote for a merge or a revert | `praetorctl forge check-commits --base=origin/<base> --head=HEAD` | `TestForgeCheckCommits_Negative_SubjectBreaksPolicy` |
| `commit-msg`: the HISS-14 `Migration:` footer on a breaking change | the same command | `TestForgeCheckCommits_EnforcesBreakingMigrationFooter` |
| `commit-msg`: closing keywords (`close`, `fix`, `resolve` and their forms, as GitHub lists them) are resolved in CI; issues pass, pull requests opened by the checked pull request author pass, and pull requests opened by anyone else fail unless a `Closes-own: <reference>` line marks the closure as intended. Offline, `#N` and `owner/repo#N` warn because only CI can resolve them; `/pull/` and `/pulls/` URLs fail immediately. | the same command; `praetorctl forge validate-pr` applies the same function to the pull request body | `TestClosingKeywords_OnlineResolution` |
| `commit-msg`: the DCO sign-off | `scripts/dco_check.sh` in `.github/workflows/compliance.yml` | `scripts/test_dco_check.py` |
| `refactor:` commits: REF-02 refuses changed assertion lines or removed test functions; REF-01 runs touched Go package tests at that commit | pre-push runs `praetorctl forge refactor-check --base=<base> --head=<head>` without test execution; CI runs the same range with `--run-tests` | `TestForgeRefactorCheck_*` |
| `pre-commit`: whitespace errors and conflict markers (`git diff --cached --check`) | `python3 -B .config/lefthook/scripts/hooks.py commits origin/<base>`, which runs `git log --check` over the range | `CommitRange` in `.config/lefthook/scripts/test_hooks.py` |
| `pre-commit` and `pre-push`: private `.workingdir` content | the same stage, through `check_private_history` | `CommitRange` |
| `pre-push`: refuse merge commits dropping first-parent work (Order: engine-dropped-hunk-gate-20261027) | `praetorctl merge-check [--range <a>..<b>]` | `TestMergeCheck_*` |
| `pre-push`: refuse unsigned or unverifiable commits when `commit.gpgsign` is `true`; fail closed on oversize ranges and unparseable log output | not re-run in CI; the forge ruleset (`main`, `lts-*`) separately requires signed commits on protected branches | `test_signature_check_*` in `.config/lefthook/scripts/test_hooks.py` |

The `refactor:` row checks the preparatory refactoring practice, from Martin Fowler's
[Preparatory Refactoring](https://martinfowler.com/articles/preparatory-refactoring-example.html)
and Kent Beck's [Tidy First?](https://newsletter.kentbeck.com/p/structure-and-behavior-prs): the
reshape lands in its own behaviour-preserving commit before the change that needs it. The
`preparatory-refactoring` skill (`.agents/skills/preparatory-refactoring/SKILL.md`) tells agents
when to split one off; the assertion lock and the suite check are this repository's own.

The commit-msg hook and CI share one implementation of the message policy, `forge.AnalyzeCommit`
(`internal/forge/commit_message.go`). The hook of this repository runs `praetorctl forge check-message
<file>` on the message file Git hands it. The command also asks for the DCO sign-off. A message is
free of that when its subject is one that `git merge` writes for a branch, a tag or a commit, or that
of GitHub's merge button. Another one that starts with `Merge` is not, as the one of
`git pull <address>` (`TestForgeCheckMessage_Signoff`). `fixup!`, `squash!` and `Reapply` subjects are
refused like any other form the policy does not list. The command first drops what
Git removes before it records the message: the
lines that start with `#`, and the scissors line with everything after it. A message file over
1 MiB, or of more than 100000 lines before the scissors line, is refused, not checked in part
(`TestCleanCommitMessage_Boundary_LineBound`). Commit body lines must wrap at 72 columns under the fleet text rule; widths count Unicode characters (runes), not bytes. A refusal names the line number and its width. Subjects, `Token: value` trailers (including `Signed-off-by:` and `Co-authored-by:`), fenced code blocks, lines containing a single URL, path or command without spaces, and quoted lines starting with `>` followed by a space are exempt from the width check. The boundary and exception tests live in `internal/forge/commit_message_test.go`; `TestForgeCheckMessage_BodyWidth` exercises the hook command. Pull request bodies keep each paragraph on one physical line instead.

**In an adopted repository** the `commit-msg` job of the generated `lefthook.yml` is a script job,
`.lefthook/commit-msg/praetor-message.sh`, below Lefthook's default source folder. Lefthook hands the
script what Git hands the hook, and the script passes that one file to the engine the repository pins
(`sh .config/lefthook/engine.sh forge check-message "$1"`). The file judged is so the one Git names,
for `git commit`, `git merge` and `git gui` alike (`TestAdoptedCommitMessageHook`,
`TestAdoptedCommitMessageHook_GitGuiFile`), and an engine of an earlier release, which takes exactly
one file, keeps working (`TestAdoptedCommitMessageHook_OlderEngine`). Such an engine does not ask for
the sign-off. A configuration of your own keeps its jobs: adoption writes the script beside it and
names the job it lacks. `praetorctl audit` fails while a file of the Lefthook configuration, whose main file
may have any of its names, runs the script and Lefthook would find none
(`TestAuditGitHookConfig_CommitMessageScript`). Without a main file, next to a `.pre-commit-config.yaml` or
with `lefthook-local.yml` alone, it does not look for the script.
A job that is switched off (`skip: true`, `only: false`, a tag excluded as text) needs no script where one
file alone sets `commit-msg`. A second file that sets it can switch the job on again, so the script is
needed then, whatever the files say. Where the audit cannot read a part of the configuration, such as a
remote one, a `source_dir` may stand in it, and `source_dir` in another letter case counts for Lefthook but
is not read here: a script that is not found then fails nothing, and the
configuration does not count as verified (`TestAuditGitHookConfig_CommitMessageJob`, `TestLoad_SourceDirOpen`).

Limits of that job:

- A `source_dir` of your own, set in `lefthook.yml` or `lefthook-local.yml`, takes `.lefthook/` out of
  the folders Lefthook reads, and it then refuses every commit with `script does not exist`. Adoption
  names the conflict until the script also stands in `<source_dir>/commit-msg/`
  (`TestCommitMessageScript_OwnSourceDir`). A `source_dir` that `extends` brings in counts as Lefthook
  reads it (`TestLefthookScriptFolders_Extends`); one that `remotes` bring in is not read.
- Lefthook before 2.2.4 passes the file to a script without quotes. In a linked worktree Git hands an
  absolute path below the main repository's `.git/worktrees/`. The script puts a path that was cut at
  single blanks together again (`TestCommitMessageScript_PathInParts`). A path with a parenthesis, a quote,
  `&`, `;`, `$` or two blanks in a row still has every commit refused there; Lefthook 2.2.4 removes that limit.
- `git cherry-pick`, `git revert` (both also with `-e`) and `git rebase --continue` after a conflict
  make their commit without running the `commit-msg` hook (seen with Git 2.56.1), so this job does not
  judge those messages.
- Where Lefthook is absent, or its install fails before it wrote a `pre-commit` hook, the hook
  adoption installs instead covers `pre-commit` alone.

`lefthook install` moves a hook of another writer to `<hook>.old`, and adoption warns about each one
it moved; a dry run does not (`TestActivateGitHooks_RetiredHookWarning`). When that name is taken,
`lefthook install` fails, and it may have installed some hooks and not others: adoption reports its
words as an error, and only `pre-commit` is sure to run until one of the two files is gone
(`TestActivateGitHooks_FailedInstallIsNamed`, `TestActivateGitHooks_PartialInstall`).

The policy also enforces the fleet attribution rule:
it refuses any `Co-authored-by` trailer naming an AI model, coding tool, or bot (`claude`, `anthropic`,
`openai`, `chatgpt`, `gpt`, `codex`, `gemini`, `copilot`, `cursor`, `opencode`, `antigravity`,
`noreply@anthropic.com`, or ending in `[bot]`), any `Generated with` or `Created with` footer, and any
line starting with a robot emoji. Trailers are parsed from the final paragraph following Git
`interpret-trailers` semantics, so trailer-like lines in middle body paragraphs pass as prose while
human co-authors remain accepted.

`standardsctl forge refactor-check` uses the same Conventional Commits subject parser as
`AnalyzeCommit` to select `refactor:` commits. REF-02 checks changed `*_test.go` hunks for
`t.Error`, `t.Errorf`, `t.Fatal`, `t.Fatalf`, `assert.*`, `require.*`, and `cmp.Diff` lines, and
refuses removed `Test*` functions. A pure test-file rename passes. REF-01 runs `go test` for
packages touched by each refactor commit in a temporary worktree of that commit, bounded by a
20-minute test timeout; an unavailable or failing test command fails the gate. Pre-push omits
suite execution to keep the local range check fast. CI runs it with `--run-tests` on pull-request
ranges. REF-03 public API invariance remains covered by the engine API compatibility gate.

`praetorctl docstrings check [--path=.] [--base=<ref>] [--head=<ref>] [--own-functions] [--pre-push] [--threshold=80]`
reproduces CodeRabbit's diff-scoped docstring coverage pre-merge check locally (`internal/docstrings/docstrings.go`,
`TestCheck_Positive_PlantedCases`). Every function or method in `internal/hiss`'s scanner inventory
whose source span overlaps a line added or modified in `git diff -U0` against the merge base is
counted, exported or unexported and test functions included. The mode (`error`, `warning`, or `off`) and coverage threshold default to
`reviews.pre_merge_checks.docstrings` in `.coderabbit.yaml` (`error` and `80` when absent): `error` exits
`1` below threshold, `warning` reports uncovered functions and exits `0`, `off` skips the check, and a read or configuration failure exits `2`. Adopter repositories run the same
check in `lefthook.yml` `pre-push` via `sh .config/lefthook/engine.sh docstrings check --pre-push` with `use_stdin: true`.
Both pre-push checks leave a merge of the default branch out of the count (`--own-functions`, implied by `--pre-push`;
`--own-functions` needs `--base` and `--head`). This applies when the range holds commits that a fetched branch of `origin`
has and the old head of the range lacks a merge base of the new head and the default branch. The check then compares
functions, not lines. A function is compared by its text: the comment above it, the annotations, attributes and
decorators that the check reads, its signature and its body. The name the scanner gives it plays no part
(`TestCheck_Landed_Negative_NameFromALineAbove`). A function of the new head is the work of the branch when the head holds
that text more often than the old head and the merged default commits hold it, and only those functions are counted.
Indentation of the whole block and white space at line ends are ignored, and which lines Git reports as changed plays no
part (`TestRunDocstrings_IdentityReviewCases`, `TestRunDocstrings_OwnFunctionsSameText`,
`TestCheck_Landed_TextOfAFunction`). Any other range counts every function on a changed line, as before
(`TestLandedMerge_Positive_MergeIsNotCharged`).

The language decides which lines above a body belong to the text. An annotation or attribute belongs when its line holds
nothing else. A line that also declares something, such as `@Override int a() {}` or `@Column private String name;`, belongs
to that declaration and never to the function below. Over several lines, an annotation or attribute is read in C, C++, Java
and Rust. A TypeScript or JavaScript decorator over several lines, such a Kotlin annotation or Swift attribute, and a
Python decorator carried on by a backslash are not read, so a change of one of these alone does not count. In Python a
group of lines in brackets above a `def` belongs only when its first line starts with `@`, and brackets in strings and
comments do not count.

The text has three limits:

- Lines directly above a declaration that do not end a statement, such as a macro call without a semicolon, are read as
  part of it, so a function added between the two counts the one below as well. A block with no parenthesis before its
  brace, such as `init {` or `if flag {`, also takes the line above a blank line. Template text above a function that
  stands in a `${...}` is read as part of it too (`TestCheck_Landed_TextOfAFunction`).
- In some forms the walk up from a brace stops short of the declaring line: a `where` clause or a generic list with a blank
  line in it, an annotation macro inside `#ifdef` or below a blank line, a Swift clause inside `#if`. A change above that
  point, a rename included, is not seen. Functions that differ only above it are copies of one text, so a push can count one
  that came from the default branch (`TestCheck_Landed_TextOfAFunction`, `TestCheck_Landed_Boundary_CutTextsAreCopies`).
- The scanner finds some functions only below a line that reads like a header, such as a Swift generic `func` or a Kotlin
  `fun` behind an annotation with an argument. A compared version without that line does not hold the function, so one that
  only the pushed head shows counts, whoever wrote it (`TestCheck_Landed_Boundary_SeenOnlyBelowALine`).

So a function that the branch and the default branch both edited counts, also after a clean merge, and so does one whose
comment the branch changed or removed. A function whose whole text the old head or the default branch holds does not count,
also when it moved to another file or stands under another class, unless the new head holds more copies of that text than a
merge of the two would. Copies are counted as a merge would hold them: the same change on both sides is one copy, a text
that each side added to a file of its own is two, and a merge is never assumed to hold fewer copies than either side
(`TestCheck_Landed_CopiesBeyondTheSidesAreOwn`, `TestCheck_Landed_CommentIsPartOfAFunction`). When two merges of the
default branch each bring the same text and share no commit that has it, one copy of it counts as own. After a conflict,
taking one side of a function whole therefore adds nothing (`TestRunDocstrings_OwnFunctionsConflict`). Several merges of
the default branch in one push and several merge bases of the new head and the default branch are compared the same way
(`TestRunDocstrings_OwnFunctionsMergeShapes`, `TestRunDocstrings_OwnFunctionsSeveralMergeBases`). Crossed merges can give the old head and a
default commit several merge bases too: of these, the one with the most copies of a text counts for that text
(`TestCheck_Landed_Boundary_TwoBasesOfTheOldHead`). The check writes nothing into the repository.

With `--pre-push` all refs of a push share one question to the remote for its default branch, and a fast-forward push of
new commits asks none (`TestRunDocstrings_PrePushRefsShareDefault`, `TestRunDocstrings_PrePushAsksOnce`); the hook of
this repository starts one check per ref. The default branch is read from `refs/remotes/origin/<branch>`, so a local
branch or tag called `origin/<branch>` does not stand in for it (`TestRunDocstrings_OwnFunctionsLocalNamesake`). The
comparison by function takes work out of the count only against a direct ref: a symbolic one can stand for any history,
and a `checkpoint/*` one has passed no strict gate, so neither is used, the rule the pre-push hook of this repository
applies to its own base (`TestLandedMerge_Negative_DefaultRefThatCannotVouch`). The base of a new or rewritten branch,
below, is not judged this way.

The check says so and counts every changed line of the range when `origin` does not name its default branch, no copy of
it is fetched, that copy is not the direct ref described above, git does not answer whether the old head holds a merge
base, a compared file cannot be listed, read or parsed, or its scanner declines one compared version
(`TestRunDocstrings_PrePushAncestryNotRead`, `TestLandedMerge_Negative_AncestryNotRead`,
`TestRunDocstrings_OwnFunctionsReadFailure`, `TestRunDocstrings_OwnFunctionsMissingObject`,
`TestRunDocstrings_OwnFunctionsDeclinedFile`, `TestCheck_Landed_Negative_DeclinedVersion`). It does the same when the new head and the default branch, or the old head
and a default commit, have more than 16 merge bases (`TestRunDocstrings_OwnFunctionsSeveralMergeBases`,
`TestCheck_Landed_Boundary_BasesOfTheOldHead`), past 5000 changed files, and for a file of more than 8 MiB or 128 MiB of
compared files in all, a file that stands at several paths counting at each (`TestCheck_Boundary_ComparisonBounds`,
`TestCheck_Boundary_ComparisonBytesPerPath`). A shallow clone in which git finds no merge base of the new
head or of the old head with the default branch counts the changed lines too, since history that is cut off gives the same
answer as two histories without a common commit (`TestRunDocstrings_OwnFunctionsShallowClone`,
`TestCheck_Landed_Negative_BasesNotRead`); `git fetch --unshallow` brings the comparison by function back. The count of changed lines parses the changed files too: a
Go file among them that cannot be parsed ends the check with exit status `2`, as it does without a merge. A new or
rewritten branch is different: it takes the base of its range from the default branch, so with no fetched copy of that
branch the check is skipped with that reason (`skipped, no pushed-range base`) and CI checks the pull request range
(`TestRunDocstrings_PrePush`). Merged commits that no fetched branch of `origin` holds, such as those of another remote or
of `FETCH_HEAD`, count without a notice. A check that runs out of its own time exits `2`
(`TestRunDocstrings_PrePushDeadline`).

The replaced remote head is the base of a range only when git answers that the new head holds it. When git does not answer,
because a read fails, passes its time limit or the commit is not held here, the base is the merge base with the default
branch, as for a rewritten branch (`TestResolvePrePushBase_Negative_AncestryNotRead`).

A scanner declines a file that it cannot read reliably: a JavaScript, TypeScript or Svelte file with a line over 1024
bytes or with braces that do not balance, and a shell script for another interpreter, with a NUL byte or with a structure
that the scanner does not follow. Such a file is not a file without functions. The count of changed lines counts none of
its functions, names the file and judges the rest (`TestCheck_Negative_DeclinedFileIsNamed`,
`TestExtractFileFunctions_Negative_DeclinedIsNotEmpty`). The scanners of the other languages decline nothing: a broken
file of theirs can show fewer functions without a notice (`TestExtractFileFunctions_Boundary_NothingDeclined`).

Put the comment directly above the declaration. When the parameter list wraps over several lines, the check also goes
from the closing parenthesis in front of the body to the line that opens the list, 64 lines at most, and looks above
that line (`signatureStart` in `internal/docstrings/signature.go`). It reads C, C++, CUDA, Objective-C++, Java, Kotlin,
Swift, Rust, JavaScript, TypeScript and Svelte this way, and it only adds to what the line above the body gives.

The line with the opening parenthesis has to hold the declaration up to there: a return type and a name, `fn`, `fun`,
`func`, `constructor` or `init`, or a method name in a script. A call, a property, an annotation, a macro and a clause such
as an initializer or `noexcept(...)` have a parenthesis too, and the comment above them does not count
(`TestSignature_EveryHeaderAgainstEveryForeignLine`, `TestSignature_CommentInsideADeclaration`). In the C family and Java
the line may hold nothing but words, template arguments, `*`, `&` and array brackets (`TestTypedFunction`). So a macro
written like a type and a name, as in `ANNOTATE HOLDS(a,`, looks like a function. The code above the comment has to be
complete, so that a comment inside a declaration stays a comment on that part (`startsDeclaration`,
`TestStartsDeclaration`, `TestSignature_CommentInsideAScript`); directives such as `#ifdef` are passed over, 256 lines
of code, comments and directives at most. Between the line with the parenthesis and the comment, only
lines with attributes, annotations or decorators and nothing else may stand (`TestSignature_AttributeLines`). Each of
them has to stand on one line, and a Rust attribute with `#!` belongs to the file or the module, so it ends the search.

A wrapped declaration in another form counts as documented only when the comment stands directly above the line where
the body starts: a return type or a `template` clause on a line of its own above the name, a return type or a clause
such as `throws` or `where` on a line of its own below the list, a C++ or Java constructor that is a name alone inside its
class, a C++ function that returns an rvalue reference (`&&`), a C++ operator named by another sign than `<`, `>`, `*`, `&`, `~`,
`,` and `[]`, a C++ type with a calculation in its template arguments, a Java method that begins with its type parameters, and a declaration behind a macro that no semicolon ends. A comment inside the
parameter list describes a parameter (`TestSignature_CommentInside`).

Some functions are not in the scanners' inventory, so the check neither counts nor reports them: a declaration
with more than 32 lines from its name to the brace, Kotlin names in backticks, extension functions of Kotlin, a script
function whose first parameter stands on the line of its name and the next one below, Swift
operators, generic functions and `init?`, an old-style C parameter list, a C++ `operator <` written with a space, a name with letters outside
ASCII, and a TypeScript function whose type parameters or return type wrap onto a line of their own.

`standardsctl merge-check` (Order: engine-dropped-hunk-gate-20261027) enforces the fleet rule
requiring per-hunk conflict resolution. It scans merge commits in the pushed range (or
`origin/<default-branch>..HEAD` in `make verify-all`), reading each merge commit's parents and
merge-base. If first parent $P_1$ modified a file relative to merge base $B$, the merge commit $M$
must not drop non-conflicting first-parent hunks in favor of second parent $P_2$'s blob or delete the
file while $P_1$ preserved it. A three-way merge reconstruction (`git merge-file -p --theirs`) verifies
whether non-conflicting first-parent work vanished from $M$. Both replays pass `--diff-algorithm=histogram`, the
algorithm of `git merge`'s default ort strategy, so hunks line up as the merge made them; this needs git 2.44 or
later, and an older git fails the check by name instead of replaying with myers
(`TestMergeCheck_HistogramReplay_*`, `TestMergeCheck_MergeFileFailure_3D`). A binary file merges by taking one
side, so it is a finding only when $P_2$ left it as $B$ had it and $M$ took that copy, which reverts
$P_1$'s change (`TestMergeCheck_BinaryFile_*`). When one parent deletes a file while the other
parent modifies it, retaining the deletion drops the modifying parent's changes
(`TestMergeCheck_OneParentDeletedAndMergeDropsOtherContent_Refused`); the finding names whether
first-parent or second-parent changes were dropped (deletions by both parents pass:
`TestMergeCheck_BothParentsDeleted_Passes`). Findings refuse push and name the merge
commit, file, and remedy (`Fix: resolve inside conflict markers, re-merge.`).

These checks are not re-run per commit:

- `block_evasion.py --environment` (`pre-commit`, `pre-rebase`) inspects the environment of the
  process that commits, which is gone once the commit exists.
- The live-state audit and `state sync --verify` (`pre-commit`, `commit-msg`) read the
  workstation's private `.workingdir` ledger, which no commit carries.
- The file checks on the exported index (Python and JSON syntax, the YAML, shell, workflow and
  Docker linters, gofmt, `go vet`, the agent instructions and the hook self-tests) need each
  commit's tree exported and scanned, once per commit. `make verify-all` runs gofmt
  (`fmt-check`), `go vet` (`lint`) and `compile-context --verify` on the pull request's head tree
  instead, so a defect that a later commit of the same pull request removes is not reported.

## Forge text policy

`praetorctl forge validate-pr <body-file>` adds body text findings to the checklist result. Pull request and issue paragraphs use one physical line per paragraph. `forge.BodyHardWrapFindings` also accepts issue bodies; the issue command has no body-validation entry point. A prose line fails with a body line number only when the preceding prose line has at least 50 characters (Unicode runes, trailing whitespace trimmed) and does not end in `.`, `!`, `?`, `:` or `;`. Short lines and complete sentences keep intentional line breaks. Headings, list items, table rows, blockquotes, HTML tags and comments, trailers such as `Order:` and `Signed-off-by:`, closing-keyword lines such as `Fixes #12`, link definitions and fenced code (including receipts) are excluded. A line ending in two spaces or a backslash marks an explicit break. Commit bodies retain their 72-column wrapping.

`praetorctl forge check-message <message-file>` and `praetorctl forge check-commits --base=<ref>` refuse foreign references, as does `validate-pr`. Active references to an issue, pull request or discussion in another organisation can create a forge back-reference. Write foreign references inside inline code or fenced code. The shared reference parser recognises `owner/repo#N`, `owner/repo!N` and `https://github.com/owner/repo/(issues|pull|discussions)/N`; bare `#N` remains allowed.

The repository's origin owner is trusted automatically; `GITHUB_REPOSITORY` supplies the owner in CI. Add other trusted owners to the repository manifest:

```yaml
forge:
  own_organizations:
    - example-org
```

The list accepts at most 64 valid owners and compares names without case. An absent manifest or origin adds no owners; malformed manifests fail. `check-message` and `check-commits` read the manifest under `--repo`; `validate-pr` reads `--config`. No network access is needed for these two text checks. Bodies above 3,000 lines and reference text above 1 MiB fail rather than being checked in part.

The pre-tool agent hook (`internal/agenthook/forge_text_refs.go`, rule `forge-text-foreign-reference`) applies the same `forge.ForeignReferenceFindings` and `forge.ResolveOwnOrganizations` checks to every `gh` write call in a proposed shell command before execution; see [agent hooks](agent-hooks.md#forge-text-foreign-reference-guard) for its scope, text sources and limits.

Evidence: `TestForgeText_WrappedParagraph`, `TestForgeText_BodyForeignReferences`, `TestForgeText_BoundaryMarkup`, `TestForgeText_Organizations` and the command tests in `cmd/standardsctl/forge_text_test.go`, plus `TestForgeTextRefsRefusedPerForm`, `TestForgeTextRefsAcceptedCases`, `TestForgeTextRefsBoundaryAndFailClosedCases` and `TestForgeTextRefsOrganizationResolutionCases` in `internal/agenthook/forge_text_refs_test.go`, cover refusals, allowed forms and limits. Order: `engine-fr-rule-checks-20261027`, `engine-forge-text-outside-ref-guard-20261031`.

## Hook files adoption keeps

The audit compares none of the hook files below with a rendering, so `praetorctl adopt --force`
does not overwrite them. A file that still holds a text an earlier release wrote is refreshed on a plain run,
in its own line endings. An edited one is kept, `--force` included, with a warning reading
`not audit-verified; kept`. To regenerate it, delete it and re-run adopt.

| File | Unedited earlier text | Edited copy | Tests (`internal/adopt`) |
| --- | --- | --- | --- |
| `.config/agent/hooks/block_evasion.py` (made executable) | refreshed to the current rendering (`priorEvasionHookDigests`, `testdata/evasion`) | kept | `TestAdopt_Positive_PriorEvasionHookRefreshedOnPlainRun`, `TestAdopt_Negative_EditedEvasionHookKeptUnderForce` |
| `.config/agent/hooks/shell_words.py` | refreshed to the current text (`priorEvasionWordsDigests`), before the script that loads it. A script of an earlier release works beside the current part. The current script refuses every command beside an earlier part, so adoption neither refreshes nor writes the script beside an edited one, and says what to delete | kept | `TestAdoptWritesThePartBesideTheInterceptor`, `TestInterceptorBesideThePartOfAnotherRelease`, `TestAdoptLeavesNoScriptBesideAnEarlierPart` |
| `.config/lefthook/scripts/checkpoint.py` and `common.py`, the modules they import, and `.config/lefthook/python.sh` | refreshed to the `--lock-source-root` bundle (`priorCheckpointDigests`, `testdata/checkpoint`) | kept; the checkpoint lifecycle is unavailable and no other bundle file is written | `TestReconcileCheckpointBundle_Positive_PriorScriptRefreshedOnPlainRun`, `TestReconcileCheckpointBundle_Negative_NoHalfRefreshBesideAKeptFile`, `TestAdopt_Boundary_ForceKeepsDriftedCheckpointScriptLifecycleUnavailable` |
| `.config/lefthook/engine.sh` ([the engine the hooks run](#the-engine-the-hooks-run), made executable) | refreshed to the current text (`priorEngineLauncherDigests`) | kept | `TestAdopt_EngineLauncher_InstalledAndRefreshed`, `TestAdopt_EngineLauncher_EditedCopyKept`, `TestPriorEngineLauncherDigests_Boundary_CurrentTextRecorded`, `TestEngineMakefile_Positive_KeptCustomLefthookInstallsLauncherAndEngineMk`, `TestEngineMakefile_Boundary_KeptCustomLefthookKeepsEditedLauncherWithWarning` |
| `.lefthook/commit-msg/praetor-message.sh` (the script of the `commit-msg` job, written executable) | refreshed to the current text (`priorCommitMessageScriptDigests`); a lost mode is set again | kept | `TestAdopt_CommitMessageScript_Installed`, `TestAdopt_CommitMessageScript_EarlierTextRefreshed`, `TestAdopt_CommitMessageScript_OwnScriptsKept`, `TestPriorCommitMessageScriptDigests_Boundary_CurrentTextRecorded` |
| the `pre-commit` hook in the directory git reports, written only when lefthook cannot install | not applicable | a hook praetor did not write is kept; the audit accepts it only when lefthook or the pre-commit framework wrote it ([the hook runner the audit accepts](#the-hook-runner-the-audit-accepts)) | `TestAdopt_Hooks_ForeignPreCommitKeptWithAndWithoutForce` |

Beside a `lefthook.yml` that extends the canonical policy, the interceptor and the checkpoint
scripts belong to that vendored bundle and are never refreshed
(`TestReconcileEvasionHook_Boundary_VendoredPriorKeptAndUnreadableUnverified`,
`TestReconcileCheckpointBundle_Boundary_VendoredPriorScriptKept`,
`TestAdopt_Boundary_CanonicalLefthookKeepsEarlierCheckpoint`). Adoption fills a missing
`checkpoint.py` or `common.py` only if every checkpoint script and module present matches the
verified source, and a module only beside scripts that import it and match that source
(`TestVendoredModules_GapsAreFilledAndEditsKept`, `TestVendoredModules_NeededOneMissingIsRefused`).
When the missing file would sit beside a different version, adoption refuses the
installation before writing any bundle file. Restore the checkpoint scripts and their
modules from the same reviewed checkout and rerun adoption (`TestVendoredHelper_RefusesMixedPair`).
A script that is no readable regular file, a symlink for example, is refused as well,
because nothing can compare it. When both scripts can be read, adoption keeps them
together and reports one note if either differs from the source. It still installs a missing launcher and local
policy (`TestVendoredHelper_OneScriptRelease`).

Beside any other kept `lefthook.yml`, the checkpoint row above applies until a
bundle file has local edits. Then the same rules for preserving existing files and
filling gaps apply, including on dry runs (`TestVendoredHelper_CustomConfig`).
The audit names the edited file because another adopt run would keep it. Adoption reconciles
`.config/lefthook/engine.sh` and `.config/praetor/engine.mk` independently of whether `lefthook.yml`
is written (#1172): a repository whose own hook file is kept still receives the launcher and Makefile include
to resolve its pinned engine, without overwriting or activating its hook file. Earlier releases renamed a
foreign `pre-commit` hook to `pre-commit.bak` under `--force`. Adoption now reports such a
file and leaves it in place (`TestAdopt_Hooks_LegacyPreCommitBackupReportedNotRemoved`).

Each set holds the current text too. After changing the interceptor template, an engine rule
it renders, or either checkpoint script, copy the new text under `internal/adopt/testdata/evasion`
or `internal/adopt/testdata/checkpoint` and add its digest to the set: the interceptor's is the
file `TestEmittedHookFixturesMatchTheRendering` regenerates.
`TestPriorEvasionHookDigests_Boundary_CurrentRenderingRecorded` and
`TestPriorCheckpointDigests_Boundary_CurrentSourcesRecorded` fail until the text is recorded,
so the next release still refreshes the copy adopters hold.

## What a hook run prints

A hook run prints the output of its jobs and, when a job fails, Lefthook's exit
status plus one `✗ <job>` line naming it. There is no version banner, summary block,
per-job success line or color. `.config/lefthook/praetor.yml` sets this with
`output: [execution_out, failure]` and `colors: false`.

Every run is read by an agent: the hooks fire on each commit, checkout and push and
on agent lifecycle events, for the main session and for every subagent. Measured
with Lefthook 2.1.12 on the same inputs, before and after the policy:

| Run | Characters before | Characters after | Escape sequences before |
| --- | ---: | ---: | ---: |
| `agent-pre-tool`, allowed command | 1,868 | 27 | 106 |
| `agent-pre-tool`, blocked command | 2,074 | 266 | 106 |
| `agent-checkpoint-tool` | 2,379 | 319 | 120 |
| `agent-state-stop` | 2,092 | 185 | 110 |
| `pre-commit`, one staged file | 1,857 | 158 | 98 |

None of these runs prints an escape sequence after the change. The markers the native adapters
read (`PRAETOR_COMMAND_POLICY_OK`, `PRAETOR_CHECKPOINT_SCOPE_OK`,
`PRAETOR_CHECKPOINT_RESULT=`, `PRAETOR_STATE_RESULT=`) are job output, so they are
printed exactly as before. `test_hook_output_is_job_output_and_failures_only` in
`.config/lefthook/scripts/test_hooks.py` pins both halves: a pass prints only its
marker, and a blocked command still prints its reason and the failed job's name.

The diagnostics these scripts print are agent text, so `.config/lefthook/scripts`
and `.config/agent/hooks` are `register.sources` inputs in `.standards.yaml`. A
static message or f-string template is linted in the internal register. A value
that is entirely computed, such as a JSON result, passthrough tool output or one of
the markers above, carries one exact classification comment on its line:
`# caveman:not-applicable structured-protocol`, `untrusted-passthrough` or
`protocol-marker`. Changing a message changes the contract digest; refresh
`expected`, `not_applicable` and `sha256` from
`praetorctl caveman check --configured-sources --root=.`. The extraction rules are in
the [text-register guide](text-register.md#tracked-runtime-sources).

For Lefthook's full reporting on one run, set `LEFTHOOK_OUTPUT`, for example
`LEFTHOOK_OUTPUT=meta,summary,execution git commit -s`. The
[pinned Lefthook `output` reference](https://github.com/evilmartians/lefthook/blob/v2.1.14/docs/configuration/output.md)
lists the values. A personal `lefthook-local.yml` can set `output` or `colors`; it is
loaded after `extends` and wins.

## Remote checkpoints

The pre-push hook reserves a separate `checkpoint/*` namespace for unfinished audit work
(`push_check_mode` in `.config/lefthook/scripts/hooks.py`).
Pushes to it require the same snapshot file checks plus affected Go builds and
race tests. Full CI runs on every checkpoint push; a checkpoint is a WIP backup,
not a passing verification receipt or permission to merge. Fixes can therefore be
shared while the remaining repository audit findings stay visible in CI.

```bash
git switch -c checkpoint/my-task
git push -u origin checkpoint/my-task
```

Only the actual destination under `refs/heads/checkpoint/` selects this policy.
Other branches, tags, and PR/merge gates retain their strict checks. A push that
contains both checkpoint and strict refs must pass both policies, even when they
point at the same commit. No environment flag disables a gate.

The separately configured [review policy](review-policy.md) supports explicit
single-maintainer operation while another reviewer is unavailable. This changes
the hosted approval requirement; the Git hook and verification gates still run.

Pre-push consumes Git's ref protocol once and checks disposable clones of those
commit IDs. It handles multiple refs, new branches, tag targets, deletions and
pushes that do not use the current checkout. An existing branch uses the remote
OID supplied by Git; a new branch first uses the known remote default branch's
ancestor, then other eligible remote ancestors. Strict pushes exclude checkpoint
baselines. Missing ancestry or an unavailable remote object selects a
conservative full-tree check. Empty input and ref deletions have no new content
to validate.

The stdin-consuming pre-push entry is a Lefthook script job. It runs even when
Lefthook estimates an empty final file diff, so intermediate commits that add
and then remove private content still reach the history check.

Go scope includes changed packages, test-only reverse dependencies, testdata and
embedded inputs of any extension. Module/build/security configuration selects all
packages. Deleted files beneath a package with embed patterns conservatively
select that package and its dependents. Go's package metadata is inspected before
skipping documentation, so embedded Markdown is still tested. Ordinary docs and
state edits skip Go race/security gates. A root `README.md` edit still runs the
governance and flavor audits, so a stale or malformed managed governance block
cannot pass through the lightweight documentation path. Governance and flavor
audits also run for source and policy/configuration edits. When the touched-file CSV
exceeds the single-argument limit, the snapshot governance audit passes `--base` alone
so `praetorctl audit` resolves changed files from Git directly, avoiding argument-length
limits (engine-hooks-audit-touched-e2big-fix-20261026). The live private ledger is checked outside
the exported snapshot; it never becomes published snapshot content. Source and
governance pushes also retain the full `gate run` pipeline and pinned-key
`gate verify`. The hook passes its existing Go selection explicitly as
`--race-packages=<comma-separated import paths>` to `gate run`, or
`--race-packages=none` when empty. The race stage and signed `race_packages` header
record that selection; the empty Go stage is `not_applicable` with the reason
`no affected Go package (--race-packages=none)`. Security stages retain their
module scope, and golangci-lint uses affected packages. Verified receipts are retained under
Git metadata at `praetor-receipts/<commit>.json`, without staging an artifact. Existing
P0 blockers, audit failures, zero-warning lint failures and all gosec rules remain
enforced. `gate run` without `--race-packages` and CI retain full-module race tests.
The CI filter recognises frontend sources, styles, HTML and app configuration,
including the console workflow and documentation. Before choosing a light run, it
checks tracked Go package directories; a file in or below one conservatively
selects Go tests, covering testdata and embedded inputs of any extension. Unknown
file kinds still fail closed.

The hook bounds the `gate run` and `gate verify` subprocesses by the gate's own run deadline,
not by a figure of its own. `run_full_gate` in
[`checks.py`](https://github.com/cordanaLLM/praetor/blob/main/.config/lefthook/scripts/checks.py) first runs `gate deadline --json`, which
resolves `PRAETOR_TEST_STAGE_TIMEOUT` through the pipeline's parser: the race-stage bound, clamped
to its 30-minute ceiling, once per test suite the repository holds, plus the allowance for the
other stages. It runs from the repository root, so a root holding both a `go.mod` and a
`Cargo.lock` gets the two-suite deadline `gate run` grants itself. It then adds a two-minute
launch margin (`GATE_LAUNCH_MARGIN`) for `go run` to rebuild the CLI. With the variable unset that
is 25 + 2 = 27 minutes for one Go suite; at the ceiling it is 37 minutes, so a raised bound takes effect on a push
(#314). A deadline report the hook cannot use fails the
push rather than running the gate under a guessed bound. The deadline itself is described in
[adoption verification](adoption-verification.md#the-whole-runs-deadline).

When that bound expires, or Ctrl-C interrupts the push, the hook stops the gate before it kills
it. `stop_process_group` in [`common_process.py`](https://github.com/cordanaLLM/praetor/blob/main/.config/lefthook/scripts/common_process.py) sends the
child's process group SIGTERM (SIGINT for Ctrl-C), waits up to `STOP_GRACE` (10 seconds) for every
member to exit, and only then sends SIGKILL; a second Ctrl-C during the wait kills at once. A
group id of 1 or less, a non-integer (a test double's pid reads as 1) or the hook's own group is
never signalled: `os.killpg(1, sig)` is `kill(-1, sig)` and reaches every process the user owns
(cordanaLLM/praetor#1437); `_signal_group` refuses it, and HISS-08 reports any such call left
unbounded in an adopter's code. The
CLI runs each git and go command in a process group of its own and forwards a catchable signal to
those groups, waiting up to 5 seconds for them (`internal/util/command_interrupt_unix.go`), so git
removes its index lock and nothing is left running. `gate run` forwards SIGINT, SIGTERM and SIGHUP
the same way but does not end on them: it cancels the run, removes the race stage's isolated
worktree and its `wt/*` branch, and exits with the shell's 128+signal status (130, 143 or 129), not
the 1 of a rejection (`CancelCommandsOnSignal` in `internal/util/command_signal_context.go`). A
signal the CLI started with ignored, as under `nohup`, stays ignored. A Ctrl-C after the first
signal ends it at once; a repeated SIGHUP or SIGTERM does not, because closing a terminal sends
SIGHUP twice (the shell forwards it to its jobs, and the kernel sends it again when the shell
exits), and the cleanup the first one started is bounded.
`TestGateRun_Positive_TerminatingSignalCleansUpWorktreeAndBranch`,
`TestGateRun_Positive_RepeatedHangupStillCleansUp` and
`TestGateRun_Negative_IgnoredHangupKeepsTheRunGoing` in `cmd/standardsctl/signal_unix_test.go`
replay these cases. SIGKILL on the CLI's group cannot be forwarded
and misses those groups. On Linux the kernel still kills each command when the CLI dies
(`internal/util/command_parent_death_linux.go`); the processes a command started, and every
command on macOS, would run on. The `test_stop_*` cases in
[`test_hooks.py`](https://github.com/cordanaLLM/praetor/blob/main/.config/lefthook/scripts/test_hooks.py) replay the forwarded stop, the kill
after the grace, and the second Ctrl-C.

Before snapshot governance checks, the disposable clone initializes its own
missing private ledger and audits it. Incomplete or invalid existing state still
fails. The live ledger is never copied into the clone.

Snapshot Git reads ignore configuration injected through the environment:
`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>` and
`GIT_CONFIG_PARAMETERS` (what `git -c key=value push` sets) are removed, so a
one-off setting cannot change the bytes a gate checks. Commit-time exports keep
`GIT_INDEX_FILE`, `GIT_DIR` and `GIT_WORK_TREE` as Git set them, so
`git commit -a` and `git commit -- <path>` are checked against the index they
record, not the stale `.git/index`. Ref-backed snapshots use a fully clean
environment. `.config/lefthook/scripts/common_gitenv.py` (`index_env`, `clean_env`)
implements this, and `.config/lefthook/scripts/test_hooks.py` covers both paths.

After reviewing and staging your work, run `praetorctl state sync .`, then
`git commit -s -m 'fix(scope): describe the change'`. Task, bug, question, staged,
unstaged or untracked input changes require another sync. The hook does not create
a DCO attestation or task narrative on your behalf. For a merge that changes the
index, use `git merge --no-commit`, inspect the result, sync, then commit. Run the
required `praetorctl state sync .` at turn end; keep the ledger local and untracked.
`make state-audit` initializes a missing ledger in a fresh checkout, then audits it;
existing incomplete, malformed, or P0-blocked state still fails. Post hooks cannot
undo an operation that already succeeded;
resolve any reported refresh failure before continuing.

`praetorctl state sync --verify .` is read-only. The final v2 marker covers all
preceding history, the canonical ledger root, the OPEN, BACKLOG, BUGS and QUESTIONS
files and any bug and question metadata sidecars. The newest marker for this
worktree covers its canonical root, branch, full HEAD (or verified unborn branch),
index, staged and unstaged diffs, visible Git status and untracked files.
Linked worktrees can sync in either order. If a hook reports a missing worktree
marker, run `praetorctl state sync .` in that checkout. A final v1 marker still
uses the original combined check. STATE records the observed Git state, clean
flag and dirty count. `state status` reports the inspection time.

Only these canonical ledgers are read inside `.workingdir`; evidence, memories
and caches are excluded. Git-ignored public paths are also outside the binding.
The sync is bounded by bytes and time, not by repository size: 1 MiB per canonical
ledger, 16 MiB for the index listing, 8 MiB for every other Git output stream,
five-second Git probe deadlines, and at most 1,048,576 records per Git listing.
An untracked regular file of at most 1 MiB is bound by its bytes while 8 MiB of
untracked content remains; any other untracked path (a symlink, named pipe,
nested repository, larger file, or one past that budget) is bound by its type,
size and modification time instead of failing the sync. Missing or oversized
ledgers, irregular tracked files, unsupported submodules,
assume-unchanged/skip-worktree entries, and configured Git clean or process
filters fail explicitly and name the path. The
[state ledger integrity guide](state-ledger-integrity.md#what-the-sync-marker-binds)
lists every binding input and bound. These checks establish synchronized bytes;
they cannot establish that an agent recorded every relevant task or explanation.

The gate's untracked Exit-0 receipt `.standards-receipt.json` at the root is outside
the binding too, so a `praetorctl gate run` after the sync leaves the ledger current
(#136); the [state ledger integrity guide](state-ledger-integrity.md) states why.

This repository's native Stop/AfterAgent registration reaches the engine, which runs
`state sync --verify` and `state audit` itself; with no engine the launcher falls back
to the bridge that calls the shared `agent-state-stop` job and requires its unique
success marker. Missing, stale or invalid state blocks
completion. The Git hooks rebuild the checkout CLI before ledger checks to avoid
accepting an older installed binary. Generated adoption bundles require their own
compatible CLI and hook integration; this repository's activation is not evidence
that every adopted client enforces state freshness.

The native pre-edit bridge (Claude `Edit`/`Write`, Gemini `replace`/`write_file`) calls the
shared `agent-checkpoint-pre-edit` job, `.config/lefthook/scripts/checkpoint_scope.py`, and
requires `PRAETOR_CHECKPOINT_SCOPE_OK`. Until a checkpoint is due it checks only the payload's
shape, so a path or session cwd outside the repository passes. Once one is due, both must sit
inside this repository (see [checkpoint cadence](checkpoint-cadence.md)), which the job decides
by filesystem identity rather than by how the client spelled the path. How each client
locates the bridges is described in
[agent hooks](agent-hooks.md#registrations-in-use-today).

Useful local commands:

```bash
make check-staged
make changed-packages BASE=origin/main
make test-changed BASE=origin/main
make lint-changed BASE=origin/main
make sec-changed BASE=origin/main
make check-changed BASE=origin/main
make hooks-test
make verify-all
make sandbox-verify REF=HEAD
```

golangci-lint and gosec read only the files the host builds. `make windows-source-checks` runs both pinned
tools for the Windows build from any host, over the packages that `make lint` and `make sec` walk, nested modules
included, and is part of `make verify-all`. So a finding in a Windows-only file, or in code that only Unix files
use, shows before someone pushes from Windows. A file that imports `"C"` is left out. `TestWindowsSourceChecks`
holds the commands.

The `*-changed` targets compare committed `HEAD` against `BASE` and use exactly
the same scope and process runner as pre-push. `make verify-all` retains the full
repository checks. Independent checks run with at most three workers; command
failures are collected and propagated.

A scoped run that takes the vulnerability check (`make check-changed` when no governance audit
runs, or `python3 .config/lefthook/scripts/hooks.py changed vuln <base>`) starts the
[Go vulnerability gate](adoption-verification.md#go-vulnerabilities-and-the-openvex-document)
with `go run ./cmd/standardsctl security govuln -- govulncheck`, over the whole module: a
module-level finding has no package to scope by. That run takes the `govulncheck` on PATH. When the
full gate runs, `gate run` makes the same check with the one `tools/go/go.mod` names as a tool
([which scanner runs](gosec.md#which-gosec-runs)).

CI sets `TEST_COVERPROFILE` to an explicit temporary file and obtains coverage
from its race runs: the one inside `make verify-all` and the shards that run the
remaining packages ([the standards gate in CI](contributing.md#the-standards-gate-in-ci)).
Their merged profile must meet the 65% statement-coverage floor; CI runs each test
under the race detector once.

The sandbox runner requires Docker and the explicitly selected local
`praetor-dev:audit` image. Override its name with `PRAETOR_SANDBOX_IMAGE`. It clones
an exact commit, creates a private home/cache, runs as the invoking UID, passes
`CI=true`, uses readonly module mode and removes the clone afterward. It never
copies uncommitted changes or silently ignores snapshot failures. Enable the
additional full sandbox gate on each pushed ref with `PRAETOR_HOOK_SANDBOX=1`.
It is opt-in because the existing development image may lack required tools;
`make sandbox-verify` fails clearly when the image or a gate is unavailable. A
successful documentation-only push does not generate a receipt. A source or
governance push requires the verified receipt, but does not imply the optional
Docker sandbox ran. Existing audit failures, missing scanners or missing signing
configuration remain blocking failures; the sandbox gate does not bypass them.

The command guard accepts actual PreToolUse JSON or command arguments; Git calls
its explicit environment mode. It rejects verification-evasion commands and
hook exclusions, and an `adopt`, `conform`, `bootstrap` or `needs` command aimed
at the workstation dev root itself. It names no organisation folder: a command
aimed at `~/dev/<folder>` passes, and an operator who wants a folder refused adds a
pattern to `hooks.command_policy.deny`, which the Go hook entrypoint applies (see
[Agent hooks](agent-hooks.md#organisation-folders-dev-01);
`test_guard_blocks_the_dev_root_and_names_no_organisation_folder` in
`.config/lefthook/scripts/test_hooks.py`). It also refuses, without scanning, a command over 65,536
characters or with a line over 2,048 characters: Python's `re` backtracks, and a
longer line could hold the guard past the client's hook timeout (see
[Agent hooks](agent-hooks.md#the-adopted-interceptor);
`test_guard_refuses_commands_over_the_scan_bound_without_scanning` in
`.config/lefthook/scripts/test_hooks.py`). Split such a command, or write the long
content to a file first. A hook cannot intercept a Git invocation that disables all
hooks: repository protections and CI remain authoritative. Local configuration
must not disable required gates.

Hook-policy changes run `hooks-test` as part of their staged/push file checks.
The behavioral suite uses disposable repositories with installed Lefthook and
real commits/pushes. It includes staged/unstaged isolation, arbitrary filenames,
empty and deletion-only changes, malformed syntax/messages/protocols, negative
vet/race controls, embedded-input and reverse-dependency scope, governance gate
selection and every configured stage. It never disables the user's hooks.

## Native Codex command guard

The Git hook policy above is shared by humans and coding agents. This section
describes the separate native Codex adapter; it is not coverage for every tool
host or client. Other agents can invoke the shared Lefthook policy explicitly
and need a client-specific native adapter before claiming lifecycle coverage.

Git hooks run when Codex invokes Git, just as they do for a human. They do not
inspect every tool call or run verification at the end of a conversation turn.
The repository's `.codex/hooks.json` adds a separate `PreToolUse` handler for
Codex's native `Bash` tool. Specialized tool hosts and existing sessions require
separate runtime verification; this file does not establish their coverage.
The handler invokes `codex_pre_tool.py`, which executes
`lefthook run agent-pre-tool --no-tty --no-auto-install`. That required job runs
`block_evasion.py`. The adapter requires its success marker as well as exit zero;
a missing binary, missing job or skipped job blocks execution. Automatic Git
hook installation is disabled for this tool event only; install Git hooks with
`make hooks`. Git's hook driver calls the policy's environment mode;
Codex supplies the proposed shell command as JSON before execution.

The adapter translates rejected commands, invalid input, missing guard execution
and subprocess failures into Codex's blocking exit code 2. Input is capped at
1 MiB, guard execution at ten seconds, and diagnostics at 4 KiB. This is a
screen for known verification-evasion and topology patterns, not a complete
shell parser or an immutable security boundary. It does not inspect file edits,
arbitrary MCP calls, or later input sent to an already-running shell.

This integration is checked against Codex CLI 0.145.0 and Lefthook 2.1.14.
Version 2 supports custom agent lifecycle jobs; the earlier 1.13.6 validator
rejected them. CI installs the same pinned v2 release. The adapter translates
Lefthook's failure into Codex's blocking exit code rather than assuming their
exit semantics match. See the [upstream agent integration](https://lefthook.dev/configuration/ai/).

After opening this trusted repository in Codex, use `/hooks` to review and trust
the repository's `PreToolUse` definition. If it is not listed in an existing
session, start a new session from the repository. New or changed definitions are
skipped until trusted. User-level Hindsight hooks load alongside this handler.
The adapter's subprocess tests establish its behavior; activation additionally
requires a native Codex hook event after trust. A checked-in hook file alone is
not evidence that the current session is enforcing it.

The repository configures PostToolUse and Stop checkpoint hooks. They share
Lefthook's checkpoint evaluator and require reviewed public changes to reach a
commit, gated push and draft PR according to the configured policy. They do not
replace `make verify-all` or certify the code themselves. See the
[checkpoint guide](checkpoint-cadence.md) for due results, local-only settings,
bounded continuation and activation evidence. Current-session interception still
requires a real native hook event; configuration alone does not establish it.

Native bootstrap can also be inspected without a model request:

```bash
python3 -B scripts/dev_codex_hooks.py status
python3 -B scripts/dev_codex_hooks.py trust --key '<reviewed project hook key>' --expected-hash 'sha256:<reviewed definition hash>'
```

Review the listed command and its referenced source before supplying its hash.
The bootstrap uses Codex 0.145.0's native `hooks/list` and `config/batchWrite`
operations, matching the native trust UI. It only updates the selected enabled
project command hook, rejects stale hashes and discovery warnings, and verifies
trusted status afterward. It preserves other hook and client settings. It does
not start an agent or reload an already-running IDE session. A definition hash
binds the command configuration, not the contents of a referenced script; source
review and the repository gates are still required after implementation changes.

The client shares MCP's bounded stdio transport, including deadlines, byte and
request limits, and child-process cleanup. Tests cover stale/foreign/duplicate
selection, failed discovery and readback, and real native-protocol pipe exchange.

## What a push scans, and against what

A fast-forward push of an existing branch is scanned against the ref it is replacing. A push of a
**new** branch has no such ref, so the base is the merge-base with the remote's default branch,
obtained from `git ls-remote --symref <remote> HEAD`. A force push of rewritten history (a rebased
branch, or an unrelated local root confirmed via `git cat-file -e <old>^{commit}`, whose replaced
head is not an ancestor of the pushed one) takes the same merge-base, while a replaced head missing
locally scans the full tree:
diffing against the replaced head would count every commit the rebase picked up from the default
branch as this push's work, and the range checks (refactor assertion lock, docstring coverage)
would judge code the push did not write. The push prints `Push baseline: <old> rewritten; scan base <base>`
when it does this (`push_base` in `.config/lefthook/scripts/hooks.py`,
`test_force_push_of_rewritten_history_scans_against_merge_base`). `praetorctl docstrings check
--pre-push` applies the same rule for adopters, querying `git ls-remote --symref <remote> HEAD`
first through `DefaultBaseRef` before falling back to `forge.RepositoryDefaultBranch` and bounding
its stdin read to the command context (`ResolvePrePushBase`, `ParsePrePushStdin`,
`TestResolvePrePushBase_RewrittenBranch_3D`, `TestDefaultBaseRef_RemoteSymrefOverStaleLocal_3D`,
`TestParsePrePushStdin_Deadline_3D`).

The remote is asked rather than `refs/remotes/<remote>/HEAD` being trusted. Git writes that
symref once at clone time and never updates it: it is inherited when a clone is cloned,
`git remote set-head` can point it anywhere, and nothing resets it when the remote's default
changes. Trusting it made the scan scope depend on a local ref nobody set deliberately — in one
checkout it named a feature branch, the base resolved six merges stale, and the staged scan grew
from 3 files to 36. That was enough for `semgrep-core` to exceed the host's `memlock` limit and
refuse the push with `Cannot allocate memory io_uring_queue_init`, an error naming memory, the
kernel and semgrep, and never the scope.

A push is already a network operation, so asking costs nothing new. An unreachable remote falls
back to the local symref rather than failing the push, and says so:

```text
Push baseline: remote default unavailable; using local refs/remotes/origin/main
```

Every push then prints what it is about to scan and the base that produced it:

```text
Push scope: 3 file(s) versus 028dad44db90
```

That line exists so a wrong scope reads as a wrong number rather than as whatever the scanner
does when handed too much work.

## Fixture inputs are excluded from source scans

`is_fixture()` in `.config/lefthook/scripts/checks.py` treats any path under a `testdata/`
directory as input to the rules rather than source governed by them, and the gofmt and semgrep
selections skip it.

`gofmt_check()` is the one gofmt check. Pre-commit runs it on the staged set, and `make
fmt-check` (`hooks.py fmt-check`), which `make lint` depends on and the CI gofmt step calls, runs
it on every tracked Go file. It hands gofmt at most `GOFMT_BATCH` files per run, so a whole-tree
check stays under the Windows command-line limit
(`test_fmt_check_skips_testdata_and_names_unformatted_source` and
`test_gofmt_check_batches_cover_every_file` in `.config/lefthook/scripts/test_hooks.py`).

This is not a convenience. The HISS-20 corpus under `.config/hiss/testdata/` exists *because* its
positive fixtures violate an invariant — a file that fails to be a bounded loop is how the rule is
proven to fire. Scanning them reports the engine's own test data as the repository's debt and blocks
every push that touches the corpus. The HISS scanner, the dedupe scan, gitleaks and `make
fmt-check` all skip the same directory name, which is Go's own convention for the same reason.

The semgrep stage has two forms and both apply the exclusion. A per-file scan drops fixture paths
from its file list. When a pushed range touches `.config/semgrep/`, the scan widens to the whole
tree and passes `--exclude testdata` to semgrep instead, because a bare `.` would walk into the
corpus. Both forms read the directory name from `FIXTURE_DIRECTORY`, so they cannot disagree.

### Go permission parity before push

Strict pre-push checks also run the original patterns in
`.config/semgrep/go-permissions.yml` on changed Go files, including `_test.go` files:

| Rule id | Calls with an integer literal mode | Refused mode |
| :--- | :--- | :--- |
| `go.lang.correctness.permissions.file_permission.incorrect-default-permission` | `os.WriteFile`, `os.OpenFile`, `os.Chmod`, `os.Mkdir`, `os.MkdirAll` | Above `0o600` |
| `go_file-permissions_rule-mkdir` | `os.Mkdir`, `os.MkdirAll` | Above `0o750` |
| `go_file-permissions_rule-fileperm` | `os.WriteFile`, `os.OpenFile`, `os.Chmod` | Above `0o600` |

The permission command uses `semgrep scan --error --baseline-commit <base>` with the same
`push_base()` result already passed through `source_checks()` for the other range checks.
Semgrep removes findings present in that baseline, so an unchanged historical violation in a
touched file does not block its push. Decimal, octal, hexadecimal and binary integer literals
are checked; variable modes and expressions are outside these literal-only rules. Without a
trusted base the permission scan refuses to run with an explicit error. The rules file is the opt-in:
adoption does not emit `.config/semgrep/go-permissions.yml`, so a repository without it has no
permission scan, and a push that removes the file is refused. Fixture paths under `testdata/` retain the exclusion described above.

HISS invariant rules keep their separate whole-file scan, including the whole-tree scan when
rules change. Applying the permission baseline to HISS would hide existing invariant violations
in touched source files and weaken that check.

Use the restrictive mode when possible. A fixture that needs broader permissions can put a
justified suppression directly above the call, naming every matching rule:

```go
// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- executable fixture stub
err := os.WriteFile(stub, contents, 0o755)
```

For a directory at `0o755`, name the incorrect-default rule and
`go_file-permissions_rule-mkdir` instead. A push that modifies only
`.config/semgrep/go-permissions.yml` schedules `semgrep validate` to check the
rule configuration and runs the harness self-tests to replay the permission behavior fixtures.
`test_semgrep_permissions_*` in `.config/lefthook/scripts/test_hooks.py` covers command
construction, baseline forwarding, planted violations, rule validation, suppressions and
thresholds using the real engine; matching tests explicitly skip when Semgrep is absent.

## Which changed files select which checks

`.config/lefthook/scripts/checks.py` classifies each changed path once, and each set is held to its
real source by a test in `.config/lefthook/scripts/test_hooks.py`. The Platform Neutrality workflow
selects its pull request scope with the same `go_packages` selector through
`.config/lefthook/scripts/ci_scope.py`, so the hook and the workflow pick the same packages
([Platform Neutrality pull request scope](workflow-triggers.md#platform-neutrality-pull-request-scope)):

| Set | Selects | Matches | Held in step by |
| :--- | :--- | :--- | :--- |
| `CONTEXT`, `CONTEXT_PREFIXES` | `compile-context --verify` | `AGENTS.md`, `AGENTS.readonly.md`, `.agents/**`, the six vendor files, the `.claude/`, `.codex/`, `.gemini/`, `.github/` `agents/` persona directories and the `.claude/skills/` copies of the register skills | `test_context_changed_covers_every_compile_context_path` runs the real `compile-context` and requires every file it reads or writes to match |
| `GO_EXTENSIONS` | the Go packages to build, test, lint and scan | every suffix `go/build` compiles into a package: `.go`, cgo C/C++/Objective-C sources and headers, assembler (`.s`, `.S`, `.sx`), Fortran, SWIG and `.syso` | `test_go_packages_selects_cgo_and_assembler_inputs` |
| `SEMGREP_SUFFIXES` | the per-file semgrep scan | the extensions semgrep assigns each language in `.config/semgrep/hiss-invariants.yml`, including `.h`, `.hpp`, `.cc`, `.jsx` and `.tsx` | `test_semgrep_suffixes_cover_every_rule_language` fails when a rule names a language the table lacks |

Before these sets were widened, a commit touching only a persona or skill skipped
`compile-context --verify`, and headers, C++ and JSX/TSX sources never reached the semgrep rules
written for them. A Go package directory `go list` reports outside the snapshot is a hook error
naming it, not a Python traceback.

## Running the gate on Windows

A Windows checkout depends on four platform behaviours. Each one blocks `git commit` if it is
missing, so all four must hold. Two programs must also prove themselves there: the hooks'
interpreter, which Windows does not reliably provide under the name `python3`
([the interpreter the hooks run](#the-interpreter-the-hooks-run)), and GNU Make
([the make the hooks run](#the-make-the-hooks-run)).

- The binary is built as `praetorctl.exe` on Windows. `Makefile` derives the suffix from `$(OS)`,
  so every target names the binary for the host rather than for the developer's platform.
- The hook launches it by absolute path. `CreateProcessW` cannot resolve a bare relative path that
  uses forward slashes and lacks a `./` prefix, so `bin/praetorctl` failed before any check ran.
  The path resolves from the working directory, because the hook runs inside the repository being
  committed — during the harness self-tests that is a temporary fixture with its own `bin/`.
- Directory `fsync` is skipped on Windows. It is POSIX-only and NTFS refuses it on a directory
  handle, which failed the `commit-msg` live-state gate on every commit.
- The harness self-tests run everywhere, and skip only what they cannot build.

### A fresh worktree needs its ledger

`praetorctl state init --if-absent .` is required in every new worktree, on any platform, or the
gate fails with `working directory .workingdir does not exist`. `.workingdir/` is gitignored and
per-worktree, so it does not arrive with a checkout.

### Race-detector legs need cgo

`go test -race` requires cgo and a host C toolchain. Where `CGO_ENABLED` is `0` — a Windows box
without gcc, for instance — five self-test legs skip and **say why**:

```text
skipped 'race detector unavailable (CGO_ENABLED=0); CI runs these legs on Linux with cgo'
```

A skipped leg that read as a pass would certify what it never ran. CI runs on Linux with cgo, so
the coverage is deferred rather than lost.

This mattered beyond convenience. The self-tests trigger on any change under `.config/lefthook/`,
which is exactly where a contributor fixing Windows support has to work — so the gate could not be
repaired from the platform it was broken on.

### The hook scripts themselves run on Windows

Five POSIX-only calls in the scripts Lefthook invokes failed on Windows, each of them after the
CLI had already started:

- **The checkpoint policy read.** `checkpoint.py` opened the policy with `O_DIRECTORY`,
  `O_NOFOLLOW` and `dir_fd`, none of which exist on Windows, so the evaluator every adopted
  repository runs raised `AttributeError` before it read anything. The descriptor path is kept
  wherever the platform supports it. Elsewhere a checked reader inspects each component without
  following it, refuses links — junctions and other reparse points included — and non-directories
  with the same errors, and requires the file it opened to be the file it inspected. It *detects*
  a component replaced between the two, rather than preventing it, and says so. Both readers
  hold one directory descriptor at a time and close every descriptor they open, also when the
  policy path turns out to be a directory (`.config/lefthook/scripts/test_checkpoint.py`).
- **Bounded subprocess output.** On Windows, `select()` accepts only sockets, so `run_bounded`
  drains stdout and stderr on separate threads under one byte limit and deadline. Both `run`
  and `run_bounded` close the pipes after cleanup without waiting indefinitely for a surviving
  child (`test_hooks.py`, `test_surviving_child_never_gets_an_untimed_wait`). On Windows a pipe
  cannot be closed while a thread waits in a read or a write on it. If a grandchild still
  holds the pipe, the hook waits 0.2 s for its threads and then leaves the pipe to them.
  Neither the hook nor its exit waits for that grandchild
  (`test_grandchild_that_keeps_the_pipe_never_holds_up_the_hook`). Before Python 3.13.10, and in
  3.14.0, a write to a child's stdin has no limit on Windows; that is `subprocess`, not the hook.
  The hook does not name a grandchild that survives this way; the error names the command that ran
  out of time.
- **Stopping a bounded command that forked.** When a command exceeds a limit, `common_process.py`
  signals the whole process group on POSIX. If a child ignores the signal and holds the pipes
  open, the hook sends `SIGKILL` after the grace period
  (`test_term_ignoring_child_holds_pipes_until_killed` in `test_hooks.py`).

  On Windows the hook runs `%SystemRoot%\System32\taskkill.exe /F /T` to stop the process
  tree. It requires a clean absolute `SystemRoot` and never searches `PATH`. An invalid root,
  a missing executable or a failed command produces a `HookError`. The hook checks the
  `taskkill` exit code. It accepts zero, or 128 only if it confirms that the child has
  already exited (`test_taskkill_status_requires_confirmed_exit_for_128`). It then tries to
  kill the direct child even if the tree stop failed
  (`test_failed_direct_kill_reports_surviving_pid_and_tree_status`).

  `taskkill` follows parent process IDs, so it misses a process whose parent has exited, such as
  every command Git Bash starts. Each bounded command therefore runs in a Windows job object, and
  the hook ends that job after `taskkill`
  (`test_timeout_ends_a_process_whose_parent_already_exited`). A command that finishes in time
  does not have its job ended.

  With an explicit grace period, the hook waits at most twice that long in total to stop
  the command and reap the child (`test_bounded_stop_takes_at_most_twice_its_grace`), plus the
  0.2 s for the readers on Windows. If the child survives, the hook leaves it running and
  reports its process ID alongside any `taskkill` failure
  (`test_stop_reports_both_tree_failure_and_surviving_pid`). The error that led to the stop
  stays first in that text, with the command and its limit
  (`test_first_error_stays_first_when_cleanup_fails`).
  If cleanup follows a `KeyboardInterrupt` or `SystemExit`, the hook re-raises the original
  exception. It adds the cleanup failure as a note to an interrupt, and writes it to stderr for
  an exit and on Python 3.10 (`test_interrupt_precedes_cleanup_failure`).
- **One process start in the checkpoint scripts.** Every process `common.py`, `checkpoint.py` and
  their modules start goes through `_start` in `common_process.py`, an argument list from tracked hook code with no
  shell. An adopter whose ruff selects the S rules reads S603 on that one call, which carries
  `# noqa: S603, E501, RUF100` with the date the engine's exceptions list records
  (`.standards.yaml`, rule `S603`), and S607 on none; including `RUF100` keeps the directive clean
  for an adopter whose ruff selects `RUF100` without `S`. Ruff reports another start under S603
  where its argument list is not made of literals alone, and under S607 where the path is partial.
  `scripts/test_emitted_hook_lint.py` holds the checkpoint scripts to S603 and S607, and
  all but `checkpoint_landed.py` to `RUF100`.

  Semgrep's registry rule
  `python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit`
  reports that call too. The same line carries `# nosemgrep:` with that rule id alone and the
  reason, and the engine's exceptions list holds its own dated entry under the rule id, so an
  adopter needs none. The line also lists `E501` in its `noqa`, because the rule id alone is
  longer than a line. `run_bounded(capture_result=True)` returns the module's own `ProcessResult`
  (`returncode`, `stdout`, `stderr`): the rule reports a `subprocess.CompletedProcess(...)` call as
  well, although it starts nothing. Neither rule reports every second start: a plain call such as
  `subprocess.run(["/usr/bin/true"])`, literals alone and the full path, passes both.

  The registry rule is not vendored, so no gate runs Semgrep with it.
  `scripts/test_emitted_hook_lint.py` checks the source instead. It holds the whole line of the
  one start to a constant, at the line of the call, and refuses the word `nosem` on any other
  line of the checkpoint scripts, and a carriage return that ends no CRLF in them. In the syntax
  tree it refuses a further start through `subprocess` or `os`, with a literal program or not, an
  import of `asyncio`, `importlib`, `multiprocessing` or `pty`, and `__import__`. It does not see
  a start reached through `getattr`, a module bound to another name, `ctypes` or another module,
  or `exec` and `eval`.

  The entries of the exceptions list have a reader of their own
  (`internal/config/semgrep_subprocess_waivers_test.go`). It reads the comments of every tracked
  Python file and refuses a file with such a carriage return. Semgrep also obeys the word inside
  a string or a docstring; outside the checkpoint scripts no check refuses that.
- **The sandbox's user mapping.** `sandbox.py` passed `--user $(id -u):$(id -g)` so a bind mount
  keeps host ownership. `os.getuid` does not exist on Windows, where Docker Desktop maps that
  ownership itself, so the flag is omitted there.
- **The command-policy marker.** `block_evasion.py` printed `PRAETOR_COMMAND_POLICY_OK` through
  text mode, which Windows writes with CRLF. It is written as exact bytes.

One `prepare-commit-msg` defect surfaced with them and was never Windows-specific: the
instructional comment was added only when the message *source* was empty. Git omits that argument
entirely for a plain editor commit, and Lefthook then renders `{2}` as the literal string `2`, so
the commit that most needs the comment never received it on any platform. Only the sources git
documents — `message`, `template`, `merge`, `squash`, `commit` — count as a source.
