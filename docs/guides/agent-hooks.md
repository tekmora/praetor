# Agent hooks

`praetorctl hook <client> <event>` is the one agent-hook entrypoint. The engine call takes
no shell substitution, no interpreter name and no flags; a hand-written registration can
contain that call and nothing else.
The command reads the client's payload from stdin, takes the workspace from the payload,
judges the call in process and answers in that client's dialect.

This page describes what ships today. The legacy command and checkpoint rows in
`.claude/settings.json`, `.codex/hooks.json`, `.gemini/settings.json` and
`.config/lefthook/praetor.yml` still call the Python adapters under `.config/agent/hooks/`
and guard live sessions (see [Registrations in use today](#registrations-in-use-today)).
They move to this entrypoint after both implementations have been replayed against the same
payloads (see [Parity](#parity-with-the-python-guard)).

The subagent text rows are tracked now. `.claude/settings.json`, `.codex/hooks.json` and
`.gemini/settings.json` reach this entrypoint through the skew guard
`.config/agent/hooks/praetor_hook.py`; `.agents/plugins/praetor/hooks.json` reaches it
through the guard's copy in the plugin directory. The guard exists so that an engine older
than a row can never block a client ([Rollout](#rollout-engine-skew-never-blocks-a-client)).

## Registrations in use today

Every Python adapter finds the repository from its own file location
(`ROOT = Path(__file__).resolve().parents[3]`), so a registration only has to locate the
script. The one exception is a linked worktree of that repository, covered below. Each
client gets the form its own documentation or shipped source supports:

| Client | Registration | How the client runs it | Why this form |
| :-- | :-- | :-- | :-- |
| Claude Code | `"command": "python3"`, `"args": ["-B", "${CLAUDE_PROJECT_DIR}/.config/agent/hooks/<script>.py"]` | Exec form: spawned directly, no shell, `${CLAUDE_PROJECT_DIR}` substituted into each element. The process runs in the session's current directory, which a Bash `cd` can move anywhere. | `${CLAUDE_PROJECT_DIR}` is "the project root where the session started" ([hooks reference](https://code.claude.com/docs/en/hooks)). Needs Claude Code 2.1.139 or later, the release that added the `args` field ([CHANGELOG](https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md)); the installed 2.1.259 build has it and the substitution. An older client ignores `args` and runs bare `python3`, which reads the payload as Python source, exits 1 and so blocks nothing. |
| Gemini CLI | `python3 -B .config/agent/hooks/<script>.py` | `bash -c` on Linux and macOS, PowerShell on Windows, in the workspace root. | Gemini reads project settings only from `.gemini/settings.json` in the directory it starts in ([hooks guide](https://geminicli.com/docs/hooks/)) and spawns every hook with that directory as `cwd`, the value it also exports as `GEMINI_PROJECT_DIR` (`packages/core/src/hooks/hookRunner.ts`, checked against the installed 0.50.0 bundle). The relative path needs no quoting in either shell. |
| Codex | `python3 -B "$(git rev-parse --show-toplevel)/.config/agent/hooks/<script>.py"`; on Windows `commandWindows`: `(for /f "delims=" %r in ('git rev-parse --show-toplevel') do @python3 -B "%r/.config/agent/hooks/<script>.py") \|\| exit 2` | `$SHELL -lc` (else `/bin/sh`) on Linux and macOS, `%COMSPEC% /C` with `commandWindows` (else `command`) on Windows, in the session cwd (`codex-rs/hooks/src/engine/command_runner.rs`, `codex-rs/config/src/hook_config.rs`). | Codex exports no project-root variable. Its [hooks docs](https://learn.chatgpt.com/docs/hooks) recommend resolving from the Git root, because a session may start in a subdirectory. `for /f` is cmd.exe's form of the same lookup; `\|\| exit 2` blocks when no Git root is found, as the missing script does under `sh`. |

What this means in practice:

- **A drifted Claude session still runs this repository's guard.** Resolving the root from
  the session cwd gave an empty path outside any repository and the other repository's root
  inside one, so every guarded Bash, Edit and Write call failed closed until the session
  returned. `test_claude_registrations_run_from_any_session_cwd` in
  `scripts/test_checkpoint_hooks.py` runs the Claude registrations from a temporary
  directory and from a foreign repository.
- **A session inside a linked worktree is judged by that worktree.** After a Claude session
  enters a worktree, `${CLAUDE_PROJECT_DIR}` still names the checkout it started in, while
  the payload's `cwd` follows it into the worktree (hooks reference, "Worktrees are
  different"). So the start checkout's adapter runs. `session_root` in
  `.config/lefthook/scripts/common.py` compares Git common directories. When the payload
  `cwd` sits in a linked worktree of the same repository, `command_guard.py`,
  `checkpoint_scope.py` and `checkpoint.py` under `.config/agent/hooks/` run their Lefthook
  job in that worktree. That worktree's policy, ledger and dirty batch then decide the call.
  This holds in either direction, and for worktrees under `.claude/worktrees/` or anywhere
  else. A cwd Git places anywhere else keeps the adapter's own repository: no cwd, a path
  outside every repository, a registered submodule, and a foreign or nested repository. The
  due-state checks below then still deny. When Git cannot answer within the hook's time
  budget, the call is refused rather than judged by a guessed checkout.
  `test_claude_hooks_judge_a_linked_worktree_session_by_that_worktree`,
  `test_claude_hooks_started_in_a_worktree_judge_the_checkout_the_session_moved_to`,
  `test_session_root_selects_only_a_linked_worktree_of_the_same_repository` and
  `test_session_root_refuses_to_guess_when_git_cannot_answer_in_time` in
  `scripts/test_checkpoint_hooks.py` cover each case.
- **The session cwd picks the checkout, not the file a tool targets.** A worktree session
  that edits a file in the start checkout is judged by the worktree's batch, and a
  worktree's own uncommitted `lefthook.yml` and scripts judge the calls made from it. The
  earlier registrations, which resolved `$(git rev-parse --show-toplevel)` from the session
  cwd, behaved the same way.
- **Every adapter answers before its client gives up.** Each client cancels a command hook
  at its registered timeout and then lets the call through: Claude Code ("A timed-out
  command ... hook doesn't block the tool call", hooks reference, "Timeouts"), Gemini CLI
  (a timed-out hook resolves unsuccessful with no decision, `hookRunner.ts`) and Codex (a
  timed-out run is an error, never a block, `codex-rs/hooks/src/events/pre_tool_use.rs`).
  So each adapter draws every process it starts from one budget (`HookBudget` in
  `common.py`): 10 s for the before-tool guards, registered at 15 s, and 42 s for
  the post-tool `checkpoint.py` adapter, registered at 60 s. Each Git call in the checkout
  lookup gets at most 2 s from that budget, with a short grace period to stop. A backstop
  timer (`refuse_after`) answers for the adapter at 12 s or 55 s, whatever it is still
  blocked on, such as a child in uninterruptible sleep on a stalled file system. A guard
  then exits 2; `checkpoint.py` blocks a stop and annotates a tool event.
  The Go stop hook passes the remaining [checkpoint budget](git-hooks.md#local-git-hooks)
  in `PRAETOR_CHECKPOINT_BUDGET` (at most 30 s) to both session preparation and evaluation.
  It also sends `PRAETOR_CHECKPOINT_DEADLINE_MS` so interpreter startup counts.
  The fallback adapter reserves 0.5 s before sending both values to Lefthook.
  The worktree scan reserves 0.5 s for checkout stability and 0.5 s to report.
  Invalid or spent grants block the stop before Git starts.
  If a step fails, the Go hook reports the evaluator's stderr, including `checkpoint step: <name>`,
  and adds `checkpoint evaluator: <error>` when exactly one stdout result marker holds
  an error. On exit zero, a missing or duplicate marker leads the diagnostic, ahead of
  any step trace. The hook also names empty or invalid markers and empty stderr
  (`checkpointFailureReason` in `internal/agenthook/python.go`).
  `test_every_adapter_answers_before_its_client_gives_up` checks the Python adapters'
  budgets against their registrations, and
  `test_registered_hooks_fail_closed_before_the_client_timeout_when_git_stalls` runs the
  Claude registrations against a Git that never answers.
- **Gemini and Codex keep a fixed session directory**, so no drift is possible there.
- **Windows.** No registration needs a POSIX shell. Claude and Gemini need none at all; Codex
  runs its `commandWindows` override through `cmd.exe`, which has no `$( )`, so that form looks
  the Git root up with `for /f`. The self-tests run each Codex registration the way Codex does
  on the host, `%COMSPEC% /C "<commandWindows>"` on Windows, and fail rather than skip there
  (#209). All three registrations still name `python3` themselves. The Lefthook jobs they reach do not: those start the first of `python3`,
  `python` and `py -3` that proves itself Python 3
  ([the interpreter the hooks run](git-hooks.md#the-interpreter-the-hooks-run)).
- **The batch-scope hook judges nothing before a checkpoint is due.**
  `.config/lefthook/scripts/checkpoint_scope.py` checks only the payload's shape until then,
  so a memory or scratch file outside the repository, or a session cwd outside it, passes.
  Once a checkpoint is due, the cwd and the path must both sit inside this repository.
  Anything else denies that one call, and the next call is judged on its own.
  "Inside" is decided by filesystem identity, not by spelling: a path the client spells
  through macOS's `/var` symlink or a Windows 8.3 short name still names the checkout, while
  a symlink below the checkout is refused (`unresolved_relative_to` in
  `.config/lefthook/scripts/common.py`; covered by
  `test_registered_file_guard_matches_the_checkout_by_identity_not_spelling` in
  `scripts/test_checkpoint_hooks.py`).

When `lefthook` is missing from `PATH`, the command guard and checkpoint adapter refuse the call with exit 2 and name the missing tool: `Praetor: lefthook not found on PATH`. The diagnostic includes `Restore: go -C <repo>/tools/lefthook install github.com/evilmartians/lefthook/v2` and `read-back: lefthook version`; the install uses the pin in `tools/lefthook/go.mod`. If that pin file is absent, the diagnostic names the file to inspect instead. The shared diagnostic lives in `.config/lefthook/scripts/common_tools.py`; `scripts/test_checkpoint_hooks.py` exercises an empty `PATH` and a successful stub.

## Claude Code cloud sessions

A Claude Code cloud session runs in a fresh VM that ships neither `lefthook` nor `praetorctl`
([cloud environments](https://code.claude.com/docs/en/cloud-environments)). Without them the
Python adapters above fail closed and refuse every Bash, Edit and Write call. That is safe, but
the session can do nothing. `.config/agent/hooks/cloud_bootstrap.py` closes the gap at
`SessionStart` (matcher `startup|resume`, exec form, timeout 600 s). It is registered for
Claude Code only, since only Claude Code runs cloud sessions:

- It does nothing unless `CLAUDE_CODE_REMOTE` is `true`, the variable the cloud VM sets and a
  local session never does.
- It builds `lefthook` from `tools/lefthook/go.mod`, the module CI installs it from, builds
  `praetorctl` from `./cmd/standardsctl` as the Makefile does, and runs
  `praetorctl state init --if-absent .`, so the stop checkpoint finds a ledger in the fresh
  clone. Both binaries go into the first writable directory on `PATH` (`/usr/local/bin`, else
  `~/.local/bin`).
- Both builds run with `-mod=readonly`, so every module is verified against a `go.sum` in the
  checkout. The bootstrap still refuses to build while `GOSUMDB` is `off` or
  `GONOSUMDB`/`GOINSECURE` is set.
- The cloud environment must allow `sum.golang.org` and `storage.googleapis.com`. The VM's Go
  is older than this repository's `toolchain` line, and `go` fetches the newer toolchain through
  a redirect to `storage.googleapis.com` and verifies it against `sum.golang.org`. Measured on
  2026-10-19: a VM with `go1.24.7` whose egress proxy refused both hosts, although the
  [default allowed domains](https://code.claude.com/docs/en/cloud-environments#default-allowed-domains)
  list them. A failed step names each refused host
  (`the network refuses <host>; allow it in the cloud environment`).
- It never disables a hook. A failed step is named in the one status line the session sees
  (`Praetor cloud session bootstrap: ...`), and the guards stay closed.

Measured on 2026-10-19 with a cloud session started from a bundle of this repository: the
bootstrap reported `ready`, both tools were on the VM's `PATH`, every pre-tool guard ran
(exit 0), and no permission prompt appeared with `--permission-mode auto`. A later session cloned
from GitHub failed the former `go install` on the checksum database, which led to the
`tools/lefthook` build. `scripts/test_cloud_bootstrap.py` covers the remote-only
gate, the pins, the checksum refusal, a failed build and the registration;
`scripts/test_checkpoint_hooks.py` checks its time budget against the registration.

A session starts from GitHub, with a remote it can push to, only when the Claude GitHub App
reaches the repository; otherwise the CLI uploads a bundle without a remote. Adopted
repositories do not yet receive the bootstrap, and their bare `praetorctl hook claude pre-tool`
row fails open without `praetorctl` (cordanaLLM/praetor#1478).

## Command line and support matrix

```text
praetorctl hook <client> <event>
```

Both arguments match `^[a-z-]+$`. The registration table is the support matrix; a pair
without a row is rejected before any input is read. The one exception is engine skew,
described under [Rollout](#rollout-engine-skew-never-blocks-a-client).

| Client | Event | Native event | Matcher | Budget | Registration string |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `claude` | `pre-tool` | `PreToolUse` | `^Bash$` | 15 s | `praetorctl hook claude pre-tool` |
| `claude` | `pre-edit` | `PreToolUse` | `^(Edit\|Write)$` | 15 s | `praetorctl hook claude pre-edit` |
| `claude` | `post-tool` | `PostToolUse` | none | 60 s | `praetorctl hook claude post-tool` |
| `claude` | `stop` | `Stop` | none | 90 s | `praetorctl hook claude stop` |
| `claude` | `pre-dispatch` | `PreToolUse` | `^Agent$` | 35 s | `praetorctl hook claude pre-dispatch` |
| `claude` | `dispatch-receipt` | `PostToolUse` | `^Agent$` | 15 s | `praetorctl hook claude dispatch-receipt` |
| `claude` | `dispatch-abort` | `PostToolUseFailure` | `^Agent$` | 15 s | `praetorctl hook claude dispatch-abort` |
| `claude` | `dispatch-abort` | `PermissionDenied` | `^Agent$` | 15 s | `praetorctl hook claude dispatch-abort` |
| `claude` | `pre-handback` | `PreToolUse` | `^SubagentHandback$` | 15 s | `praetorctl hook claude pre-handback` |
| `claude` | `handback-receipt` | `PostToolUse` | `^SubagentHandback$` | 15 s | `praetorctl hook claude handback-receipt` |
| `claude` | `handback-abort` | `PostToolUseFailure` | `^SubagentHandback$` | 15 s | `praetorctl hook claude handback-abort` |
| `claude` | `handback-abort` | `PermissionDenied` | `^SubagentHandback$` | 15 s | `praetorctl hook claude handback-abort` |
| `claude` | `post-return` | `SubagentStop` | `^.+$` | 60 s | `praetorctl hook claude post-return` |
| `claude` | `subagent-start` | `SubagentStart` | `^.+$` | 15 s | `praetorctl hook claude subagent-start` |
| `claude` | `pre-compact` | `PreCompact` | none | 25 s | `praetorctl hook claude pre-compact` |
| `claude` | `post-compact` | `PostCompact` | none | 20 s | `praetorctl hook claude post-compact` |
| `claude` | `compact-restore` | `SessionStart` | `compact` | 20 s | `praetorctl hook claude compact-restore` |
| `codex` | `pre-tool` | `PreToolUse` | `^Bash$` | 15 s | `praetorctl hook codex pre-tool` |
| `codex` | `post-tool` | `PostToolUse` | none | 60 s | `praetorctl hook codex post-tool` |
| `codex` | `stop` | `Stop` | none | 90 s | `praetorctl hook codex stop` |
| `codex` | `pre-dispatch` | `PreToolUse` | `^spawn_agent$` | 15 s | `praetorctl hook codex pre-dispatch` |
| `codex` | `post-return` | `SubagentStop` | none | 60 s | `praetorctl hook codex post-return` |
| `codex` | `pre-compact` | `PreCompact` | none | 25 s | `praetorctl hook codex pre-compact` |
| `codex` | `post-compact` | `PostCompact` | none | 20 s | `praetorctl hook codex post-compact` |
| `codex` | `compact-restore` | `SessionStart` | `compact` | 20 s | `praetorctl hook codex compact-restore` |
| `gemini` | `pre-tool` | `BeforeTool` | `^run_shell_command$` | 15 s (written as ms) | `praetorctl hook gemini pre-tool` |
| `gemini` | `pre-edit` | `BeforeTool` | `^(replace\|write_file)$` | 15 s (written as ms) | `praetorctl hook gemini pre-edit` |
| `gemini` | `post-tool` | `AfterTool` | none | 60 s (written as ms) | `praetorctl hook gemini post-tool` |
| `gemini` | `stop` | `AfterAgent` | none | 90 s (written as ms) | `praetorctl hook gemini stop` |
| `gemini` | `pre-dispatch` | `BeforeTool` | `^invoke_agent$` | 15 s (written as ms) | `praetorctl hook gemini pre-dispatch` |
| `gemini` | `pre-compact` | `PreCompress` | none | 25 s (written as ms) | `praetorctl hook gemini pre-compact` |
| `gemini` | `compact-restore` | `BeforeAgent` | none | 20 s (written as ms) | `praetorctl hook gemini compact-restore` |
| `lefthook` | `pre-tool` | job `agent-pre-tool` | none | none | `praetorctl hook lefthook pre-tool` |
| `lefthook` | `environment` | job `pre-rebase` | none | none | `praetorctl hook lefthook environment` |
| `agy` | `pre-tool` | `PreToolUse` | `*` | 30 s | `praetorctl hook agy pre-tool` |
| `agy` | `pre-dispatch` | `PreToolUse` | `invoke_subagent` | 30 s | `praetorctl hook agy pre-dispatch` |
| `agy` | `stop` | `Stop` | none | 30 s | `praetorctl hook agy stop` |
| `opencode` | `pre-compact` | plugin `experimental.session.compacting` | none | none | `praetorctl hook opencode pre-compact` |
| `opencode` | `post-compact` | plugin, `session.compacted` event | none | none | `praetorctl hook opencode post-compact` |
| `opencode` | `compact-restore` | plugin `messages.transform` | none | none | `praetorctl hook opencode compact-restore` |

Claude Code (2.1.314 and later) also runs the `^Bash$` pre-tool row on the shell command a
`Monitor` call starts. The claude dialect reads that command from the Monitor payload's
`tool_input.command` and the command policy judges it as it judges the same command from Bash
(`TestRunClaudeMonitorCommandIsGuarded`); a Monitor that opens a WebSocket carries no command
and passes, and a command that is not text is invalid input.

Codex carries no `pre-edit` row: it registers no native pre-edit event today. The checkpoint
rows above exist in the table and answer real calls. Of them, the tracked registration
files (`.claude/settings.json`, `.codex/hooks.json`, `.gemini/settings.json`) name only
`stop`, through the launcher (`praetor_hook.py <client> stop`, 90 s so the launcher's probes
and the engine's 54 s stop budget fit; `TestStopLauncherTimeouts`); `post-tool` and
`pre-edit` still run the Python adapters. Lefthook's own checkpoint jobs (`agent-checkpoint-tool`, `agent-checkpoint-pre-edit`,
`agent-checkpoint-stop`) still call the Python adapters directly; those flips, and adoption
rendering the `stop` rows, are a later change (see
[Not in this change](#not-in-this-change)).

The registration string in the table is the engine call: one executable call that resolves
through `PATH` (and `PATHEXT` on Windows) and is valid under `sh -c` and under `cmd /c`.
The tracked client files of this repository carry the same pair behind the skew guard
instead. The three native client files use the form of their legacy adapter rows; the AGY
plugin names its own copy of the guard:

```text
python3 -B "${CLAUDE_PROJECT_DIR}/.config/agent/hooks/praetor_hook.py" claude pre-dispatch
python3 -B "$(git rev-parse --show-toplevel)/.config/agent/hooks/praetor_hook.py" codex pre-dispatch
python3 -B .config/agent/hooks/praetor_hook.py gemini pre-dispatch
python3 -B praetor_hook.py agy pre-dispatch
```

Claude Code rows use `CLAUDE_PROJECT_DIR`, the tree the settings were loaded from, which
stays fixed when the session enters a worktree that may predate the guard. Codex runs hooks
from the session directory and its documentation recommends resolving paths from the Git
root. Gemini CLI runs every hook from the project directory it started in, so its row names
the guard relative to that directory, as its legacy adapter rows do; the path needs no
quoting or substitution in bash or PowerShell.

AGY runs a hook command through `sh -c` or `cmd /c` from the directory that holds
`hooks.json` (the "Hook Handler Fields" section of the contract embedded in the installed
AGY binary). A plugin found in a workspace runs from `.agents/plugins/praetor/`; a plugin
installed for a user is a copy under the AGY configuration root, outside any checkout
(`~/.gemini/config/plugins/praetor/`, measured on a Linux host with AGY 1.2.11, whose
changelog resolves plugin variables to "the final installation directory"). So the plugin
carries its own copy of the guard, `.agents/plugins/praetor/praetor_hook.py`, and its row
names that file relative to the plugin directory. Both copies sit three directories below the checkout root,
so inside a checkout the plugin copy finds the same `bin/praetorctl`.
`TestPluginLauncherIsTheTrackedLauncher` fails when the copy differs from the canonical
guard by one byte. `TestRegistrationTableMatchesTheTrackedClientFiles` and
`TestAgyDispatchRegistrationMatchesTrackedPlugin` pin each tracked string to its form.

## One invocation

1. **Arguments.** Grammar, then the table. A failure prints the usage with every supported
   pair and exits 2, the blocking code of the native clients. An event that no row of this
   engine carries, named for a `claude`, `codex`, `gemini` or `lefthook` registration, is
   a stated skip instead (`unsupportedResponse`, `internal/agenthook/hook.go`).
2. **Input.** Every payload-carrying event reads stdin up to 1 MiB within the evaluation
   budget, so a client that never closes stdin cannot hold the hook. `environment` reads
   nothing.
3. **Decode.** Exactly one JSON object of valid UTF-8. The dialect reads
   `hook_event_name`, `tool_name`, `cwd` and `tool_input.command`. The command-line event is
   authoritative: a payload that names another event is an error. A member of the wrong
   type is an error, never a silent default.
4. **Classify.** A tool in the dialect's command-tool list needs a nonempty
   `tool_input.command`. A payload without `tool_name` is treated as a command tool,
   because the registration matcher already selected it. Any other tool carries no command
   and is allowed unless step 7 refuses a worker session's structured question tool. The
   `lefthook` dialect treats every tool as a command tool, as the Python guard does. `agy`
   decodes and encodes a different shape entirely; see
   [The agy (Antigravity) dialect](#the-agy-antigravity-dialect).
5. **Workspace.** `cwd` from the payload, else the process working directory. It must be
   absolute. The repository root comes from the isolated Git probe
   (`git rev-parse --show-toplevel` without inherited Git variables), so an ambient
   `GIT_DIR` cannot redirect the answer.
6. **Governed.** The root holds `.standards.yaml`. Anything else is skipped with a reason,
   unless `hooks.scope` is set to `all`: that setting makes the command policy run in an
   ungoverned workspace too, instead of skipping it
   (`agenthook.AppliesEverywhere`, `internal/agenthook/evaluate.go`). `hooks.scope: all`
   applies to pre-tool commands only; pre-edit, post-tool, stop and the other events keep
   the skip in an ungoverned workspace. The default,
   `governed`, is the behavior described in the rest of this step.

   Before skipping, command events also check static directory targets: Git's `-C`,
   `--git-dir` and `--work-tree`, leading `GIT_DIR`/`GIT_WORK_TREE` assignments,
   `cd`/`pushd` (also behind a `(` or `{` opener), and `env -C`/`--chdir`. A governed
   target activates command policy even from an ungoverned workspace or a directory outside
   any repository. Relative paths start at the payload workspace, with repeated Git `-C`
   paths chained in order; a bare `~` or a leading `~/` is the home directory. Other
   expansions, missing targets and target probe errors are ignored; more than 16 directory
   operands fails closed (`internal/agenthook/command_targets.go`). Under `hooks.scope: all`
   a `pre-tool` command outside any repository is judged too (`judgedEverywhere`).
7. **Judge.** The process environment first, then the worker question-tool check when `PRAETOR_SESSION_ROLE=worker` ([Worker session question refusal](#worker-session-question-refusal)), then the command policy, then the forge-text foreign-reference guard ([Forge-text foreign-reference guard](#forge-text-foreign-reference-guard)).
8. **Encode.** The verdict in the client's dialect.

The native command policy also resolves literal commit guards before execution (`internal/agenthook/lease_sha.go`, `TestPolicyLeaseSHAPlanted`): 7–40 hex digits in `--force-with-lease=<ref>:<sha>` (or its space-separated form), the second positional argument of `squash_merge.sh`, and `gh pr merge --match-head-commit` (space or equals). Read filters require resolution only for full 40-digit names: `gh run list --commit`, commit names embedded in `gh api` paths, and positional names in `git log` or `git show` before `--`. Variables and command substitutions remain runtime values; leases without an explicit SHA and short read prefixes pass untouched. The check runs isolated `git cat-file -e <sha>^{commit}` through `util.RunGitProbeWithin`, with a shared three-second deadline, in the hook working directory adjusted by leading `cd` and Git's successive `-C` options. Missing commits, unresolved repositories and Git failures or timeouts refuse with `[BLOCKED BY HISS]`, naming the operand, its source and repository. This repository-aware rule runs in the native Go policy; the legacy Python adapter's static regex list remains unchanged.

## Forge-text foreign-reference guard

The `pre-tool` command evaluator runs `evaluateForgeTextRefs` (`internal/agenthook/forge_text_refs.go`, rule `forge-text-foreign-reference`) after the command policy. It applies `forge.ForeignReferenceFindings` (`internal/forge/foreign_references.go`) to every `gh` write call in a proposed shell command before execution so an agent cannot post an active reference (`owner/repo#N`, `owner/repo!N`, `https://github.com/owner/repo/(issues|pull|discussions)/N`) to an organisation outside the trusted list:

- **Scope.** `gh issue` (`create`, `edit`, `comment`, `close`, `reopen`), `gh pr` (`create`, `new`, `edit`, `comment`, `review`, `close`, `reopen`, `merge`), `gh release` (`create`, `edit`), and `gh api` calls whose endpoint path names `issues`, `pulls` or `comments` with a write method (`-X`/`--method` other than `GET` or `HEAD`) or field/input flags (`-f`, `--raw-field`, `-F`, `--field`, `--input`). Read-only `gh` commands (`gh pr view`, `gh api` GET/HEAD reads) are ignored.
- **Text sources.** The command is split into fields with `forge.ShellFields` and into chained commands at `targetCommandSeparator` (`;`, `&`, `&&`, `|`, `||`), tracking the working directory through `cd`, `pushd` and `env -C`/`--chdir` (`internal/agenthook/command_directories.go`). For each scoped `gh` call the hook checks the call's fields joined by spaces (covering inline `--body`/`-b`, `--title`/`-t`, `--subject`/`-t`, `--comment`/`-c`, `--notes`, `-f`/`-F`/`--field`/`--raw-field` arguments and quoted `"$(cat <<'EOF' ...)"` bodies), or the whole command text when the call reads its body from standard input (`-`, `/dev/stdin` or `/dev/fd/0` via `isStdinTarget` on `-F`, `--body-file`, `--notes-file`, `--input` or `-F`/`--field name=@<stdin>`, covering unquoted here-documents). It also reads every file the call names (`--body-file`/`-F <path>` on `issue`/`pr`, `--notes-file`/`-F <path>` on `release`, `--input <path>` and `-F`/`--field name=@<path>` on `api`, and `$(cat <path>)` inside the call) up to 1 MiB (`maxForgeTextFileBytes`, `util.ReadFileLimited`). The guard fails closed on an unreadable named file, a file over 1 MiB (`maxForgeTextFileBytes`), more than `maxForgeTextFiles` (32) named files per `gh` call, more than `maxForgeTextSegments` (256) command segments, more than `maxForgeTextWords` (4096) shell words or any `forge.ErrShellReadLimit` error, or any other `forge.ShellFields` error on a command holding a `gh` write word (`ghWriteWordPattern` in `internal/agenthook/forge_text_refs.go`, `TestForgeTextRefsBoundaryAndFailClosedCases`). Trusted organisations are resolved by `forge.ResolveOwnOrganizationSources` from the CLI-selected operator layers, each command directory's git worktree manifest (`forge.own_organizations`), and the repository owner (`GITHUB_REPOSITORY`, the `origin` remote, or a valid manifest's `repository.owner`). Directory tracking reuses `commandBase`, `walkCommandWords` and `repositoryRoot`; a governed session root never selects another worktree's manifest. When no organisation list resolves, only the repository owner counts as own and the refusal states that fact.
- **Limits.** The forge guards skip the shell reader when there is no `gh` word. For possible forge commands, the foreign-reference guard bounds the input to 256 segments and 4096 words (`TestForgeTextRefsBoundaryAndFailClosedCases`). Inspection is static over the command string and the files it directly names at hook evaluation time, so text built at run time from shell variables, command substitutions other than `$(cat <path>)` or other files is not seen by the pre-tool hook (`praetorctl forge check-message`, `check-commits` and `validate-pr` still inspect the final text; see [Git hooks](git-hooks.md#forge-text-policy)).

A manifest that cannot load or validate is a named `manifest finding` in an allowed verdict when the text contains no active reference. Comments, thread replies, PR creation and the merge that repairs the manifest can proceed. Invalid manifests contribute no organisations: references are checked against the independent operator layer and repository identity, and the finding names those trusted sources. Without a valid source, references fail closed; outside references remain refused even with a valid manifest. Unreadable named text and parser limits still refuse the command. Repair legacy exception metadata with [`praetorctl exceptions migrate --write`](clang-tidy-coverage.md#migrate-legacy-exception-metadata); there is no bypass flag. `TestForgeManifestDeadlock`, `TestForgeManifestCommandDirectory`, `TestForgeManifestIndependentSources` and `TestForgeManifestMalformedAndUnreadableText` exercise these cases through the native hook.

An operator-policy load or validation error refuses the write, including plain text (`TestForgeOperatorPolicyFailureDeniesPlainWrites`). A repository-identity error remains a diagnostic while references to organisations independently trusted by the operator layer or a valid manifest remain allowed; outside references remain refused (`TestForgeIdentityFailurePreservesTrustedOrganizations`).

Tests: `TestForgeTextRefsRefusedPerForm`, `TestForgeTextRefsAcceptedCases`, `TestForgeTextRefsBoundaryAndFailClosedCases` and `TestForgeTextRefsOrganizationResolutionCases` in `internal/agenthook/forge_text_refs_test.go`. Order: `engine-forge-text-outside-ref-guard-20261031`.

## Pull request title limits

Operator layers can configure `forge.pr_title_limits` without embedding repository conventions in the engine. Both forge guards read the CLI-selected settings, including install-manifest documents after environment overrides; direct hook callers without selected settings retain the environment-only selection through `loadOperatorForgeSettings`:

```yaml
forge:
  pr_title_limits:
    - repo: example/widget
      max: 64
```

The list defaults to empty and accepts at most 64 records with `max` from 20 to 256. Repository names compare case-insensitively. Layers merge by repository key, with the later layer winning; an empty list preserves earlier records. Duplicate keys within a layer, malformed repositories, invalid maxima and merged lists over 64 records are refused by `config.ValidatePRTitleLimits` (`internal/config/operator_pr_title_limits.go`).

Every registered `pre-tool` client checks `gh pr create`, its alias `gh pr new` and `gh pr edit` before checkout governance, including in ungoverned checkouts. The hook counts Unicode code points in the last explicit `--title` or `-t` value after shell unquoting. Separate, attached short and `=VALUE` forms work. A title at the limit passes. A longer title triggers `pr-title-limit` with the target, measured length, limit and title.

Run one plain command with literal arguments. For example, to supply a body on standard input, use

```bash
gh pr create --repo example/widget --title 'Fix the cache' --body-file - <<'BODY'
The cache now expires after ten minutes.
BODY
```

The program word must be `gh`. Literal command-local assignments, quoting and escapes are supported. Redirects such as `2>&1`, here-strings and here-documents belong to that command. Their operands and bodies never supply title or repository flags. Quote a document delimiter to keep substitutions literal. All flag values must be literal, including the body and labels. For example, `--body "$body"` is refused because it expands a variable. Use a quoted here-document as shown above for multiline text.

An edit without a title, interactive creation and `--fill` alone pass. A known repository without a configured limit also passes. On a capped or uncertain target an unknown shorthand in an option cluster is refused by name because it could hide a title or consume its value.

A literal repository flag wins over a literal `GH_REPO` assignment on the same command. Without either, the hook requires no inherited `GH_REPO` and exactly one remote with an unchanged effective fetch URL on the configured forge host. The last of `--repo VALUE`, `--repo=VALUE`, `-R VALUE`, `-RVALUE` and `-R=VALUE` wins. The checkout check compares the configured URL with one bounded `git remote get-url --all` read. The URL must name one owner and repository on `GH_HOST` (default `github.com`). A sole remote may have an empty or `base` marker.

An uncertain target uses the smallest configured maximum. Specify `--repo OWNER/REPO` or `-R OWNER/REPO` to select the target explicitly. Uncertainty includes other command-local environment changes without a direct target, multiple remotes, foreign hosts, rewritten or malformed URLs, conflicting markers and failed Git reads. For maxima of 20 and 80, an uncertain 20-character title passes with a notice even outside governed checkouts. A 21-character title is refused with the reason.

The reader checks source text without running it. Run the title change separately. Shell lists, pipelines, subshells, functions, wrappers and aliases that launch a title change are refused even for a short title. An expansion before the action is known, such as `gh pr "$@"`, also triggers a refusal. Reads such as `gh pr list | grep new` pass. Quoted examples in search patterns or commit messages stay data. The reader cannot discover aliases defined elsewhere, commands assembled entirely at runtime, external script contents or changes made by another client.

For `gh api`, reads of pull requests, comments and reviews pass. The hook checks a literal `title=` field supplied by `-f`, `-F`, `--field` or `--raw-field` on writes to `repos/OWNER/REPO/pulls/N` or `repos/OWNER/REPO/issues/N`. Both paths can change a pull request title. The path selects the repository. For a GraphQL mutation, the hook accepts a single quoted title string or a title variable supplied as a literal field. A node ID alone cannot establish the repository, so the smallest configured maximum applies. Use `gh pr edit N --repo OWNER/REPO --title 'Title'` to select the target explicitly.

An empty list disables this rule. There is no default cap. Settings-read failures refuse title writes by name. See `internal/agenthook/pr_title_limits.go`, `internal/agenthook/pr_title_shell.go`, `internal/agenthook/pr_title_api.go` and the tests `TestPRTitleLimitsRedirects`, `TestPRTitleLimitsDynamicAction`, `TestPRTitleLimitsReadCommands`, `TestPRTitleLimitsAPIFields`, `TestPRTitleLimitsGraphQL` and `TestPRTitleLimitsRepositoryOrder`.

## Clock on every prompt

Agents that estimate the time write wrong timestamps into ledgers and commit bodies, so
`praetorctl hook <client> <event>` adds the system clock to the model's context. One builder
(`internal/agenthook/clock.go`) renders the line; each client receives it where its hook
interface accepts added context:

| Client | Prompt event | After a tool |
| :-- | :-- | :-- |
| Claude Code, Codex | `UserPromptSubmit` | `PostToolUse` |
| Gemini CLI | `BeforeAgent` | `AfterTool` |
| Antigravity (`agy`) | `PreInvocation`, as an ephemeral message | none: its `PostToolUse` output carries no context, so the clock arrives before each model call instead |
| opencode | the plugin's `messages.transform`, newest message from the user | the same transform, newest message from another role |

The clock line is added inside and outside a governed repository, so the hook launcher answers
the agy prompt row with `{}` when no engine is installed and the engine adds the line once it
is. The opencode renderer refuses a `praetorctl` path below a `.workingdir` directory, because
lane sandboxes hide those folders and the plugin would fail on every prompt
(`internal/clientsetup/opencode_clock.go`). Tests: `TestRunPromptClockAdapters`,
`TestRunPostToolClockAdapters` and `TestRunClockNegativeMalformedAndUnsupportedPairs` in
`internal/agenthook/clock_test.go`, and `internal/clientsetup/opencode_clock_test.go`.

The line rides on a skip or an allow after a tool, never on a block. A post-tool verdict that
blocks, such as a workspace root that cannot be resolved, keeps its reason on stderr and its
exit code; carried as context, it passed as a silent allow (#1386,
`TestRunPostToolRootLookupFailureStaysVisible`, `TestEncodeClockDeliveryPerOutcome`). A root
lookup that the deadline ends is the evaluator's timeout at post-tool, a stated skip
(`checkpoint due-status unavailable`), while pre-tool stays fail-closed on the same lookup
(`TestRunPostToolRootLookupPastTheDeadline`).

## Compaction

When a client compacts its context, a summary replaces the conversation. Three events keep
the open tasks across that step and report a session that no longer fits its window:

1. `pre-compact` saves a checkpoint and, where the client takes them, prints rules for the
   summary.
2. `post-compact` checks the summary against its size budget.
3. `compact-restore` reads the task ledger again and returns the open tasks to the context as
   a few lines.

None of them blocks a compaction or fails its client: every answer is exit 0, and every
failure is a line on stderr (`TestCompactionNeverFailsItsClient`,
`TestCompactionPanicIsAStatedLine`). A repository without `.standards.yaml` or without a
`.workingdir/` state folder is a stated skip.

A subagent's compaction is not the session's: it is not counted and writes nothing, where the
client tells the two apart. Claude Code marks it with `agent_id`. The opencode plugin asks for
the session's `parentID`, which a child session has and a fork does not, and runs no hook for a
child (`TestOpenCodePluginRunsTheCompactionHandlers`); a session it cannot read counts as a
main one, and it says so. Codex and Gemini CLI document no such field on their compaction
events (read 2026-12-25), so a subagent compaction whose hooks run there counts for the
session.

### Turn it on

[`praetorctl adopt`](#the-adopted-interceptor) registers the rows for Claude Code, Codex and
Gemini CLI. Adopted hooks call the engine directly. Its `unsupportedResponse`
returns a stated skip for a newer event on these clients
(`TestRunSkipsAnEventNewerThanTheEngine`). The [tracked launcher](#rollout-engine-skew-never-blocks-a-client)
also probes for support before calling the engine. Two clients need one more step:

- **Codex** skips a new or changed hook until you trust it. Open `/hooks` in the Codex CLI,
  review the three compaction hooks and trust them
  ([Codex hooks, "Review and trust hooks"](https://learn.chatgpt.com/docs/hooks), read
  2026-12-25). Until then Codex skips them, and warns at startup that hooks need review.
- **opencode** takes hooks from a plugin. `RenderOpenCodeClockPlugin`
  (`internal/clientsetup/opencode_clock.go`) renders one with the handlers; no command
  installs it, and adoption installs none. An empty restore can mean the
  hook skipped a call. The next request retries it without reusing old tasks.
  If a file or link occupies the checkpoints directory, the engine signals a
  final skip for that compaction so later requests avoid repeated lookups.

Upgrade the engine used by every client and admission job before adding
`hooks.compaction` to an [operator settings](effective-policy.md) document.
Older engines reject the entire document when they encounter the new key.
Before rolling back, remove that section from each settings layer, verify
ordinary guarded calls and admission, then restore the older engine.
If the older engine predates the stated skip for unknown events, remove the
adopted compaction registrations before switching to it.

Claude Code and Codex acknowledge restored tasks and notices only after the
session start response has been written. An interrupted write leaves the saved
tasks available to a retry (`TestSessionStartKeepsUndeliveredTasks`).

To send the line to a controller, set a command in an
[operator settings](effective-policy.md) document. It runs with no shell, `{line}` is
replaced by the line, and it runs in your home folder, so name a script by its full path (a
full path is accepted in the workstation layer only). The command is never read from a
repository's `.standards.yaml`: a cloned repository cannot make the hook run anything.
Use a directly executable program. A Windows batch file requires a shell, so the hook
rejects both explicit `.bat` and `.cmd` names and commands that resolve to those files.

```yaml
hooks:
  compaction:
    escalate_command: [notify-controller, --text, "{line}"]
```

### What each client gets

`praetorctl clients capabilities` reports these parts per client under `compaction`, with the
reason for each `unenforced` one (`internal/clientsetup/compaction.go`).

| Client | Checkpoint | Summary rules | Tasks return | Summary budget | Start fill |
| :-- | :-- | :-- | :-- | :-- | :-- |
| Claude Code | yes | yes | yes | yes | yes |
| Codex | yes | unenforced: no hook sets them | yes | unenforced: no summary in the payload | unenforced |
| Gemini CLI | yes | unenforced | only after a manual `/compress`, with a writable state folder | unenforced | unenforced |
| opencode | with the plugin | with the plugin | with the plugin | with the plugin | unenforced |
| Cursor | no row: its `preCompact` only observes and can tell the user ([hooks](https://cursor.com/docs/hooks)) | | | | |
| Copilot CLI | no row: its `preCompact` documents no output ([hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)) | | | | |
| Antigravity (`agy`), Cline | no: the client has no compaction event | | | | |
| Continue, Kilo | no: event not verified, no row | | | | |

Gemini CLI runs `PreCompress` before every turn's compression check, whether or not it then
compresses (`chatCompressionService.ts`, `v0.66.0`), and has no event afterwards. An
automatic `PreCompress` therefore refreshes the checkpoint without marking tasks for
restore. If no escalation command is configured, that event shows the ledger warning
once (`TestGeminiAutoAlertReleasesItsSlot`).

A manual `/compress` stores a restore mark in the session's record. The next turn returns the
tasks, notices and pending alerts. The hook marks them as delivered only after writing the
full response. If the ledger is unreadable, a retry can still use the saved tasks. An interruption
before that acknowledgment can repeat tasks on the following turn. The hook cannot tell
whether the client processed the bytes after accepting them
(`TestGeminiRestoreSurvivesInterruptedWriter`).

Where the state folder takes no write (read-only, full disk), the mark
is not stored, there is no second store, and no tasks come back. The compression itself then
shows you a `FACT <repository>-restore-unmarked-<hash>` line that names the ledger
(`TestGeminiNamesACompressionThatReturnsNoTasks`). The same happens while another process
holds the folder lock through the whole `PreCompress` hook
(`TestGeminiNamesALockedCompressionThatReturnsNoTasks`). A mark stored before the folder stopped
taking writes cannot be cleared, so the tasks then return on every turn. Claude Code, Codex
and opencode read the ledger at the restore and need no mark.

For Cursor, Windsurf and Copilot praetor writes context files and no hooks, and the engine
has no hook dialect for them (documentation read 2026-12-25). Claude Code's hook files are
also read by some other clients, Copilot CLI among them, whose payloads then meet the `claude`
rows; a payload without the expected members is a stated skip.

The opencode plugin keeps the returned tasks in every model request until the next
compaction, since a request's added text is not stored. After a plugin restart, a retained
assistant summary for that session triggers a fresh restore. Without that summary the
plugin waits for the next compaction event. A late reply from an earlier compaction
cannot replace the current tasks. The plugin gives each checkpoint a random identifier.
The engine stores its hash and checks it before marking the restore as delivered.
After a restart the plugin can still read a saved snapshot without consuming it
(`TestOpenCodeSupersededCheckpoint` and `TestOpenCodePluginRunsTheCompactionHandlers`,
which needs `node`).

### Checkpoint

One file per session, `checkpoints/<hash of the session id>.json` in the state folder the
hook's worktree uses: its own `.workingdir/` when it has one, else, for a linked worktree, the
main worktree's (`state.ResolveWorkingDir`). The task rows come from the `OPEN.md` of that
folder, so a linked worktree with a state folder of its own returns its own rows and not the
main ledger's (`TestALinkedWorktreeRestoresTheLedgerItUses`). Each owner-only file holds
up to 64 KiB. When all 64 slots are full, a new session replaces the oldest readable
record without a pending restore, notice or message. A line shown after the last failed
try or with no command configured can yield its slot. Lines that still have a retry or
have not been shown keep theirs (`TestPruneReleasesOnlyFinishedCompactionLines`).
If no record qualifies, the hook
reports the failed write and preserves the outstanding work
(`TestCompactionPrunePreservesPendingDelivery`). The file holds the branch,
the head commit, up to 50 dirty paths, the open task rows, the transcript path, the time and
the loop state. The session id is not a field of its own; the transcript path contains it
where the client names the transcript after the session, as Claude Code does. Git and the
ledger are read as `praetorctl state status` reads them, so a repository whose tracked files
use a clean filter, such as Git LFS, gets no dirty paths, with a note.

The task rows are the open rows of `.workingdir/OPEN.md` that name a branch or worktree
folder of this session: the current branch, the linked worktree the hook runs in, and the
worktrees the checkpoint session record lists or marks with a file of their own
(`TestRestoreReturnsThisSessionsRows`, `TestRestoreReadsTheWorktreeMarkers`). With none, the
newest five rows are taken and the restore text says they are not session-specific. `main` and
`master` never count as names.

The restore text stays under 2000 characters, shows at most `restore_max_rows` rows (10
unless set, 25 at most; never more than five where no row names the session), quotes each row
on one line under a note that rows are data and not instructions, and names the checkpoint file and
the full list (`TestRestoreTextStaysInsideTheBound`). Lines not sent have their own share of
that text, at most 800 characters, before any task row: each listed line is in it, a long one
cut at its end with its cause kept. The task rows take what is left, and the label counts the
rows cut to fit (`TestRestoreSharesItsTextBetweenLinesAndRows`,
`TestALineSurvivesFullSessionRows`, `TestALineSurvivesARefusedRecordWrite`).

The summary rules, their line break and what praetor appends to them stay within 10000
characters, the most Claude Code takes of one answer. Where appended text does not fit, the
rules are cut and stderr says so (`TestPreCompactAnswerStaysInsideTheCap`).

The restore reads the live ledger and Git. Only the opencode plugin supplies a shared
identifier for its checkpoint and restore. The text dates the last unused
snapshot and offers its rows only when the ledger cannot be read and the record can
be updated. Immediate restores also require a snapshot no more than 30 minutes old.
An automatic Gemini compression check preserves any pending manual snapshot.
A checkpoint that cannot be written is named
in the summary rules (Claude Code, opencode) or in a message to you (Codex, Gemini CLI), and
again in the restore text while the record takes no write
(`TestRestoreReadsTheLiveLedgerAfterAFailedWrite`,
`TestASecondRestoreNamesTheCheckpointAsEarlier`). Where no `checkpoints/` folder is there and
none can be made, the restore still reads the ledger. Where that name is taken by a file or a
link, every compaction hook skips the repository, the restore included: no checkpoint, no
summary rules, no tasks and no line, and stderr says so
(`TestRestoreReadsTheLiveLedgerWithoutACheckpointFolder`).
The ledger is read before any wait for the folder lock, so a lock another process holds costs
the record write and not the tasks, and the text says why the record was not written
(`TestRestoreReturnsTheTasksWhileTheFolderLockIsHeld`).
A record that cannot be read (not a regular file, over 64 KiB, not text, not a record) is
replaced, and called replaced only after the new one is written
(`TestUnreadableRecordIsReplaced`,
`TestAnUnreadableRecordIsCalledReplacedOnlyAfterTheWrite`). Where the cleanup does not get the
folder lock in time, the next write replaces a record that is text and no record, and says so
the same way (`TestAWriteOverAnUnreadableRecordNamesIt`,
`TestAFailedWriteLeavesTheUnreadableRecord`). One that is no regular file or not
text stays until a later cleanup gets the lock, and one over 64 KiB that still reads as a
record is replaced without that note. Staged copies that failed writes left are removed
(`TestStagedCopiesDoNotPileUp`). On Gemini CLI the turn that finds an
unreadable record returns the tasks, since the restore mark was in it
(`TestADamagedRecordReturnsTheGeminiTasks`).

### Budget and loop

Two conditions raise a line, each once per session record. A lost, replaced or pruned
record can raise it again. The examples below use the defaults. The values in
`hooks.compaction` replace those thresholds.

- **Summary too long**: more than 16000 characters (Unicode code points). 16000 passes,
  16001 raises it (`TestSummaryBudgetBoundary`).
- **Compaction loop**: three compactions in a row whose first request fills more than 60
  percent of the compaction window. A start at 60 percent or below resets the count
  (`TestStartFillRunRaisesAtTheThirdHighStart`), and so does a start that cannot be read or
  has no window to be measured against (`TestAStartPushedOutOfTheTailEndsTheRun`,
  `TestAnUnreadStartEndsTheRun`).

A third line reports a task ledger over its 1 MiB read limit. The recovery reader can
still return rows up to 8 MiB (`TestLedgerOverTheReadLimitRaisesANamedLine`).
Above 8 MiB, both restore and `state task archive` fail to read the ledger. First make
a private backup of `OPEN.md`, then move completed rows to a private archive by hand
until the file fits the recovery limit. Keep open tasks in the active file.

```text
FACT <repository>-ledger-limit-<hash>: OPEN.md is <n> bytes, over its 1048576 byte read limit; run praetorctl state task archive | session: <client>-<repository> | ledger: <path>
```

```text
FACT <repository>-compact-loop-<hash>: session <client>-<repository> needs fresh session | reason: summary 16882 > 16000 | compactions: 3 | checkpoint: <path>
```

A line goes out once in a normal run. A hook killed after delivery, a clock stepped back or an
outcome the record does not take repeats it, three tries at most
(`TestADeliveredLineIsRemovedAndNotRunAgain`,
`TestAClockSteppedBackRepeatsALineThreeRunsAtMost`). The line is stored as pending before the
command starts and removed after the command ends with exit status 0, and each try is written
into the record before its command starts:

- An event that finds a try running starts none
  (`TestAnOverlappingEventStartsNoSecondCommand`). A try without a stored outcome, as a killed
  hook leaves it, counts as running for 4 seconds
  (`TestAStartedTryBlocksUntilItsWindowEnds`).
- Where the record takes no write, no command starts. The line is on stderr and in what the
  event answers (`TestARecordThatTakesNoWriteStartsNoCommand`). Claude Code drops what a
  `PostCompact` hook answers ([hooks reference](https://code.claude.com/docs/en/hooks), read
  2026-12-25) and the opencode plugin reads nothing there, so a summary line raised at that
  moment reaches stderr only.
- A failed try is repeated at a later event, three tries in all. After the third no command
  starts for the line again, so a command that hangs delays three events at most
  (`TestAFailingLineGetsThreeTriesAndOneGiveUp`). The line is then shown again, marked as
  given up: by the compaction event itself on Codex and Gemini CLI, which show you its
  message, otherwise by the next restore, prompt or post-tool row
  (`TestAGivenUpLineIsShownOnlyWhereTheClientShowsIt`).

On Unix the command has 2 seconds before the hook asks its process group to stop.
The hook kills that group 1 second later if necessary. On Windows the deadline ends
the command and every process it started at once, through a job object.

A try starts only where the event has those 3 seconds and half a second to store the outcome left,
so a command never holds `post-compact` past 5 seconds of its 20-second limit
(`TestAStubbornCommandIsKilledAfterTheKillDelay` for the kill delay,
`TestACommandFitsIntoPostCompact` for the sum); otherwise the line stays for the next event
(`TestPostCompactStartsNoCommandItCannotFinish`). A folder lock another process holds uses up
the event's time (4.5 seconds for `post-compact`, 5 for `compact-restore`, 10 for
`pre-compact`), and all later record writes share one extra half second. The command's
output is discarded. The
record, stderr and the context hold the exit status and nothing it printed
(`TestUnsentLineSurvivesAStubbornCommand`, `TestCommandThatLeavesAChild`,
`TestCommandOutputNeverLeaves`).

A line not sent goes into the context once in a normal run. The restore text lists two such
lines at most; a further one comes with the next prompt or post-tool row, or the next restore
(`TestOnlyAListedLineCountsAsShown`, `TestALineTheContextGotIsNotRepeated`). A line cut to fit
counts as shown (`TestCutLinesCountAsShown`). A post-tool answer that the environment check
denies carries no context, so its line is not marked shown and comes with a later row
(`TestADeniedPostToolKeepsTheLine`); the stop row takes no line (`TestAStopRowTakesNoLine`).
While the record takes no write nothing can be
marked as shown, so a line can appear again, and the restore then lists up to three, one for
each reason, since no later event could tell which one is left. Claude Code does
not document whether `PostCompact` runs before or after the `compact` session start, so a
line can arrive with the next engine prompt or post-tool row, or with the next compaction's
restore text.

The window is `window_tokens` when set, else the token count the client reported before that
compaction; the line names which. The count before a manual compaction is what the session
held, not a window: it is measured against the last automatic compaction's count, and cannot
be measured when there was none (`TestManualCompactionAtLowFillRaisesNothing`,
`TestAManualStartIsMeasuredAgainstTheAutomaticWindow`). Claude Code declares its transcript
format internal. The transcript filename must match the session id plus `.jsonl`.
The marker and the first usage row must carry the session's `sessionId`.
The marker timestamp must fall between the saved checkpoint and the
measurement. Missing or conflicting evidence invalidates the sample.
The reader takes only a fixed list of members from the last 4 MiB. Any other shape is
recorded as `unavailable`, never as zero
(`TestUnreadableTranscriptIsUnavailableNeverZero`). It is read at the first engine `prompt`,
`post-tool` or `stop` row after the compaction. Adoption registers none of those, so in an
adopted repository it is read at the next `pre-compact`, and the loop line arrives one
compaction later (`TestStartFillReadAtTheNextCompaction`).

### Settings

All keys are under `hooks.compaction` in an operator settings document.

| Key | Default | Accepted values |
| :-- | :-- | :-- |
| `instructions_file` | empty (built-in rules) | path of a text file of at most 9999 characters, absolute or relative to the file that sets it |
| `summary_max_chars` | `16000` | 1 to 1000000 |
| `start_fill_percent` | `60` | 1 to 100 |
| `consecutive` | `3` | 1 to 100 |
| `window_tokens` | `0` (the client's count) | 0 to 100000000 |
| `restore_max_rows` | `10` | 1 to 25 |
| `escalate_command` | `[]` (run nothing) | a bare command name or a full path, then up to 15 literal arguments, one of them containing `{line}` |

## Subagent text register gate

The agent-traffic events reuse the same bounded stdin, workspace resolution, record mode and
dialect encoder as command hooks. `pre-dispatch` extracts the brief's `task:` field through
the Caveman scanner, verifies that routing declares the label, resolves
`register.tasks.<label>`, and calls the shared runtime validator with kind `brief`. An
internal result must pass Caveman; docs and social results remain full prose by policy.
A brief that sets `readonly: true` or `read-only: true`, or names a read-only agent type,
receives the read-only context projection; see [Read-only dispatch](#read-only-dispatch).
The label and the manifest resolve through `config.LoadRegisterTaskAuthority`, the same
digest-bound `config.RegisterAuthority` snapshot that `compile-context` renders, so every
resolution names the manifest SHA-256 that `config.ValidateEmission` requires
(`internal/agenthook/agent_brief_authority_test.go`).

The text register block in `AGENTS.md` tells agents that this gate denies a brief without
`task:` only where the repository registers it. `agenthook.DispatchGateRegistered`
(`internal/agenthook/dispatch_gate.go`) reads `.claude/settings.json`, `.codex/hooks.json` and
`.gemini/settings.json` and counts the `pre-dispatch` row as registered where the adoption
merge would find it present: the engine call or the skew guard, in a group whose matcher
covers the dispatch tool. The handler shape comes from `agenthook.NativeHooks`, the helper
adoption registers the pre-tool row with. A file that is absent, refused by the confined read
or not strict JSON proves no registration, so a Gemini settings file with comments counts as
none. `compile-context` and `praetorctl adopt` both ask it, so the block an adopted
repository receives verifies unchanged (`TestDispatchGateRegistered_Positive`,
`TestDispatchGateRegistered_Negative`, `TestDispatchGateRegistered_Boundary`).

A brief that names forge issues is also checked against their claims. `issue:` lines list the
issues and a `session:` line names the session that must hold them; `pre-dispatch` refuses an
issue another live session claims, an unclaimed one and one whose claim it cannot read
([issue claims](issue-claims.md), `internal/agenthook/dispatch_claims.go`). A brief that names
no issue skips the check.

## Review return claims

At `SubagentStop` (`post-return`), a return from a dispatch whose task label is a review or audit
label is also checked against what it claims (`internal/agenthook/return_claims.go`, issue #1713).
The labels come from the repository's routing vocabulary: every label whose name holds `review`
or `audit`; unreadable routing labels skip the check with a reason instead of falling back to
defaults.

- Cited files: every `path`, `path:N`, `path:N-M`, `path:N:col`, `path#LN-M` and a list of line
  numbers after a path resolves against the governed root. A missing file, or a line or range end
  past the end of the file, is a miss. Trailing sentence punctuation is stripped and absolute paths
  under the root count; plain words, dotted symbols, bare file names without a directory,
  host-like tokens and paths outside the root are not citations
  (`internal/caveman/return_claims.go`). A file extension is recognised by its shape, so no
  per-repository list exists.
- Claimed runs: backticked spans and items that start with a dollar sign and a space in the `ran` or `commands` field are compared
  with the Bash calls of the Claude subagent transcript, read through `forEachClaudeTranscriptLine`,
  the one bounded transcript loop the usage totals share (`internal/agenthook/claude_usage.go`).
  A claimed command with no such call is a miss; prose in those fields is not a claimed run.
  Codex has no transcript reader, so its claimed runs are stated as unmeasured, never passed.
- Misses deny the return with the list, under the same contract as the register gate: the
  subagent receives them as its next instruction; after `stop_hook_active` the deny becomes a
  stated skip (`internal/agenthook/agent_traffic.go`).

## Claude subagent model and effort

The routing catalog's optional `claude_subagent` table maps a validated task label
to a native model alias and optional effort. Claude's `pre-dispatch` hook adds
these through PreToolUse `updatedInput` only when the Agent call names neither
field. Existing read-only prompt rewrites survive, and the applied route is
retained in the dispatch correlation for receipts. Unlisted labels retain session
role defaults. See [catalog configuration and bounds](../standards/model-routing-and-fanout.md#claude-subagent-overrides)
and `internal/agenthook/claude_subagent_test.go`.

Review work has three labels in the built-in vocabulary and in the shipped
`routing.yaml`: `code_review` for a diff or change review, `review` for the same
work under the name existing briefs use, and `pr_body_check` for a pull request text
checked against its change. The hook admits all three under both vocabularies and
still refuses a near-miss label (`TestClaudeAdmitsReviewLabels` in
`internal/agenthook/agent_brief_authority_test.go`).

## Claude subagent outcome receipts

Each labeled background Claude subagent appends one outcome at `SubagentStop` (`post-return`),
before removing its active correlation entry, to `.workingdir/routing/outcomes.jsonl` under the
repository root returned by `state.ResolveWorkingDir` (`internal/state/resolve.go`). A linked
worktree without its own `.workingdir` writes to the main worktree's state folder instead of
creating a private state folder in the worktree. Unlabeled entries write no outcome. The log
remains private and Git-ignored; the efficiency collector reads the same store. Implementation:
`internal/agenthook/claude_outcomes.go`; lifecycle fixture:
`TestClaudeBackgroundReceiptLifecycle` in `internal/agenthook/claude_receipts_test.go`.

| Field | Measurement |
| --- | --- |
| `task`, `lane` | Brief task label; `claude-subagent`. |
| `target`, `effort` | Applied routing override, otherwise the requested Agent input; absent model becomes `default`, absent effort remains empty. |
| `resolved_model`, `duration_ms` | Launch receipt (`async_launched`) `resolvedModel` (`none` when absent) and elapsed milliseconds from reservation `CreatedAt` to `SubagentStop`. |
| `tokens` | Whole-run sum of assistant-row input, output, cache creation and cache read tokens from the subagent transcript. |
| `result`, `note` | Validated handback verdict classification and any measurement gap. |
| `identity` | Resolved model, `claude-code`, prompt or task digest and reserved manifest digest; unavailable harness version is `unknown`. |

`SubagentStop` supplies `agent_transcript_path` (`.../<session>/subagents/agent-<agent_id>.jsonl`).
The reader accepts the path only when it is absolute, its parent directory is named `subagents`,
and its base name is `agent-<agent_id>.jsonl` matching the payload's `agent_id`. It reads through
`util.ReadConfinedLimited` with bounds of 64 MiB, 100,000 lines and 8 MiB per line. Unreadable,
rejected, malformed or oversized input records zero tokens and `tokens unread` in the note.
Tokens are bounded to 0..1,000,000,000,000. Old outcome rows without `tokens` or `effort` still
read (`internal/router/outcomes_usage_test.go`). The bounded transcript parser
(`forEachClaudeTranscriptLine` in `internal/agenthook/claude_usage.go`) is shared with review
return claim checking, extracting recorded Bash tool calls to compare against claimed command runs.

The verdict comes from a confirmed `SubagentHandback`, or, for a subagent that returns without
one, from the return text `SubagentStop` validates. Verdicts `pass`, `green`, `ok` and `done`
yield `ok`; `fail`, `red`, `blocked` and `partial` yield `fail`. Any other word, or no verdict,
yields `fail` with `verdict <word>` or `verdict none` in the note. Notes combine verdict and
token gaps when both occur. State-folder resolution or outcome append failure never changes the
`SubagentStop` decision: the failure is reported in its Notice.

Routing changes under U4 require at least 20 receipted runs per compared label and route,
equal pass rate and fewer whole-run tokens before changing that label. These receipts provide
the measurements; recording them does not change routing automatically.

## Routing implementation briefs off the Claude lane

Repositories can opt selected routing task labels into a lane picker in
`.config/models/routing.yaml`:

```yaml
offload:
  labels: [feature_implementation, multi_file_refactors, unit_test_suites, ci_debugging]
```

Each label must occur in a tier's `target_tasks`. An absent `offload` block leaves dispatch
unchanged. The rule applies only to Claude's `pre-dispatch` hook, after brief validation and
before the hook reserves a dispatch correlation.

Set `PRAETOR_LANE_PICKER` to an absolute executable path. Without that variable, the hook
reads the first line of `$XDG_CONFIG_HOME/praetor/lane-picker`; when `XDG_CONFIG_HOME` is
unset, it reads `~/.config/praetor/lane-picker`. The file contains the absolute executable
path. An absent file leaves dispatch unchanged. The environment variable takes precedence.

The hook runs `[path, "pick", task_label]` directly, with closed stdin, a 20-second deadline
and a 64 KiB stdout cap. Exit 0 means an off-Claude lane has room: stdout's first line must
be `<lane> <instruction>`. Exit 3 keeps the dispatch on Claude. Other exits, timeouts,
missing executables and unreadable output allow the dispatch with a notice:
`lane picker unavailable: <cause>; dispatch stays on the Claude lane`. A successful pick
denies the Claude dispatch with `[ROUTED] task <label> runs on <lane>, not the Claude lane:
<instruction> (lane picker <path>)`; the session can use the named lane and instruction.

Claude's pre-tool hook stores the label, resolved register row and effective route, plus a
rewritten prompt's digest; it never stores the prompt body. Its post-tool launch receipt atomically
binds that row to the native agent id and records `resolvedModel`. The private bounded
store lives below Git's shared directory at
`$GIT_COMMON_DIR/praetor/agenthook-correlations`, so an isolated agent worktree reaches the
same correlation as its parent without adding working-tree state. Failed and auto-mode
denied launches remove their pending row. A pending row otherwise expires after five
minutes; an active agent row expires after 24 hours.

The store holds at most 128 rows (`MaxCorrelationEntries`,
`internal/agenthook/correlation.go`). A launch at that cap evicts the least recently
written row instead of refusing, so bindings leaked by agents killed before `SubagentStop`
never shut off later launches. An evicted agent is unowned, so its return is a stated skip.
Each sweep also removes an atomic-write temporary file older than the two-minute lock lease,
which a writer killed mid-write leaves behind. Only rows count against the cap: temporary
files and entries Praetor did not write do not, and the sweep leaves the latter alone. One
sweep reads at most 1,024 directory entries (`correlationScanLimit`); a directory with more
fails closed with that bound in the error rather than being read in part. To reset the store
by hand, delete the `praetor/agenthook-correlations` directory under the path
`git rev-parse --git-common-dir` prints. Every bound agent then reports as unowned, and the
next launch creates the directory again (`TestCorrelationStoreEvictsOldestAtCapacity`,
`TestCorrelationStoreFullOfRowsSurvivesDebris`, `TestCorrelationStoreScanBoundIsNotTheRowCap`,
`TestClaudeDispatchSurvivesAFullStoreOfLeakedBindings`).

Every store operation takes the lock file `.lock` in that directory for one sweep and one
atomic write, so parallel launches queue on it. A hook waits up to five seconds for the lock
(`correlationLockWait`, half the 10-second dispatch budget), and its own deadline ends the
wait earlier. A lock older than the two-minute lease belonged to a hook that died and is
reclaimed. A wait that runs out is a store failure, `correlation store remained locked for
5s`, which the pre-launch gate denies. The wait used to be a fixed 400 ms, which 16 parallel
launches outlasted on a Windows runner (#558; `TestCorrelationStoreWaitsForASlowHolder`,
`TestCorrelationStoreLockWaitEndsAtItsBound`, `TestCorrelationStoreReclaimsStaleLock`).

Claude Code 2.1.271 and later can deliver an auto-mode report through the documented
`SubagentHandback.tool_input.message` field. The `pre-handback` hook checks that message
before delivery, using the `session_id`, `agent_id`, and `tool_use_id` supplied to subagent
tool hooks. It stores a digest binding that tool use to the validated report, together with its verdict
word for receipts.
`handback-receipt` marks delivery after the tool succeeds and only when the delivered input
matches that digest. Failure or permission denial clears only the matching provisional
digest and verdict, so a stale event cannot alter a newer attempt. `SubagentStop.last_assistant_message`
remains the checked fallback when delivery did not complete. After a confirmed handback,
`SubagentStop` removes the binding without treating its optional closing text as the report. See the
[Claude Code hook reference](https://code.claude.com/docs/en/hooks#subagentstop).

Claude rejects an explicitly foreground `Agent` call because its return can precede the
dispatch receipt needed for correlation. An omitted background flag keeps the client's
documented background default, which is background only from Claude Code v2.1.198
(`tool_response.status` under the
[Agent tool input](https://code.claude.com/docs/en/hooks#agent) of the hook reference). On an
older client, an omitted flag runs the agent in the foreground. Its receipt then reports
`completed`, which the receipt hook refuses, the pending row expires after five minutes, and
the agent's return is an unowned skip. Set `run_in_background: true` on those clients.

A deny at `SubagentStop` blocks nothing: Claude Code and Codex keep the subagent running
and hand it the reason as its next instruction (exit 2 table and `SubagentStop` decision
control in the [Claude Code hook reference](https://code.claude.com/docs/en/hooks#subagentstop);
[Codex hooks](https://developers.openai.com/codex/hooks)). `SubagentStop` also fires for
Claude Code's internal agents, such as prompt suggestions and `/btw` side questions. The
return boundary therefore denies only a register violation or review claim mismatch in a
Praetor-owned return, which the subagent can rewrite, and a payload it cannot decode, which
fails closed:

- The Claude row's matcher `^.+$` never matches an empty `agent_type`, so internal agents of
  a session without a named agent never reach the hook.
- An agent without an active binding is not Praetor-owned: an internal agent under a named
  session agent, an SDK or foreground launch without a dispatch receipt, a completed agent
  the parent resumes, or an expired binding. Its `SubagentStop`, `pre-handback`,
  `handback-receipt` and `handback-abort` calls report `no Praetor-owned dispatch binds this
  agent` as a skip (`unownedAgent`, `internal/agenthook/agent_traffic.go`).
- A correlation store failure at `SubagentStop` is a skip that names the fault
  (`subagent return not judged: …`). The pre-launch gate still fails closed on the same fault.
- Review and audit return claims are resolved against the repository root and the subagent
  transcript (`internal/agenthook/return_claims.go`). For subagents dispatched with a review
  or audit routing label, `SubagentStop` extracts cited paths, line numbers and ranges
  (`path:N`, `path:N-M`), and claimed runs from the return text. Any cited path absent from
  the repository, or pointing to a line or range past the end of the file, denies the return
  with `[BLOCKED BY HISS] return claim:` so the subagent can correct the citation. Claimed
  runs are verified against recorded Bash tool calls in the Claude subagent transcript; a
  claimed command without a matching call is denied. For Codex, claimed runs are reported as
  unmeasured skips (`codexReturn`, `internal/agenthook/agent_traffic.go`). Non-review tasks
  pass claim checks without inspection.
- `stop_hook_active` bounds the retry: once a stop hook has continued the subagent, a second
  deny becomes a skip and the binding is released, so it cannot outlive the agent. A later
  resume of that agent is unowned, like any completed agent (`evaluateAgentReturn`,
  `internal/agenthook/agent_traffic.go`; `returnBoundary`, `internal/agenthook/evaluate.go`).
  The bound also covers a payload that fails to decode, such as one without `agent_id`:
  `Dialect.Decode` keeps its `stop_hook_active` flag, so the first stop is denied as
  `Invalid hook input` and the continued one is a skip. Only a JSON `true` counts; an
  absent or non-boolean flag keeps the deny.
- Codex enforces no register at this boundary, so every Codex `SubagentStop` result is a
  skip, including a null `last_assistant_message`. Claimed runs in its return text are
  reported as unmeasured skips rather than silently passed.

`internal/agenthook/agent_return_boundary_test.go` replays each case.

Codex exposes both the dispatch brief and `SubagentStop.last_assistant_message`, so its
brief and return capture adapters are tracked and replayed. The current spawn
`PostToolUse` payload does not expose a documented key that links the tool call to the
later subagent id. Praetor therefore does not infer that ownership: the return hook checks
the bounded body shape and reports an explicit skip, while `register_enforcement` remains
`unenforceable`. No unusable pending correlation row is stored.

Gemini's documented `invoke_agent` input exposes the prompt, so Praetor gates its brief.
The generic hook schema does not document the nested field containing that tool's returned
report, and no redacted native recording is tracked. Gemini return capture and register
enforcement therefore remain `unenforceable`; Praetor does not install an `AfterTool`
return gate based on an inferred shape. AGY's documented `invoke_subagent` input exposes
one to 64 `Subagents[].Prompt` values and therefore gates briefs. Its documented post-tool
and stop payloads expose no subagent return body, so AGY return capture and full register
enforcement are also `unenforceable`. OpenCode v1, Continue, Cline, and Kilo have no
audited native text boundary and report all three states as `unenforceable`.

`clients capabilities` reports `brief_capture`, `return_capture`, and
`register_enforcement` independently. A tracked, replay-tested adapter is
`adapter-defined` with activation `unverified`; only a redacted payload recorded from the
installed native client may promote that activation to observed. Static configuration is
never that proof. `return_capture` proves that the body can be decoded, not that the task
register can be recovered; the separate `register_enforcement` state carries that claim.
Main-agent `Stop` and Gemini `AfterAgent` keep their checkpoint purpose: no Caveman hook is
registered on a human-operator reply surface.

### Read-only dispatch

A dispatch is read-only when its brief sets `readonly: true` or `read-only: true`
(`caveman.ExtractBriefReadOnly`; any other value denies the brief), or when it names a
read-only agent type (`agentcontext.IsReadOnlyRole`): Claude's `tool_input.subagent_type`,
AGY's `Subagents[].TypeName` or `Subagents[].Role`. Its agent should receive the compiled
read-only projection, `AGENTS.readonly.md`, which `compile-context` writes beside the vendor
files and `compile-context --verify` checks. Only a channel that reaches the subagent itself
counts. Each client offers a different one, or none:

| Client | Channel | What the hook returns |
| :-- | :-- | :-- |
| `claude` | `PreToolUse` `updatedInput` on the `Agent` tool | `permissionDecision: "allow"`, a `permissionDecisionReason` naming the rewrite, and the whole `tool_input` with `prompt` replaced by the banner, the projection inside `<read-only-context>` and the original brief. Every other field comes back unchanged. |
| `claude` | `SubagentStart` `additionalContext` | The projection, for a read-only agent type only. The event carries `agent_id` and `agent_type`, no prompt, so a brief marker cannot reach it. |
| `agy` | `PreToolUse` `overwrite` on `invoke_subagent` | `decision: "allow"`, a `reason` naming the rewrite, and `overwrite: {"Subagents": [...]}`: the whole array, each read-only entry's `Prompt` rewritten as for Claude, every other key and entry unchanged. |
| `codex`, `gemini` | none | The allow, with `read-only projection not delivered: <client> has no channel that reaches the subagent` on stderr. The subagent loads the full context; the brief's `readonly` field is its only read-only signal. |

Why these channels:

- `PreToolUse` `additionalContext` reaches the context of the agent that called the tool,
  the parent, never the subagent. `updatedInput` replaces the whole input object, so the
  hook returns every field ([hooks reference](https://code.claude.com/docs/en/hooks),
  "PreToolUse decision control"). Deny and ask rules still apply to the `allow`.
- `SubagentStart` cannot block. Its `additionalContext` lands in the subagent's context
  before its first prompt, but Claude Code caps it at 10,000 characters and moves a longer
  value to a file it does not ask the agent to read (hooks reference, "JSON output"). A
  projection over the cap is therefore replaced by the banner and the path of
  `AGENTS.readonly.md` to read. This repository's projection is over the cap.
- AGY's `PreToolUse` output has `decision`, `reason`, `permissionOverrides` and
  `overwrite`, and no `additionalContext`. `overwrite` is a shallow, top-level merge into the
  tool call's arguments, so a nested array is replaced whole, and the agent is told which
  keys a hook rewrote. This is the contract embedded in the installed AGY 1.3.3 binary,
  re-read on 2026-10-10.
- Codex and Gemini document no hook output that changes a dispatch or adds context to the
  launched agent, so the hook names the substitution instead of claiming a delivery.

Failures are never silent:

- **No projection.** A read-only dispatch without a readable `AGENTS.readonly.md` holding
  the read-only banner is denied for `claude` and `agy`, with `run praetorctl
  compile-context` in the reason. The full context is never sent in its place. At
  `SubagentStart`, which cannot block, the agent receives the banner and the reason.
- **Refused rewrite.** A session can refuse input changes from a hook. The pending dispatch
  row stores the SHA-256 of the rewritten prompt, and the `dispatch-receipt` row compares
  the `tool_input.prompt` the agent launched with. On a mismatch it exits 2, which hands the
  parent `read-only projection not delivered: agent <id> launched without the rewritten
  prompt`. The binding is kept, so the return is still judged.

Unverified: whether `PostToolUse.tool_input` carries the rewritten input. If a client
reports the original input there, every read-only Claude dispatch reports non-delivery: a
loud false alarm, never a silent pass. A redacted native recording would settle it.

`internal/agenthook/readonly_dispatch_test.go` covers each client, both failures and the
context cap. `internal/agentcontext/readonly_test.go` and `readonly_probe_test.go` cover
the projection: every gate-list command (`make verify-all`, `state sync`, `state task`
except `list`, `make state-audit`, the checkpoint hooks, `commit with sign-off`,
`git commit|push|add`) leaves fenced blocks, table cells, list items and rule sentences,
wherever the rule sits, while a clause that forbids one, such as "Never `git push --force`",
stays.

## Verdicts

| Situation | `claude`, `codex`, `gemini` | `lefthook` |
| :-- | :-- | :-- |
| unsupported or malformed arguments | exit 2, usage on stderr | exit 2, usage on stderr |
| well-formed pair no row of this engine carries (engine skew) | exit 0, `praetor hook: this praetorctl serves no <client> <event> row: …, skipped` on stderr | same |
| stdin missing, empty, over 1 MiB, not one JSON object, late | exit 2, reason on stderr | exit 1, reason on stderr |
| payload event contradicts the argument | exit 2 | exit 1 |
| command tool without a command string | exit 2 | exit 1 |
| workspace relative, missing, or Git cannot answer | exit 2 | exit 1 |
| no repository, no governed command target | exit 0, `praetor hook: no repository, skipped` on stderr | same, and no marker |
| no repository, `hooks.scope: all`, `pre-tool` with a command | policy still evaluated (see below) | same |
| repository without `.standards.yaml`, `hooks.scope: governed` (default) or other events under `hooks.scope: all`, no governed command target | exit 0, `praetor hook: workspace not governed, skipped` on stderr | same, and no marker |
| ungoverned workspace or no repository, the command acts in a governed repository (step 6) | policy evaluated as in that repository | same |
| repository without `.standards.yaml`, `hooks.scope: all`, `pre-tool` with a command | policy still evaluated (see below) | same |
| environment check fails | exit 2 | exit 1 |
| command matches a policy rule | exit 2, `[BLOCKED BY <rule>] …` on stderr | exit 1, same text |
| allowed | exit 0, both streams empty | exit 0, `PRAETOR_COMMAND_POLICY_OK` on stdout for `pre-tool`, nothing for `environment` |

A skip is a neutral allow that always states its reason; it never prints the marker,
because no policy was evaluated. Reasons are bounded to 4096 bytes and never echo the
command, which may carry a secret. A deny keeps its exit code even when the client has
already closed a stream.

## Rollout: engine skew never blocks a client

An engine installed before a row existed answers that row with its usage and exit 2. Claude
Code, Codex and Gemini CLI all document exit 2 as a block. Claude Code and Gemini CLI
document every other exit code as a non-blocking error: they report it and the action
proceeds ([Claude Code hook reference](https://code.claude.com/docs/en/hooks),
[Gemini CLI hooks](https://geminicli.com/docs/hooks/), both fetched 2026-09-26), so a
missing command, the shell's status 127, blocks nothing either. The Codex hook documentation
([Codex hooks](https://developers.openai.com/codex/hooks), fetched 2026-09-26) describes only
exit 0 and exit 2, so how Codex treats exit 1 or status 127 is unverified. The same page
treats exit 0 with no output as success, yet says `SubagentStop` expects JSON on stdout when
it exits 0, so whether Codex accepts an empty-stdout skip on the `codex post-return` row is
unverified as well. AGY documents no exit codes at all, only the decision object on stdout;
a report on the Google AI developer forum says a nonzero `PreToolUse` exit blocks the tool
call.

So an engine older than the subagent rows would stop every Claude `Agent`, Codex
`spawn_agent`, Gemini `invoke_agent` and AGY `invoke_subagent` launch, and keep a Claude or
Codex subagent that reaches `SubagentStop` running, until someone reinstalled. Two layers
keep that from happening.

**The skew guard.** The tracked client files of this repository call
`praetor_hook.py <client> <event>`, not `praetorctl` from `PATH`. The engine that is already
installed cannot be changed, so the check runs before any engine sees the call. Every engine
version prints the pairs it serves when `praetorctl hook` runs with no arguments. The guard
asks each candidate in order and hands the call, stdin included, to the first that lists the
pair:

1. `bin/praetorctl` of the checkout the guard belongs to. `make hook-cli` builds it from
   that tree, and the Git hooks rebuild it after a checkout or merge that changes Go sources,
   so it serves the rows the tree registers. Outside a checkout, as in an installed AGY
   plugin, there is no such candidate.
2. `praetorctl` from `PATH`, the installed engine.

The chosen engine's stdout, stderr and exit code reach the client unchanged, so a deny stays
a deny. When no candidate lists the pair, or none exists, the guard drains the payload and
exits 0 with the reason on stderr:

```text
praetor hook: no engine serves claude pre-dispatch (checked /home/example/.local/bin/praetorctl); gate unenforced until bin/praetorctl rebuilt (make hook-cli) or engine reinstalled (make dev-install), skipped
```

The stop row does not fail open. When no engine serves `claude`, `codex` or `gemini` `stop`,
the launcher runs the checkpoint adapter `.config/agent/hooks/checkpoint.py` (the call the
stop registration made before the engine row) on the same stdin, and prints one stderr line
naming the fallback:

```text
praetor hook: no engine serves claude stop; falling back to checkpoint.py (checkpoint and ledger only, prose questions not judged)
```

The stop gate is then as strict as before the engine row, minus the prose-question check,
which only the engine has; the stderr line says so. The launcher waits `STOP_FALLBACK_TIMEOUT`
(70 s) for the adapter, longer than the adapter's own backstop (`HOOK_LIMIT` 55 s plus the
12 s stop allowance `HOOK_STOP` in `.config/agent/hooks/checkpoint.py`), so an adapter that
hangs answers with its own block and the launcher never turns it into a non-blocking exit 1;
both 5 s probes plus 70 s still end before the 90 s client timeout
(`TestStopFallbackOutwaitsTheAdapterBackstop`). It also covers an older engine that
lists no stop row, so that engine never answers `stop` with its usage and exit 2 on every
pass.

Installed-engine skew remains for the other direction. An installed engine that already lists
`praetorctl hook claude|codex|gemini stop` (since 15d69c050, 2026-09-19) but predates the
stop semantics of this change is handed the call whenever `bin/praetorctl` is missing or
stale, as in a fresh worktree before `make hook-cli`. That engine ignores `stop_hook_active`
for the stop event and exits 2 on every pass: no `continue:false` halt, no state audit and
no prose check, so an agent cannot clear a checkpoint loop. The launcher does not detect this
(the listing carries no semantics version); rebuild `bin/praetorctl` with `make hook-cli` or
reinstall the engine (`make dev-install`) after pulling this change. agy has no adapter, and a checkout without the adapter file has nothing to fall back
to; both stay a stated skip. `test_stop_without_an_engine_falls_back_to_the_checkpoint_adapter`,
`test_stop_fallback_is_not_taken_when_an_engine_serves_or_the_pair_is_not_stop` and
`test_stop_without_engine_or_adapter_and_agy_stop_stay_stated_skips` in
`scripts/test_praetor_hook.py` pin it; `test_missing_engine_is_a_stated_skip` pins the skip
for the other pairs.

For AGY, the same skip also prints the answer the engine's agy encoder gives a skip:
`{"decision":"allow"}` for `pre-tool` and `pre-dispatch`, `{}` for `stop` (`PROCEED` in the
guard; `agyEncodePreTool` and `agyEncodeStop` in `internal/agenthook/dialect_agy.go`). An agy
event without a known answer is a malformed argument. The drain reads the payload from file
descriptor 0 in a daemon thread and gives up after two seconds, so a client that keeps stdin
open still gets exit 0.

An engine that starts but gives no verdict within 45 seconds, or cannot start after its
probe, is exit 1 for the native clients, which Claude Code and Gemini CLI document as a
reported, non-blocking error; AGY gets its allow answer and exit 0 instead. The 45 seconds
(`RUN_TIMEOUT`) outwait every engine budget of a guarded row, 10 s for the dispatch and
handback rows and 30 s for `post-return`, so a slow engine still gives its own verdict and a
late deny stays a deny. Both 5 s probes plus that wait end before the 60 s `post-return`
rows give up (`TestLauncherTimeoutsOutwaitEngineBudgets`). The `stop` call waits longer
(`STOP_RUN_TIMEOUT`, 60 s). The engine shares its 54 s stop budget across PR reviews
(up to 16 s), ledger verification (up to 20 s) and the checkpoint (up to 30 s).
The client timeout is 90 s (`TestStopLauncherTimeouts`). On a shorter row the client's own
timeout comes first: 15 s for the dispatch and handback rows, and 30 s for AGY, which
documents nothing about a timed-out hook. Malformed guard
arguments keep exit 2, as the engine does for malformed arguments; the tracked strings are
pinned, so that only happens on a broken edit. A host without `python3` gets the shell's
command-not-found status, which blocks nothing in Claude Code or Gemini CLI and is
unverified for Codex and AGY. `scripts/test_praetor_hook.py` runs the tracked strings through
`sh -c`, the AGY row from inside the checkout and from an installed copy, against the engine
built from the tree, against a stand-in for the engine that predates these rows (it is only
ever probed), and with no engine at all. It also checks that the guard's AGY answers equal
the built engine's skip answers.

**The engine's own skip.** An engine built from this change on answers a well-formed pair it
has no row for as a stated skip in the client's dialect, whether the event is new or an
existing event gained a row for that client. That covers registrations the guard does not
front, such as a hand-written row. Tracked registration strings are pinned to the table in
both directions: `TestRegistrationTableMatchesTheTrackedClientFiles` checks every row against
the files, and `TestTrackedRegistrationsNameOnlyEngineRows` checks that every tracked engine
command is a row. So a runtime pair this engine does not know means skew, not a typo
(`TestRunSkipsAnEventNewerThanTheEngine`, `TestHookProcessSkipsAnEventNewerThanTheEngine`).
Malformed arguments, an unknown client and an unknown `agy` event keep the usage and exit 2:
the agy encoder has no response shape for an event it does not know.

**What a skip costs.** Either layer skips, so a skewed host does not enforce the gate. Keep
the engine current: after pulling a change that adds rows, reinstall before starting a
client session, then check what the installed engine serves.

```bash
make dev-install            # or: praetorctl workstation install --source <checkout>
praetorctl workstation status
praetorctl hook             # lists every pair; after this change it names claude post-return and agy pre-dispatch
```

`status` reports the installed commit ([Workstation install and status](workstation-update.md)).
Nothing stops a downgrade: `workstation install` records the prior commit in its manifest but
never compares it with the commit it installs (`internal/workstation/install.go`), and
`make dev-install` runs the installer from the source checkout (`scripts/dev_install.py`).
Installing from a checkout based before these rows puts back an engine that neither serves
nor skips them. The tracked clients then fall through the guard to a skip, so nothing blocks,
but nothing is enforced either until the next forward install.

An AGY plugin installed before this change still carries the bare
`praetorctl hook agy pre-dispatch` row, if it carries a `hooks.json` at all. Reinstall it from
the checkout so that it carries the guard's copy too.

## Built-in command policy

The rules are the ones of the Python guard, ported one to one. They judge the command
text. A command is denied when it

- passes the Git option that skips the commit or push hooks, in its long form anywhere,
  including every abbreviation Git resolves to it (Git accepts an unambiguous prefix of a
  long option, gitcli(7)), or in its short form on a commit or `git am`: alone, inside a
  bundle of argument-free flags (`-an`, `-sn`, `-name`, `-3sn`; gitcli(7) bundles short
  options), and after Git's global options (`git -C dir commit`, `git -c key=value commit`);
- disables Lefthook inline for one command (`0` or `false`, the two values Lefthook
  honours), or sets the skip variable in front of a Git call;
- sets `core.hooksPath` to anything, with `=` or a space-separated value, per command or
  in config (reading it stays allowed);
- removes, moves, copies over, rewrites in place, re-permissions or redirects into the
  repository's hooks directory, in either path separator and any letter case, with a Unix,
  cmd.exe or PowerShell command (`del`, `erase`, `rd`, `Remove-Item` and its `ri` alias,
  `move`, `ren`, `copy`, `Set-Content`, `Out-File`, `icacls`, `attrib`), also inside a
  `cmd /c` or `powershell -c` wrapper, or runs `lefthook uninstall` (listing, printing or
  searching the directory stays allowed);
- runs `adopt`, `conform`, `bootstrap` or a `needs` scan, report, migration or epic
  against the workstation dev root instead of a leaf repository (DEV-01);
- runs a privilege escalator at command position: `sudo`, `doas`, `pkexec`,
  `run0`, or `su` with `-c` / `--command`. There is no allow-list or bypass.
  The rule covers line starts, shell separators, subshells, substitutions and
  launchers (including `env` assignments, `exec`, `command`, `builtin`, `nohup`,
  `time`, `nice`, `xargs`, `setsid`, `timeout` with its duration, and `stdbuf`).
  Mentions used as arguments, such as `grep sudo file`, `echo "use sudo"`,
  `/etc/sudoers.d/x`, `SUDO_USER` and `git log --grep=sudo`, stay allowed.
  Bare `su` and `su - root` stay allowed because this rule targets supplied
  commands; interactive sessions are outside this command-shape check.
  The admission act judge also refuses these programs instead of unwrapping
  them as launchers. Replay evidence: `TestPolicyPrivilegePerClientHook`,
  `TestPolicyPrivilegeNativePythonHooks`, `TestAdmissionPrivilegePrograms` and
  the `privilege-` fixtures in `internal/agenthook/testdata/pre-tool/cases.json`;
- merges a pull request past the forge's own merge rules (#1300): `gh pr merge` with
  `--admin` (or `--admin=true`) in any position, a `gh api` call whose path ends in
  `pulls/<n>/merge`, a `gh api graphql` call whose query holds `mergePullRequest`, or
  `curl`/`wget` against an `api.github.com/.../pulls/<n>/merge` URL. Agent sessions act with
  the operator's forge login, which may carry a ruleset bypass; these forms would merge past
  red required checks. A plain `gh pr merge` (`--squash`, `--auto`, `--delete-branch`), reading
  a pull request through `gh api .../pulls/<n>`, `gh pr view` and `gh pr checks` stay allowed.

Before any rule runs, a backslash at the end of a line joins it with the next one (`\` before
LF or CRLF becomes one space), the way the shell reads it, so a command split over lines is
judged as one line. A line break without a backslash still separates two commands. The merge rules match from
the first `gh`, `curl` or `wget` word of a line, so a
commit message or `echo` that quotes such a command on one line is refused too.

Claude Code (`PreToolUse`), Gemini CLI (`BeforeTool`), Codex (`PreToolUse`)
and Antigravity (`PreToolUse`, `run_command`) reach the shared policy through
their registered Go dialects. Antigravity’s tracked plugin registers `praetorctl hook agy pre-tool` through
its adjacent `praetor_hook.py` launcher; checkpoint and stop hooks remain
unregistered. The native Python compatibility guards for
Claude Code, Gemini CLI and Codex run the shared Lefthook command-policy job;
adoption renders the same text rules from `BuiltinRules`. OpenCode has only
prompt and post-tool registrations in `registrationTable`
(`internal/agenthook/registrations.go`): the engine renders no OpenCode
before-tool guard, so this refusal is **not enforced for OpenCode**.

The text screen still scans literal here-document bodies. A quoted here-document
containing `$(sudo true)` is therefore refused even though the shell would print
that body without executing a substitution. Ordinary argument and quoted-string
mentions above are covered by the replay fixtures; complete shell interpretation
is outside this text rule.

The rules see only the commands that reach the pre-tool hook. A `core.hooksPath` set by any
other route fails `praetorctl audit`
([the hook runner the audit accepts](git-hooks.md#the-hook-runner-the-audit-accepts)), and CI
re-runs the commit checks over every commit of a pull request
([commit checks CI re-runs](git-hooks.md#commit-checks-ci-re-runs)).

### Read-only commands chained after a commit

The short skip flag rule judges each shell command separately. A short count option in
`git commit -m 'fix' && git log -1 "$ref" | tail -n 1` belongs to `tail`, so the commit
passes. The same separation applies to `;`, `||`, `|`, `&` and outer newlines:
`git commit -m x` followed on the next line by `git log -n 1` passes. Redirections stay
with their command, so `git commit -m x 2>&1 | tail -n 1` passes while
`git commit -m x 2>&1 -n` refuses (`TestParityEvasionCommitSegments`,
`TestEmittedEvasionCommitSegments`).

Message and file operands (`-m`, `--message`, `-F`, `--file`, `-C`, `-c`, `--author`,
`--date`, including attached values) of a direct Git command, and here-document bodies and
the here-string of a [plain commit](#a-plain-commit), are data, excluded from short-option matching. Both `git commit -m 'mention -n here'` and a `git commit -F -`
here-document containing `-n` pass, unless the command holds a form that the rule also judges as
it stands (below). Executable substitutions in those operands are still
inspected: `git commit -m "$(git commit -n)"` refuses. A word-starting shell comment ends
at the newline; `git commit -m x # author's note` passes without treating its apostrophe
as a quote (the same parity tests).

When an expansion can supply an option or pathspec in the commit or `am` command itself,
the short-flag scan conservatively retains the whole command. This includes quoted or
unquoted variables and substitutions, unquoted `*`, `?` and `[` globs, and expandable
here-documents used in positional substitutions. For example,
`git commit "$x" && git log -n 1` refuses. An expansion occupying exactly a message or
file operand remains data: `git commit -m "$x" && git log -n 1` passes. This message
substitution also passes:

```sh
git commit -m "$(cat <<EOF
-n
EOF
)" && git log -n 1
```

#### A plain commit

One form needs no scan: a text that is a single `git commit` and nothing else. `git commit -m x -- docs/*.md`
and `git commit -m "$(cat <<< 'text')"` pass that way. The rule compares the whole text with one closed pattern
(`shellPlainCommit` in `internal/agenthook/shell_consumers.go`):

- `git`, at most one `-C` with its folder, and `commit`;
- in front of `--`, options of a short list, each with the value it takes, and literal paths. A value is one literal
  word, one quoted word whose only expansions are names such as `$m` or `${m}`, or `"$(cat <<< 'text')"` with a
  literal text;
- behind `--`, paths, which may hold a glob, a name such as `$files` or `"${files[@]}"`, but no brace list: the letters
  between `Z` and `a` hold a backslash and a backquote, which the shell reads again.

Everything else goes through the scan and refuses as described above: a second command, a pipe or a redirection, `eval` or
another program in front, an option off the list, any other expansion in front of `--`, a line break between the words.
In `git commit -m -- docs/*.md` the `--` is the message, so the glob refuses. `git am` and a message from a
here-document have no such form: name the paths there, or put the message in a file.

Escapes, line breaks inside the commit's syntax, state-changing words and unsupported shell syntax retain conservative
scanning. A word-starting comment inside a substitution also retains that scan; quotes,
semicolons and trailing backslashes within the comment remain comment text (the same tests).

Malformed shell stacks and unterminated here-documents refuse only in the commit/`am`
domain: `git commit` with an unmatched backtick refuses, while `printf 'unfinished`
continues through this rule. The parser also refuses commands that exceed 16 lexical
frames, 16 pending here-documents or 256 document body lines, naming the exceeded bound
(the same tests).

The parser reads text as data in these forms:

- a here-document whose delimiter is one bare word of letters, digits, `.`, `_` and `-`, the
  same word behind a backslash, or one quoted word without `$`, backquotes, quotes and
  backslashes, with a closing line that is the same for every shell. Behind a bare delimiter a
  line that ends in a backslash is joined with the next one before it is compared, as Bash does,
  and a command behind that closing line is read as a command;
- a here-string, `<<<`, as the message of a [plain commit](#a-plain-commit) alone. Every other command with a
  here-string and `git commit` or `git am` is refused with the here-document delimiter message: a here-document takes the same text;
- `$(...)`, `<(...)` and backquotes, but no here-document inside backquotes;
- `$name` and `${name}`, also with a plain operand as in `${name:-value}`, and arithmetic of
  names, digits and `+ - * / %` in `$((...))` or `((...))`, with `=` in `((...))` alone;
- quoted text and comments.

The rule also judges a command, document or substitution as it stands, messages included, at

- another expansion or arithmetic, such as `$'...'`, `${ command; }` or parentheses inside
  `((...))`, and the word `case`;
- an array, a function definition written `name()` without a blank, or a `[` right behind a letter,
  a digit or one of `-_./:=@%+,~`, as in `a[1]` or `*.[ch]`, each beside a here-document;
- a line that a backslash joins without a blank or tab in front of it, outside double quotes;
- a line of a here-document inside `$(...)`, `<(...)` or other parentheses that begins with the
  delimiter and holds a `)`, as in `EOF done (see above)`, where Bash can end the document early;
- a line end or a closing sign inside another substitution or group than the one in which a
  here-document that still waits for its text began.

This adds a check and replaces none, so such a form can only be refused more often. A
literal `-n` behind the commit is then refused, also one of a later `tail -n`. A delimiter that is
no such word, as in `<<E'OF'` or `<<EOF<(x)`, refuses a command with `git commit` or `git am`. So
does a shift `<<` that looks like a here-document without an end, as in `$((1<<2))`. A
message that only mentions the flag needs one of the forms above, for example
`git commit -m "$(cat <<'EOF'` with `EOF` on a line of its own. The parser is no complete shell: a
sign without a rule here is read as plain text.
`TestParityHeredocForms` holds the forms, `TestParityHeredocRandomCommands` compares the Go rule
with the guard on random commands, and `TestHeredocGuardOnlyAddsRefusals` compares the guard with
the one before it.

The short skip flag rule also preserves the read-only word exemption (#46) within each
span, a span's first command included. The skip variable rule applies that exemption to the
whole command. Every other rule, and every operator rule, judges the whole command. The word
exemption requires:

- The read-only command follows a plain separator, `;`, `&&`, `||` or `|`, with nothing but
  blanks (space, tab) between the separator and the command name. For the short skip flag rule,
  the start of a span counts as such a separator.
- The command is `git log`, `git show`, `git status`, `git diff` or `git rev-parse` (also
  after `git --no-pager`), `head`, `tail`, `grep`, `wc`, or `sed` with `-n` as its first word.
- The dropped words are made of letters, digits and `-_./:=@,+~*?` only. The first other
  character, such as a quote, `%` or `#`, ends them: that argument and every word after it
  are judged.
- The whole command is one line of printable ASCII and holds none of `\`, a backtick, `^`,
  `$`, `(`, `)`, `{`, `}`, `<`, `>`, `!`, PowerShell's stop-parsing token `--%`, a `%` right
  before a separator, or the words `export`, `declare`, `typeset`, `set`, `setenv`, `alias`,
  `function`, `hash`, `doskey`, `sal`, `nal`, `Set-Alias` and `New-Alias` in any letter case,
  inside a quoted commit message too.

So `git commit -m x; grep -rn SKIP= .github` passes. Within a span,
`git commit -m 'git log -n 1; done'` also passes. A skip flag carried by the commit itself
still refuses. A message holding a state-changing word, such as `-m "set default"`,
retains the whole-command fallback; a later short count option can then cause refusal
(the same parity tests).

Why a dropped word is never a skip: it holds no quote, so it lies wholly inside or wholly
outside any string still open at the separator. Outside, the separator ends the commit and
the word belongs to the read-only command; inside, it is part of one quoted argument. The
listed constructs are the ones that break this reading (escapes, expansions, substitutions,
line continuations, redefined command names, exported variables). One gap remains by
design: the exemption reads `;` as a separator, as POSIX shells, fish and PowerShell do;
cmd.exe does not, so there a `;` chain passes the read-only command's words to Git.

The exemption sources are `ReadOnlyWords` and `ReadOnlyVeto` in
`internal/agenthook/policy.go`; both are linear in RE2 and Python's `re`, and
`TestEmittedInterceptorScanBounds` holds the costliest shapes to a work budget counted in
passes over the scan bound. The corpus
holds the allow cases and the escaped, quoted, substituted, stop-parsing, line-continued and
exported shapes the rules keep refusing. It also pins the veto's word edges (a listed word at the
start of the command, after a separator, after a hyphen and inside a longer word), so a
changed anchor fails the replay in the Go policy, in praetor's own guard and in the emitted
interceptor (`internal/agenthook/testdata/pre-tool/cases.json`).

### When a text is data

A shell runs whatever text it receives, so the rule takes a text as data only where it can name
the receiver. Anything else is read as commands, with the same rules as a command typed
directly.

Quoted message and file operands are data when the command word is `git`, or a path to it,
behind nothing but assignments, redirections and reserved words. Behind another program, such as
`eval`, `sh -c`, `xargs`, `env -S`, `ssh`, `sudo`, `nice`, `timeout` or a wrapper the reader
does not know, the words are judged as they stand. So are they when the command redefines
`git`, also in the words of `eval` or `alias` or through `BASH_ALIASES`. A backslash at a line end is taken out before a word is read, so `cd r && \` followed by
`git commit` on the next line is a direct Git command.

A here-document is data when every program that can receive it is on the allow list:

- the programs of its pipeline, of every substitution in their words and redirections, and of
  every command around a substitution it stands in;
- every program of the command, when the document stands inside or is piped into a group,
  brace group, loop, condition, `case` or process substitution;
- every program of the command, when the command defines a function, uses `alias`, `coproc`,
  `exec`, `function` or `hash`, or has `eval` define, redirect or expand something.

The list holds programs that take a text as data, such as `cat`, `tee`, `grep` and `jq`, `git`
and `gh` behind the subcommands that read text (`git commit -F -`, `gh pr create
--body-file -`). An option that has a listed program run another one takes it off the list: `sort
--compress-program`, `rg --pre`, `install --strip-program` and `git grep -O`, also cut short.
`nice`, `timeout`, `env`, `nohup` and the other wrappers that hand their input on are looked
through to the program they start; `env -S` is not. A shell, `source`, `ssh`, `sed`, `awk`,
`xargs`, `kubectl`, `python`, `node`, `perl`, `ruby`, any unknown name and a name built by a
variable or substitution are not on the list. A document that no data program receives is read
as commands; if it cannot be read as shell text, it is judged as it stands. One that
`python`, `node`, `perl`, `ruby`, `bun` or `deno` can receive is read a second time, with `>` and
`<` as signs like any other, since they open no file in `() => run()`. Behind an unknown program
the name counts behind `run`, or before a bare `-` with nothing but options in between, as in
`docker exec -i c python3 -u -`, where a space, tab or line end alone ends an option. As an
operand or a host, as in `kubectl get node` or
`ssh node -- bash -s`, it does not. The second reading does not happen for an interpreter that
is the last word behind an unknown program (`ssh build python3`), one behind a filter off the
list (`| sed s/a/b/ | node`), one that a variable names, and one that gets the document through
a variable set by `read`. A word behind `>` or `<` in such a text is still left out. The statements of such a program often end up in
one judged text, so `git commit` in one and a word that starts with `-n` in a later one can be
refused together, and so can data that names both. Write such a text to a file and hand the
program the file name.

This refuses some texts that are prose. A document for a program off the list is refused when it
holds a sentence that reads like a commit with the skip flag, or with arguments the text does
not hold, as in `git commit [options]` or `git commit $FLAGS`. The same holds for a document
inside a loop or condition whose command also runs a program off the list, such as `make`.
Write such a text with the client's file tool instead.

`xargs` and `parallel` append their input to the command, so `git commit` or `git am` behind
them, also in a `sh -c` script, refuses with the unknown-argument-list message. It passes when
`--` ends the options behind a word that takes no value. With `xargs -I` or `-i` it passes only
when the input goes into message and file operands, or behind such a `--`; `-L`, `-l`, and `-n`
or `--max-args` above 1, give that mode up.

#### A text that an editor or a written file runs

`git` hands its input to the editor it opens, as for `config --edit`, `tag -a` or `commit` without
a message, `notes`, `rebase -i` and `merge --edit`. A command can set that editor itself, by
`core.editor`, `sequence.editor` or a variable whose name ends in `EDITOR` or `VISUAL`. Where the
program it sets is neither on the list above nor `vi`, `vim`, `nvim`, `nano`, `emacs` or `code`,
a `git` call of the command that can open an editor takes what it is given off the data: a
here-document is read as commands, a second time where the editor is an interpreter. `commit`, `merge`, `notes` and `tag` open none with `-m`, `-F`,
`-C`, `--message`, `--file`, `--reuse-message` or `--no-edit`, unless `-e`, `-c`, `--edit` or
`--reedit-message` asks for one. Every other `git` call counts as one that can.

A document is no data either where its pipeline writes a file that the same command can run. The pipeline writes one with a redirection such as `>` or
`>>`, with `tee`, with `dd of=`, or by an operand of `cp`, `mv`, `ln`, `install`, `sort` or `uniq`.
A copy of a file that runs counts as the file itself, over any number of copies. The file can run
where it is the program, as in `./x.sh`, or where a program off the list, such as a shell, an
interpreter, `.`, `source` or an editor setting, names it or gets it through a pipe or `<`. It
runs too where the words of `eval`, or the text behind the `-c` of a shell, name it. The `-c` of
another program, as in `git -c` or `kubectl logs -c`, names no script.

Not followed are a program that the value of an editor or another setting of `git` writes the text
with, a text written by a program outside this list, such as `curl -o`, a file that a glob, a
variable or the program text of `perl`, `node` or `awk` names, a build file that `make` reads, and
the clipboard. `less` shows the files it is given and counts as running them only where the command
names a setting of its own, `LESS` or `LESSOPEN`.

A listed program counts too inside a substitution that is no message operand, since the text can
become a command there: `$(cat x)`, `y=$(cat x)`, `bash <(cat x)`. Two uses are free. `wc` gives a
number, as in `n=$(wc -l < m)`, and `echo`, `test` and `[` show or compare the text, as in
`echo "$(head -1 m)"`, as long as that command writes no file, pipes to nothing off the list,
stands in no other substitution or group, and nothing reads `$_`. A listed program counts as well
inside a loop, condition or group where the command runs a program off the list. Names compare as
written, without quotes and a leading `./`.
Outside such a construct, a file that `git commit -F` reads is data.

#### A text inside a substitution

A here-document inside `$(...)`, backquotes or a process substitution is data only where the
whole substitution is one operand of:

- `-m`, also bundled as in `-am` or attached as in `-m"$(...)"`, `--message`, `--body`,
  `--notes` or `--title` of `git` or `gh`, with `$(...)` in double quotes;
- `-F` of `git` or `gh`, with `<(...)`.

Everywhere else the text is read as commands: a variable, `+=`, `export`, `declare`, `set --`,
`printf -v`, an array, an argument of another program, `eval`. What a later command does with
it is not looked at. A command that reads `$_` has no such place. A document inside backquotes
is judged as it stands, and `git commit -F <(...)` stays refused for its unknown argument list.

A text refused this way goes through a file: write it with the client's file tool, then use
`git commit -F FILE` or `gh ... --body-file FILE`.

These are not followed, so a skip flag in them passes:

- a script that a command writes under one name and runs under another: a variable spelled two
  ways, a name with a blank behind `-c`, a name that a substitution builds, another folder behind
  `cd`, or a run in a later tool call;
- a script whose text `echo` or `printf` builds from escapes, as in
  `printf 'git commit \055n -m x' > x.sh`;
- an editor set by `GIT_CONFIG_KEY_0` and its like, or one that the command does not set, such as
  one from the environment or an earlier `git config`, and what `vim` or `emacs` run from their
  input;
- a text that `git` or `gh` stores and a later command reads back and runs;
- a Git call that a program of another language builds from separate words or joined texts, as in
  `subprocess.run(["git", "commit", "-n"])` or `os.system("git commit " + "-n")` in Python; a
  command that stands in one text, as in `os.system("git commit -n")`, is refused;
- a call behind a `#` on the same line of a program, which the reader takes for a comment, as
  behind the regular expression `/a #/` in Ruby;
- a command inside a quoted text that another program runs, where `xargs` supplies the flag, as
  in `bash -c 'printf %s -n | xargs git commit'` or `env -S 'xargs git commit'`;
- a function or alias that a sourced file or process substitution defines under the name of
  `git` or of a listed program;
- a flag in quotes or behind a backslash, as in `git commit "-n"`;
- a word that a backslash at a line end cuts in two, as in `git com\` followed by `mit`.

CI re-runs the commit checks on every pull request
([commit checks CI re-runs](git-hooks.md#commit-checks-ci-re-runs)).

`TestParityShellInputForms` and `TestEmittedEvasionShellInputForms` replay the forms of
`internal/agenthook/testdata/shell-input/cases.json` against the Go rule, the guard and the
adopted interceptor. `TestEmittedEvasionSegmentMutants` plants the defects that
`internal/adopt/evasion_heredoc_test.go` and `evasion_hook_test.go` list, one at a time.
`TestPythonGuardCarriesTheShellInputLists` holds the lists and patterns of the two readers equal,
`TestShellReaderLongCommandAllowed` reads a command of 240 KB whole, and
`TestShellReaderWorkBound` judges commands of a few shapes at two lengths: here-documents, words in front of a command, groups,
substitutions and single-quoted texts, and many words `am` or `commit` in one command, in many and behind a long first word. What
eight counted steps do for them (words in front of a command, words of the walk, list openings, frame closings, single-quoted
texts, here-document bodies, the command text searched for a `git` call, words read for the name of a program), and what the reader
allocates for the first of them, may grow with the length of a command, not with its square.
`TestShellReaderInterpreterWordsAllocateLinearly` and `TestPythonGuardInterpreterWordsReadLinearly`
hold the same for a command that names an interpreter at many words. The test says nothing about other
commands. Double-quoted texts, comments, escapes, redirections, delimiter lines, the queue of nested texts, the walks over the
command list and the rules have no count.

### Where the rules live

The sources live in `internal/agenthook/policy.go` (`builtinEvasion`, `builtinDevRoot`).
The privilege rule's generator, `internal/agenthook/policy_privilege.go`, shares launcher
option arities with admission and skips quoted data while retaining substitutions.
`.config/agent/hooks/block_evasion.py` carries the evasion list, the dev-root rule and the
read-only exemption byte for byte (`TestPythonGuardCarriesTheBuiltinEvasionList`,
`TestPythonGuardCarriesTheBuiltinDevRootRule`,
`TestPythonGuardCarriesTheReadOnlyExemption`), and `praetorctl adopt` renders the
interceptor it writes from `agenthook.BuiltinRules` (see
[The adopted interceptor](#the-adopted-interceptor)). The allow and deny cases, including
the false-positive ones, are in `internal/agenthook/testdata/pre-tool/cases.json`.

The environment check denies when the hook process itself runs with Lefthook disabled
(`LEFTHOOK=0` or `LEFTHOOK=false`, compared exactly, as lefthook v2.1.14 does in its
[command runner](https://github.com/evilmartians/lefthook/blob/v2.1.14/internal/command/run.go))
or with a Lefthook exclusion or skip list. It runs for `environment` and before every
`pre-tool` judgement.

### The adopted interceptor

`praetorctl adopt` writes `.config/agent/hooks/block_evasion.py` into the adopted
repository for direct wiring as a shell-tool `PreToolUse` hook, and beside it
`shell_words.py`, which says what the words of one command mean. A script without that part,
or with a damaged one, refuses every command and names the file
(`TestInterceptorRefusesWithoutItsPart`). The guard of this repository loads the same part.
The script is rendered from the
engine's built-in rules and environment lists (`buildBlockEvasionPY`,
`internal/adopt/hooks.go`) and never carries operator rules such as organisation
containers; those belong in `hooks.command_policy.deny`. It reads at most 1 MiB of stdin
and blocks with exit 2 on any input that is not one JSON object with a nonempty
`tool_input.command`, including empty stdin, a JSON array and other clients' native shapes,
which are the dialects `praetorctl hook` owns. `internal/adopt/evasion_hook_test.go` replays
the corpus above against the rendered script.

A plain `adopt` refreshes an interceptor that still holds an earlier rendering. Beside a
`lefthook.yml` that extends the canonical policy it does not: the interceptor then belongs to that
vendored bundle and is updated with it ([Hook files adoption
keeps](git-hooks.md#hook-files-adoption-keeps)). On Linux the new script is staged beside the old
one and renamed over it, after the old one was compared once more with the bytes that were read; an
edit that lands between that comparison and the rename is lost. That happens only where the new file
has the owner, the group and the extended attributes of the old one, which hold its access list and
security label, and where the old one has no second hard link. The script keeps its permission bits
up to `0755`, so group and other write bits are dropped and `0775` becomes `0755`. A symlinked
folder above the hooks folder is followed while it stays inside the repository; one that leaves it
is refused, and so is a file that takes no write. A hooks folder or script that is a symlink itself
is not read, so the file is kept and reported as not compared.

Otherwise the script is rewritten in place, through the one handle its bytes are compared through,
so whoever could run it still can. That is the case where a new file would differ in one of these,
where the folder takes no new file, and always on macOS and Windows, whose access lists `adopt`
cannot read. The folder is locked during the write except on Windows, where the lock would be a new
file in it. The write is not atomic, an edit that another program makes between the comparison and
the write is lost, and the report warns after it. When the staged publish fails later, for example
at the rename, `adopt` stops and names the pending file instead. A run cut off in the middle can
leave a partial script, which a later run keeps as edited, also under `--force`. Delete it and run
`adopt` again, which writes the current rendering. Restoring it from Git helps only where it was
committed; if that text is an earlier rendering, run `adopt` afterwards to refresh it
(`TestRefreshInterceptor_*` in `internal/adopt/evasion_publish_test.go` and
`internal/adopt/evasion_publish_windows_test.go`).

Adoption also registers the engine's own pre-tool call, `praetorctl hook <client> pre-tool`
(ADR-0011 decision 1), and the [compaction](#compaction) rows, in the hook file of every agent
client that `agent_clients` selects:
`.claude/settings.json`, `.codex/hooks.json` and `.gemini/settings.json`, with the matcher
and the timeout unit of the registration row (`agenthook.NativeHookFile`,
`internal/agenthook/registrations.go`). The `agent-hooks` step
(`internal/adopt/agent_hooks.go`) creates a missing file, `hooks` object, event list or
matcher group, and adds the handler to a group whose matcher selects the same tools as the
row's (see matcher equivalence below). The merge
(`internal/clientjson/hooks.go`) keeps every other member in its place and every number
literal as written, so no key is reordered and no number is rounded; the file is re-indented
and string escapes are normalised (`"\/"` becomes `"/"`). A file the step changes is first
copied to `.workingdir/adopt-backups/<UTC stamp>/<file>`, then replaced only while it still
holds the bytes the plan was made from, and read back; each write goes through the root-pinned
`contextopt` writers, which refuse a symlink below the repository. The copy is taken only when
`git check-ignore` confirms the backup path is ignored, as the managed `.gitignore` rule
`.workingdir/` makes it; the `git-ignore` step writes that rule before any step that
replaces a file, a first adoption included. Otherwise the merge goes ahead without a copy, the
report entry says so, and one warning per run gives the reason (`backupExisting` in
`internal/adopt/replace.go`,
`TestReconcileAgentHooks_Positive_BackupUnderIgnoredRootLeavesTreeClean`,
`TestReconcileAgentHooks_Negative_UnignoredBackupRootTakesNoBackup`). Adoption no longer
writes `<file>.bak` beside the hook file; a copy an earlier release left there is reported as
a warning and never removed. A handler that already runs the evaluator (the engine
call, the skew guard `praetor_hook.py`, or one of the Python pre-tool adapters) counts as
registered when its group's matcher selects the same tools as the row's, matches every tool
(absent, `*`, `.*`), or is the bare `NAME` of a `^NAME$` row, and the file stays byte for byte
as it was (`Registration.ServedBy`, `coversMatcher` in `internal/clientjson/hooks.go`). A
handler under another matcher, such as `^(Edit|Write)$`, `Bash.*` or `^Bash`, does not guard
exactly the shell tool, so the row is still registered. When more than one handler serves the
row, the first in file order is reported as the registration and each further one in a
warning, and adoption removes none of them (`duplicateHookWarning` in
`internal/adopt/agent_hooks.go`, `TestPlanHooks_Boundary_DuplicateServingHandlers`,
`TestReconcileAgentHooks_Boundary_BareAndAnchoredGeminiEntries`). The warning keeps two kinds
apart:

- A redundant identical copy repeats the registered command line, such as the engine call
  under both `run_shell_command` and `^run_shell_command$`. Whether it runs a second time
  depends on the client. Gemini CLI runs an identical command once (`deduplicateHooks` in
  `packages/core/src/hooks/hookPlanner.ts`, keyed by name and command in `getHookKey`,
  `packages/core/src/hooks/types.ts`, `v0.61.0`). The Claude Code
  [hooks reference](https://code.claude.com/docs/en/hooks) says a handler defined in more
  than one settings file runs once. Codex runs every copy
  (`select_handlers_keeps_duplicate_stop_handlers` in `codex-rs/hooks/src/engine/dispatcher.rs`,
  `rust-v0.145.0`).
- A different command line that also runs the evaluator, such as the skew guard beside the
  engine call, is a handler of its own on every client, so the policy is evaluated again.

Matcher equivalence follows each client's own matcher reading (`HookFile.ExactLiteral` in
`internal/agenthook/registrations.go`, `sameSelection` in `internal/clientjson/hooks.go`):

| Client | Matcher reading | `NAME` vs `^NAME$` |
| :-- | :-- | :-- |
| Claude Code | letters, digits, `_`, `-`, spaces, `,`, `\|` only: exact names; anything else: unanchored regular expression ([hooks reference](https://code.claude.com/docs/en/hooks), "Matcher patterns") | same tool: `Bash` is `^Bash$` |
| Codex | ASCII letters, digits, `_`, `\|` only: exact names; anything else: unanchored `regex::Regex` (`codex-rs/hooks/src/events/common.rs`, `matches_matcher`, `rust-v0.145.0`) | same tool |
| Gemini CLI | every matcher: `new RegExp(matcher).test(toolName)`, unanchored (`packages/core/src/hooks/hookPlanner.ts`, `matchesToolName`, `v0.61.0`) | different: `run_shell_command` also selects any tool whose name contains it |

So for Claude Code and Codex an adopter's `Bash` group that runs `block_evasion.py` serves
the `^Bash$` row, and a `Bash` group without an evaluator takes the engine call instead of a
second group. NAME must be a nonempty run of ASCII letters, digits and `_`: `Ba.h` and
`^Ba.h$` stay apart, as do `^$` and the absent matcher
(`TestPlanHooks_Positive_LiteralAndAnchoredNameAreOneSelection`,
`TestPlanHooks_Negative_OnlyTheAnchoredLiteralIsEquivalent`,
`TestPlanHooks_Boundary_LiteralEquivalenceEdges`, `TestReconcileAgentHooks_LiteralMatcherPerClient`).

Every client runs a bare `NAME` group for the tool `NAME`, so such a group serves a `^NAME$`
row for all three clients (`TestPlanHooks_Positive_BareNameGroupCoversAnchoredHook`). For
Gemini CLI the reverse does not hold, which is why its pre-tool row is `^run_shell_command$`:
that is the one tool its dialect routes to the command policy (`commandTools` in
`internal/agenthook/dialect.go`, `TestNativePreToolRowSelectsTheCommandTool`). An adopter's
`^run_shell_command$` group that runs the engine call is the registration, and the bare
`run_shell_command` group an earlier release wrote still serves the row, so neither gets a
second entry (`TestReconcileAgentHooks_Positive_AnchoredEngineEntryPerClient`). A Gemini CLI
group of the bare name that holds no evaluator selects more tools than the row, so the engine
call gets its own `^run_shell_command$` group instead of joining it.

Before the first step writes anything, adoption plans the registration of every selected
client (`preflightAgentHooks`, called from `preflightAgentSurfaces` in
`internal/adopt/adopt.go`). A hook file, or the `.workingdir/adopt-backups` root a merge would
copy it to, that is a symlink or sits behind one, a file that is not regular UTF-8 text, and a
file whose content cannot be merged fail the run there, before the manifest or any other file
is written. Gemini CLI strips comments from
`.gemini/settings.json` before it parses it, so a commented file is valid for Gemini but not
for the strict merge: the step leaves it untouched, and the report lists it as skipped, with a
warning naming the handler to add by hand. The registration table has no pre-tool row for
Cursor, Windsurf and Copilot, and AGY registers through its plugin, so the report lists them
as not applicable; a dry run reports the same entries without writing. A repository that
maintains its hook files by hand declines the step with `adoption.decline: [agent-hooks]`.
`internal/adopt/agent_hooks_test.go` and `internal/adopt/agent_hooks_preflight_test.go`
cover each case.

Both Python scripts, the adopted interceptor and praetor's own guard, refuse a command over
the scan bounds instead of scanning it: more than 65,536 characters in all, or one line over
2,048 characters (`agenthook.MaxScanChars`, `agenthook.MaxScanLineChars`). A command is
refused, never truncated, because a truncated scan allows what lies past the cut; split it,
or write the long content to a file first. Python's `re` backtracks: a 16 KiB line held the
find rule for 16 s, long enough to outlive a client's hook timeout. The find and `sed -i`
rules used to cost cubic time in the length of one line, because `re` retried them at every
`find`, `sed` or `perl` word. They now start at the first such word of a line
(`lineThroughFirstWord` in `internal/agenthook/policy.go`), which keeps what they refuse and
leaves them quadratic; `TestAnchoredRulesKeepTheirLanguage` and
`TestAnchoredRulesKeepTheirLanguageInPython` replay both forms in RE2 and in `re`. Within
both bounds the slowest command needs under a second of CPU time on a workstation: Git global
options repeated to the line bound, which the commit rule reads again from every `git` word
of the chain, quadratic in the line.

`TestEmittedInterceptorScanBounds` (`internal/adopt/evasion_hook_test.go`) bounds the adopted
interceptor's work, not its seconds. It runs the matcher in its own process and holds each
shape it sends under `scanPassBudget`, 50 passes, where a pass is what the matcher spends on
a benign command at the bound, timed in the same run; the costliest shape costs about 10. A
slower or loaded runner raises both costs alike, so it does not fail the test. The Git option
chain, about 300 passes, is left to the guard's test.
`TestScanPassBudgetRefusesPlantedSuperlinearMatchers` plants a nested quantifier over `$`
runs and the earlier cubic find rule; each costs over 200 passes and fails the budget.
`test_guard_answers_the_slowest_admitted_commands_inside_the_bound` in
`.config/lefthook/scripts/test_hooks.py` holds praetor's guard under 5 s of child CPU time per
shape, the option chain included; on Windows, which reports no child CPU time, it measures
wall clock against 8 s instead. The Go policy has no such bound: its rules are RE2, which
does not backtrack. Its shell reader is Go code of its own, and no test proves it linear for
every command. `TestShellReaderWorkBound` holds its work for
the shapes it builds. `TestPythonGuardCarriesTheScanBounds` keeps praetor's guard on the
same numbers.

All three engines refuse in the same words. `internal/agenthook/policy.go` holds the one
wording source: a rule match prints `BuiltinRule.RefusalPrefix` followed by the rule's
pattern, with the diagnostic capped at `MaxReasonBytes` (4096 UTF-8 bytes), so a
generated privilege pattern cannot flood a client response. The scan-bound,
Lefthook-environment and invalid-input refusals are
`ScanBoundRefusal`, `LefthookDisabledRefusal`, `NarrowingRefusal` and `InvalidInputRefusal`.
The adopted interceptor is rendered from them. Praetor's own guard carries them as literals,
because its register census lints the text it prints, and
`TestParityRefusalTextWithThePythonGuard` compares its full stderr with the engine's for an
evasion flag, the dev-root rule, a command over and exactly at the scan bound, and a benign
command; the corpus and environment replays compare the full text too. Only an invalid-input
refusal differs after the shared prefix, because each parser words its own error.
`TestRefusalDriftFailsOnAChangedWord` proves one changed word fails the comparison, and
`TestEmittedInterceptorRefusesInTheEngineWords` holds the adopted interceptor to the same
texts. The Git global-option prefix of the commit rule parses one way only, so the corpus
cases `allow-directory-options-without-commit` and
`allow-directory-options-split-by-carriage-returns`, which took the earlier rule minutes,
are answered at once.

Organisation container names are operator data, not engine data. The policy accepts a
bounded operator deny list (RE2, at most 64 patterns of at most 512 bytes; an empty,
oversized or non-compiling pattern fails the whole list). `hooks.command_policy.deny`
is read from the operator settings and merged into the built-in rules before every hook
call: `runHook` resolves the section through the operator-settings loader every command
shares (`defaultOperatorSettingsFlags` in `cmd/standardsctl/operator_settings.go`: the
environment, then the install manifest, since hook takes no flags), then builds the policy
with `agenthook.BuildPolicy(settings.Hooks)` (`cmd/standardsctl/hook.go`,
`internal/agenthook/settings.go`). See [checkpoint evaluators](#checkpoint-evaluators)
below for the layering `hooks.command_policy.deny` shares with `hooks.scope` and
`hooks.python`.

### Organisation folders (DEV-01)

DEV-01 keeps every repository inside an organisation folder under the dev root. The
built-in hook rule refuses only the dev root itself, written bare or with one trailing `/` or
`\`, so `C:\Users\u\dev\` is refused like `~/dev/` (#200); neither the Go policy nor praetor's
Python guard names an organisation folder, so `praetorctl adopt ~/dev/acme` passes both
(`deny-organisation-container` in the corpus is an `operator: true` case). An operator who
also wants a folder root refused adds a pattern of the shape the replay uses
(`organisationContainerPattern` in `internal/agenthook/support_test.go`) to their own
settings:

```yaml
hooks:
  command_policy:
    deny:
      - '(?i)(standardsctl|praetorctl)\s+(adopt|conform|bootstrap|needs\s+(scan|report|migrate|epic))\b.*/dev/(acme|acme-labs)/?(\s|$)'
```

`praetorctl topology audit` and `topology clean` recognise organisation folders without a
hook rule. A dev-root directory is a container when its name, compared lowercased, is one
of the built-in names (`upstream`, `local`, `stacks`, `worktrees`, `scratch`;
`topology.BuiltinOrgContainers`) or is listed in `topology.org_containers`, read through
`--fleet-config`, `--workstation-config` and `--manifest` or the settings environment
(`cmd/standardsctl/topology.go`). Whatever its name, a directory without a `.git` of its
own that directly holds at least one child repository is a container too
(`topology.HoldsChildRepository`). A directory with a `.git` of any kind is never
recognised by structure and stays a DEV-01 violation: a `.git` that lost its `HEAD` can
still hold the repository's objects and refs, and cleanup must not offer them for removal.
A submodule or linked worktree whose gitlink resolves inside a directory's own `.git`
belongs to that directory's repository and never counts as a child repository. The scan
reads at most `MaxScanEntries` entries. A listing it cannot read truncates the audit,
which then blocks cleanup. A listing cut at the bound before a repository turns up
adds a line under `Notes` and leaves the folder out of the containers, so a large data
folder does not fail the audit. Configure a name when structure cannot reveal the folder,
for example one with a `.git` of its own or one that holds no valid child repository yet.
Cleanup never deletes a recognised container, any directory that holds a repository, or
headless `.git` metadata that still holds a non-empty `modules` or `worktrees` directory;
the last is reported for manual review (`internal/topology/containers_test.go`).
`praetorctl adopt` refuses a dev-root folder with a built-in name or a child repository as
an organisation directory (`internal/adopt/validate.go`).

Without a root, `topology audit` falls back to `<home>/dev`. With `--skip-unconfigured` it
audits only a root that `--dev-root`, a positional argument, `PRAETOR_DEV_ROOT` or
`PRAETOR_DEV_DIR` names, and otherwise prints a `[SKIP]` line saying why. `make
topology-audit` runs it that way, so `make verify-all` never judges whatever sits in a
contributor's `<home>/dev` and passes the same on every machine; set `PRAETOR_DEV_ROOT` to audit
your workstation there (`TestTopologyAudit_SkipUnconfigured_3D` in
`cmd/standardsctl/devroot_test.go`).

## Git config writes

`git config a.b c.d` stores `c.d` as the value of `a.b`, although it looks like a read of two
keys. One such call, `git config commit.gpgsign gpg.format`, made every commit of a
repository and of its linked worktrees fail. The command policy therefore refuses a
`git config` call that stores a value which is the name of a Git setting. The refusal names
both words and the read form, one key per call: `git config --get <key>`.

The check is part of the command policy and has no switch of its own
(`internal/agenthook/git_config.go`). It runs where the policy runs (step 6 of
[One invocation](#one-invocation)): in a governed repository, for a command that acts in one,
and everywhere under `hooks.scope: all`. Under the default `governed` scope the same call
anywhere else is skipped, not refused, a `--global` write too.

A call stores a value when it has two operands or more, or is `set KEY VALUE`. Git reads
options only in front of the first operand (`builtin/config.c`, Git 2.98.0), so in
`git config a.b c.d --get` the word `--get` is a third operand and the call writes. The check
reads it the same way. `set` reads its own options in front of the key.

A value is the name of a setting when the list of the installed Git (`git help -c`) holds it,
as `commit.gpgSign`, or when it fills a listed form that ends in a listed variable, as
`remote.origin.url` fills `remote.<name>.url` and `http.example.sslVerify` fills
`http.<url>.*`. Case does not matter. A text with blanks, `@`, `:` or a slash is no name, so
mail addresses, `scp` addresses, URLs and paths pass. Names a user makes up, such as
`alias.st`, pass, and so do host and file names such as `http.corp.example` or `alias.js`. A
file, program or host that has the name of a listed setting is refused: give a full path, a
URL or `host:port`. Git looks a bare program name up on `PATH`, so `./name` does not mean the
same. Git is asked for the list at most once per hook run, and only for a value of that
shape. If the list cannot be read, such a value is refused.

Without `-f` or `--file` a write is judged in every scope. With one, the last one counts, and
the write is judged when the file ends as `.git/config`, `config.worktree`, `.gitconfig`,
`.config/git/config` or `etc/gitconfig`. `--no-file` takes the file back, as in Git, and
`--no-blob` takes back a `--blob`.

A relative file is read from every folder the command may stand in. The check does not follow
the order of the commands, because a substitution runs behind the change of folder in front of
it and a loop may repeat a write: it first collects every `cd` and `pushd` of the whole command
and then judges each write from the hook's working folder and from every folder those can lead
to, in any order, also a change behind the write. `env -C`, `git -C` and `systemd-run`
(`--working-directory`, `-p WorkingDirectory=`) name the folder of their own command.
Behind `systemd-run` the folders from before are judged too, which can refuse a write that would
be fine. At most 32 folders of at most 4096 bytes are kept; `cd a; cd b; cd c` already makes
more. A file whose place cannot be told is judged too: a relative one in a command that
holds `cd "$dir"`, `cd -`, `popd` or changes that lead to more folders than those, or a path
that holds a variable.

Not refused: `--get`, `-l`, `-e` and the other read and edit options in front of the first
operand, the verbs `get`, `list`, `unset`, `rename-section`, `remove-section` and `edit`, a
call with one key, `--blob`, and a `-f` file that is none of the above.

The command is read as [heavy-step admission](#heavy-step-admission) reads it: Git's global
options, wrappers such as `env`, `nice` and `timeout`, chained commands and command
substitutions, but for those inside another expansion (see the limits). Where that reader cannot
follow a command (an open quote, more than 4096 lines), each line is read by itself, and in
plain words where the line cannot be read either. Such a line with more than 4096 commands is
refused when it may name `config`, `cd`, `pushd` or `popd`: split the line.

Limits. The check does not see a write that is:

- run outside a governed repository under the default `hooks.scope: governed`, with `--global`
  too;
- text for a shell to read: `bash -c`, `sh -c`, `eval`;
- in a script file, or in a here-document of a command the reader can follow;
- run through any program that is not one of those wrappers, such as `find -exec`, `ssh`,
  `docker exec`, `kubectl exec`, `watch`, `parallel`, `strace` or `git submodule foreach`, or through
  `coproc` or the string of `env -S`;
- behind a Git alias, as `git -c alias.c=config c ...`;
- built from a variable or a brace expansion: `git config commit.gpgsign "$V"`,
  `git config $k gpg.format`, `git config commit.gpgsign {gpg.format,x}`;
- aimed by `-f` at a configuration of another name, such as the `config` of a bare repository
  whose folder does not end in `.git`, a folder spelled `.GIT`, or a file that another one
  includes;
- run in another folder by a wrapper option in another spelling: shortened (`env --chd`,
  `systemd-run --working-dir`) or bundled (`env -iC dir`);
- behind a wrapper option whose separate value the check does not know, as `systemd-run -C name` or
  `--capsule name`;
- spelled with `$'…'` on a line with an open quote, which is read in plain words;
- behind the `)` of a `case` pattern inside `$( )`, which the shell reader takes for the end of
  the substitution;
- in a substitution inside a parameter or an arithmetic expansion, as in `${x:-$(git config ...)}`
  or `$(( $(git config ...) ))`: the shell reader leaves those out;
- aimed at a folder that only a repeated change reaches, in a loop (`for i in 1 2; do cd ..;
  done`) or in a function called more than once, that a symbolic link or `CDPATH` names, or that
  a change inside `eval` or a sourced text leads to;
- of a name that Git does not list, or whose subsection holds `/`, `:` or `@`.

`internal/agenthook/git_config_test.go` replays refused, allowed and boundary commands. The
adopted Python interceptor does not carry this check.

## Heavy-step admission

Heavy-step admission is off by default. A host turns it on with `hooks.admission.enforce:
true` in one of its operator layers ([operator settings](effective-policy.md#operator-settings)).
`praetorctl hook <client> pre-tool` then also refuses a command that starts a heavy step
outside `praetorctl admit` ([admission for heavy local steps](admission.md)). The check is
`internal/agenthook/admission.go` and runs after the deny rules.

The HISS shell scanner (`hiss.ShellArguments`) reads the original command, joins continued
words and removes redirections and their targets from the argument list. Quoted text,
comments and here-document bodies can mention heavy steps without running them.
The scanner checks commands inside substitutions separately and keeps each substitution in its
enclosing word. Each simple command is judged from its command name, after any variable assignments
and the keywords that may stand before a command (`if`, `then`, `do`, `!` and the like). An
expansion, a variable or a substitution, can hold a text or nothing, and the check follows both for
the command name and the words of a wrapper. A word of unquoted expansions alone, as in `env $(cat
.env) make`, may turn into nothing or into assignments, so the word behind it is judged as the
command. A list between double quotes, `"$@"` or `"${ARGS[@]}"`, is no word when it is empty
either, while `"$X"` stays an empty argument. In a word with other letters these can be the whole name: `${PREFIX}nohup make` may run
`make`, `${PREFIX}echo make` prints a word. Numbers such as `$?` and `$((1+2))` are never empty and
read as `0`. The value of an option and the file or time that a wrapper such as `flock` or
`timeout` expects are taken to be there: `nice -n $N echo make` is light. The quotes and escapes of
a command name are read: `"make"`, `m\ake` and `$'\x6dake'` are `make`. In an array and in the
patterns of a `case` statement they are not, so `tools=("make" "gcc")` is light. `command -v make`
looks a command up and runs none. A wrapper command is
looked through to the command it runs:
`env`, `nice`, `ionice`, `timeout`, `nohup`, `time`, `command`, `exec`, `setsid`, `stdbuf`,
`chrt`, `taskset`, `flock`, `sudo`, `doas`, `xargs` and `systemd-run`, past their options and
the values those options take.

A brace that opens or ends a group starts a new command, so the first command in `time { ...; }` or
`function name { ...; }` is judged too, also in the forms of zsh such as `repeat 3 { ...; }`.
Behind a command name it is an argument, as in `echo { make }`. A name that a brace expansion or a
glob spells (`mak{e,}`) and the commands in `${ ...; }` of bash 5.3 are not read.

For Python `-m` invocations, `pythonTestShape` parses interpreter options, also ones with an
escape or in single or double quotes. A word that begins with an expansion, as in
`python3 "$SCRIPT"`, may be an option or the script: behind it only a test module that is
written out counts, in a word of its own or attached to `-m`, bare or quoted. An expansion can
be empty here as well: `python3 -${EMPTY}m pytest` requires admission. If the 256-word limit cuts
off the option scan before it can determine what runs, the command requires admission. The other
built-in shapes use RE2 patterns (`builtinHeavyShapes`) matched against the words joined by one
space, starting with the command's base name: once with an underscore for each expansion, once
with nothing in its place. Quotes are read, and a blank inside a word is an underscore.

| Shape | Covers |
| :--- | :--- |
| `make`, `gmake`, `ninja` | every target |
| `go build`, `go install`, `go test` | Go builds and test runs |
| `cargo bench`, `build`, `check`, `clippy`, `install`, `test` | Rust builds and test runs |
| `meson compile`, `meson test`, `cmake --build` | C and C++ builds |
| `npm`, `pnpm`, `yarn` with `build`, `test` or `run build` | JavaScript builds and tests |
| `pytest`, `tox`, `nox`, and `python` / `python3` / `python3.N` `-m` with `pytest`, `tox`, `nox` or `unittest` (or its `.__main__`), read with the interpreter's own option rules: flag clusters, `-W` and `-X` values attached or separate, `--check-hash-based-pycs` and its value, `-m` attached; a module word with an expansion is refused, behind a word that begins with an expansion only a test module that is written out | Python test runs |
| `praetorctl gate run`, `standardsctl gate run` | engine gate pipeline |
| `git push`, also after `-C dir` or `-c key=value` | the pre-push gate |
| `docker build`, `podman build`, `buildah bud` | image builds |
| `bazel build`, `bazel test`, `gradle`, `mvn` | other build tools |

The hook requires admission for every Make target. Once admitted, the command follows
the [remote routing rules](admission.md#where-a-step-runs). For example, `make test lint`
can run remotely, while `make verify-all` stays on the workstation by default because
its receipt certifies the current checkout.

The `gate verify`, `gate deadline` and `gate keygen` subcommands read or print only.

`hooks.admission.commands` adds RE2 patterns, for example `'^just build( |$)'`. These patterns
are matched twice against up to 16 words behind the command name: against the arguments, and
against the arguments with the redirections between them, so a pattern such as
`'^replay .*> ?/srv/'` can name one. A redirection is matched as written and with a blank in front
of it; behind the command name there is always one. The first list has no redirections, so an anchored pattern also covers the command with
its output redirected. The content of quotes is masked there.
A refused command names the shape and the remote and workstation admitted forms, with a label
taken from the command:

```text
[BLOCKED BY HISS] heavy step needs host admission: go test; run: PRAETOR_ADMIT_EXECUTORS=<executor list> praetorctl admit --label go-test -- <command> or praetorctl admit --local --label go-test -- <command>, in background; admit waits for memory, swap and load headroom (docs/guides/admission.md)
```

A `git push` has a second admitted form, `PRAETOR_ADMIT=<label> git push ...`, for a
worktree-isolated Claude Code session, which refuses git named under a launcher such as
`praetorctl admit`. The check reads the assignment only in front of that push and admits it
against live readings of memory, swap and running threads, refusing under pressure or when the readings
cannot be taken; the assignment admits no other shape and no other simple command
([worktree-isolated sessions](admission.md#worktree-isolated-sessions)). The refusal of a plain
`git push` names both forms. Every admitted `git push` (`PRAETOR_ADMIT` and `praetorctl admit`
alike, excluding `--delete`, `:branch` and tag pushes; `--mirror` is refused outright) also
resolves the repository directory, remote (`util.ReadOriginRemote`, `util.ReadGitRemote`,
`util.ParseGitRemote`) and destination branches (`src:dst`, branch name, `HEAD` via
`git symbolic-ref`, an omitted refspec and remote via `git rev-parse --symbolic-full-name @{push}`,
or every local branch via bounded `git for-each-ref refs/heads` for `--all` / `--branches`),
reads open pull requests first on GitHub or Forgejo, filtering each page to the pushed
repository and branch. A matching `OPEN` pull request admits immediately; otherwise the
lookup follows full open pages up to `forge.HeadPullRequestsMaxPages = 5` pages of
`forge.HeadPullRequestsPerPage = 20` items. A full final open page without a match fails
closed. Only after open results end on a short page does the lookup query one newest-first
closed page; a full closed page does not trigger more paging or a ceiling refusal. The hook
refuses when a `MERGED` or `CLOSED` pull request heads a destination branch and no `OPEN`
one does, or when target/forge resolution fails
([merged and closed pull request heads](admission.md#merged-and-closed-pull-request-heads)).

When resolving push targets, the repository manifest (`.standards.yaml`) is read through the
confined, size-bounded snapshot reader (`internal/agenthook/admission_manifest.go`:
`readPushManifest`, calling `contextopt.ReadSnapshot`) under the push-target deadline. Admission
stops waiting at that deadline and treats the read as failed; a worker stalled in the
filesystem call can stay blocked until the call returns, and `pushManifestReadSlot` caps such
outstanding workers at one, so a later read waits for the slot or its own deadline
(`TestReadPushManifestDeadline` in `internal/agenthook/admission_manifest_test.go`). A manifest
whose policy fields fail to decode still yields a valid `repository.forge` declaration through a
forge-only projection (`decodePushManifestForge`), and the decode error is reported as a
non-blocking notice rather than a refusal (`Verdict.Notice`), so terminal pull request head checks
remain enforced (`TestAdmissionManifestForgeIndependent` in
`internal/agenthook/admission_manifest_test.go`). With no usable declaration, a known forge host
is recognised by its host name (`resolvePushForge` in `internal/agenthook/admission.go`); an
unknown host is refused (`config.ErrForgeUndeclared`), never assigned a guessed forge
(`TestPushManifestForgeFallback` in `internal/agenthook/admission_manifest_test.go`).

A command the reader cannot follow (an open quote or here-document, or more than 4096 lines)
is refused while enforcement is on. `praetorctl admit -- <step>` passes when the inner step
stays within the job count cap (`floor(cores / hooks.admission.max_jobs_divisor)`, default
divisor `3`; `-j` / `--jobs` above the cap or bare `-j` / `--jobs` is refused naming the
count, core count and limit). With `hooks.admission.scope_form: true`, a `systemd-run`
wrapper carrying `--user`, `--scope`, `MemoryHigh=` and `--expand-environment=no` is also
accepted when live host memory and swap readings clear `internal/admission` (`HostReader`,
`HostCappedPolicy`, `Judge`); an incomplete wrapper names the missing flags, and a host
reading below the bound refuses naming both `available` and `swap free` readings. This
repository's own Python guard (`.config/agent/hooks/block_evasion.py`) reaches the same Go
check through `praetorctl admission-check` (command text on stdin, exit `0` allow or
`2` refuse on stderr) whenever `hooks.admission.enforce` is enabled in the selected operator
settings, and fails closed if `praetorctl` is absent; the adopted interceptor written into
other repositories does not read operator settings. A heavy step inside a script, or in a
string handed to `sh -c`, is not seen. `internal/agenthook/admission_test.go`,
`internal/agenthook/admission_manifest_test.go`, `internal/agenthook/parity_test.go` and
`cmd/standardsctl/hook_test.go` replay refused, admitted, scoped, job-capped and unreadable
commands.

## Worktree locations

Worktree location enforcement is off by default. A host turns it on with
`hooks.worktrees.enforce: true` in one of its operator layers
([operator settings](effective-policy.md#operator-settings)). `praetorctl hook <client>
pre-tool` then refuses a command holding `git [-C <dir>] worktree add [options] <path>
[<commit-ish>]` unless `<path>`, resolved against `-C <dir>` or the hook working directory,
lies in one of two locations (`internal/agenthook/worktrees.go`):

- directly under `<dev root>/worktrees/<repository folder>-<topic>`, where `<dev root>` is
  resolved through `topology.ResolveDevRootDir` (`$PRAETOR_DEV_ROOT`, else
  `$PRAETOR_DEV_DIR`, else `<home>/dev`), `<repository folder>` is the base name of the
  main repository checkout (`topology.RepositoryRoot`, the parent of `topology.GitCommonDir`),
  and `<topic>` is non-empty; or
- under `<repository root>/.claude/worktrees/<name>` inside that repository.

Options from `git-worktree(1)` (`-f`/`--force`, `-d`/`--detach`, `--checkout`/`--no-checkout`,
`--lock`/`--no-lock`, `--reason <string>`, `--orphan`, `-b`/`-B <branch>`,
`--track`/`--no-track`, `--guess-remote`/`--no-guess-remote`, `-q`/`--quiet`,
`--relative-paths`/`--no-relative-paths`, and `--`) are accepted before or after `<path>`.
Other `git worktree` subcommands (`list`, `remove`, `prune`) are untouched. While
enforcement is on, an unparsable `git worktree add` command (missing `<path>`, unknown
option, missing option argument, unclosed quote, or more than two positional arguments)
fails closed with the parse reason, and a location refusal names the resolved `<path>` and
both allowed forms (`TestWorktrees_Positive_DeclaredDevRootWorktreeAllowed`,
`TestWorktrees_Negative_OtherRepoPrefixRefused`, `TestWorktrees_Boundary_EmptyTopicRefused`,
`TestWorktrees_Negative_OutsideWorktreesRefused`,
`TestWorktrees_Negative_RelativePathResolvedAndRefused`,
`TestWorktrees_Positive_ClaudeWorktreesAllowed`,
`TestWorktrees_Positive_GitDashCResolvesAgainstTargetRepo`,
`TestWorktrees_Positive_OptionsBeforeAndAfterPathParsed`,
`TestWorktrees_Boundary_NonAddWorktreeSubcommandsUntouched`,
`TestWorktrees_Negative_UnparsableWorktreeAddFailsClosed` in
`internal/agenthook/worktrees_test.go`).

## Unboxed mutant runners

Hand-written mutation scripts running in the host's initial PID namespace can signal host
process groups or mutate a live worktree. `praetorctl hook <client> pre-tool` therefore
runs `judgeMutrun` (`internal/agenthook/mutrun.go`) as part of the always-on command
policy:

- **Refused outside an own PID namespace.** A command that calls a file whose base name starts with
  `mutrun` as the script or `-m` module of Python, as the script of a shell, or behind
  `uv run`, also behind the wrappers in `admissionWrappers` and `praetorctl admit --`. The refusal is
  `[BLOCKED BY HISS]` and names `praetorctl mutant run --spec FILE --repo DIR`. The exact list stands in
  [Boxed mutant runner](mutant-runner.md#pre-tool-hook-guard-against-unboxed-private-runners).
- **Allowed.** Everything that this list does not name, every command on another system than Linux, and
  every command where `/proc/self/ns/pid` of
  the hook differs from Linux's initial PID namespace (`PID_NS_INIT_INO` in `<linux/nsfs.h>`, injectable
  via `Policy.WithOwnPIDNamespace` in tests) (`TestMutrunOutsidePIDNamespaceRefused`,
  `TestMutrunHarmlessCommandsPass`, `TestMutrunFormsOutsideTheReminder`,
  `TestMutrunOwnPIDNamespaceAndBoundaries3D` and `TestMutrunPerClientPreToolHook` in
  `internal/agenthook/mutrun_test.go`).

## Record mode

Set `PRAETOR_HOOK_RECORD_DIR` to a private, writable directory and every hook call, for
any registered client and event, writes its raw bounded stdin verbatim to one new file
under that directory instead of judging it, then answers a neutral allow in the client's
own dialect. `environment` reads no stdin, so a recorded `environment` call writes
nothing. A read or write failure denies closed rather than silently dropping the payload.
The [compaction](#compaction) events are the exception: they never block, so they state the
failure on stderr and exit 0.

Each file is named `<client>-<event>-<UTC timestamp>-<random suffix>.json` and written
`0600` (owner read-write only); the directory is created `0700` if it does not exist. The
random suffix only guards against a same-nanosecond collision; the timestamp already
makes one exceedingly unlikely on its own. The file is written through a pinned handle on
the recording directory: a client or event name that would leave the directory is refused,
and the write is atomic (`writeRecording` in `internal/agenthook/record.go`, covered by
`internal/agenthook/record_confined_test.go`). The directory itself may be a symbolic link;
it is resolved once, when it is opened.

Record mode exists to build a fixture a client's own docs do not cover — the exact
process shell and working directory, real exit-code behaviour, an argument key besides
the ones a docs page states, an edit-tool name — from one real session, without reading
or writing that session's own operator configuration (`~/.gemini`, `~/.codex`, or
equivalent). A recorded file is operator-local by construction (it may carry a real
workspace path or other local detail) and is never committed as-is: redact it by hand
into a tracked fixture under `internal/agenthook/testdata/<client>/recorded-<os>/*.json`
(HISS-20) before it backs a test.

No fixture under `internal/agenthook/testdata/agy/` was produced this way yet (see
[The agy (Antigravity) dialect](#the-agy-antigravity-dialect)); only `PRAETOR_HOOK_RECORD_DIR`
itself is exercised by tests today, against synthetic payloads.

## The agy (Antigravity) dialect

agy's hooks.json contract shares nothing with the four dialects above: no
`tool_input`/`cwd`/`hook_event_name` shape, and a JSON decision object on stdout instead
of an exit code and an optional marker line. `Dialect` carries an optional decode/encode
override for exactly this case (`internal/agenthook/dialect_agy.go`); the generic decoder
and encoder above are untouched and still serve claude, codex, gemini and lefthook.

Everything below is **docs-confirmed**: read from the "Lifecycle Hooks (`hooks.json`)"
contract that ships embedded in the installed Antigravity CLI binary itself (`agy --help`
prints the subcommand list; the contract text is a string literal inside the binary,
verified on the installed 1.2.7 build, not taken from training memory or from
`.workingdir/research/antigravity-docs-20260917.json`, which this text supersedes for
everything it covers). It is not a live-recorded fixture; see the note at the end of this
section for what remains unverified.

<!-- praetor:docs-references:off .agents/hooks.json is Antigravity's own workspace hook file in a governed repository; this repository ships only the plugin copy, .agents/plugins/praetor/hooks.json -->

Hooks are configured in `.agents/hooks.json` (or a plugin's own copy), one JSON object
keyed by hook name, each hook naming one or more of `PreToolUse`, `PostToolUse`,
`PreInvocation`, `PostInvocation` and `Stop`. `PreToolUse`/`PostToolUse` groups carry a
`matcher` regex against the tool name; the other three are a flat handler list with no
matcher. A handler's default (and today, only supported) `type` is `"command"`, run via
`sh -c` on Unix and `cmd /c` on Windows, in the directory containing `hooks.json`, with a
default 30 second timeout. `PreToolUse` serves both command policy and the
`invoke_subagent` brief gate; `Stop` keeps its existing evaluator. `PostToolUse`,
`PreInvocation` and `PostInvocation` have no AGY return-body enforcement because the
public payload contract does not expose that body.

<!-- praetor:docs-references:on -->

Every payload carries `conversationId` and `workspacePaths` (an array). The entrypoint
reads every entry, at most 16: the first governed repository among them is the one it
evaluates, else the first repository, and it falls back to the process working directory
when the array is empty or absent, the same rule as `cwd` for the other four dialects.
AGY 1.4.2 lists each `--add-dir` folder before the folder it runs in, so the governed
checkout can be a later entry (`ResolveRoot`, `internal/agenthook/root.go`); a later
entry that is a relative path or that git cannot read fails closed.

**`PreToolUse`** — gate, block or audit a tool call before it runs:

```json
{"toolCall": {"name": "run_command", "args": {"CommandLine": "npm test"}}, "stepIdx": 19}
```

`run_command` is the one docs-confirmed command tool; its argument key is `CommandLine`
(capitalised, unlike every other dialect's lower-case `command`). A `run_command` call
without a nonempty `CommandLine` denies. Any other tool name is allowed without
inspection: the docs name `run_command` and `view_file` as *matcher* examples only, never
as a full call, so there is no docs-confirmed "edit tool" list yet (decision row 7 of the
rollout spec) — an edit-classification path stays unbuilt rather than guessed, and a real
edit tool call is simply allowed today, same as any other unclassified tool. Response:

```json
{"decision": "allow"}
{"decision": "deny", "reason": "..."}
```

The full contract also has `"ask"` and `"force_ask"` decisions, which nothing here
produces, a `permissionOverrides` list, and an `overwrite` object merged into the tool call's
arguments. The `pre-dispatch` row answers a read-only dispatch with `overwrite`
([Read-only dispatch](#read-only-dispatch)); the contract has no `additionalContext` key.

**`Stop`** — let the agent stop, or force it to keep going:

```json
{"executionNum": 1, "terminationReason": "model_stop", "fullyIdle": true}
```

Response `{"decision": "continue", "reason": "..."}` blocks the stop and re-enters the
loop; any other value (this entrypoint always answers `{}`) lets the agent stop. The
checkpoint evaluators below (state-ledger verify, then the due check) are wired for
claude, codex and gemini's `stop`, not for agy's (agy's `stop` runs only the prose-question
check, which states a skip because the payload has no message text): `checkpointWired` in
`internal/agenthook/evaluate.go` names the three clients it covers, so the only way
`agy stop` denies today is still a payload the entrypoint could not read or a workspace
it could not resolve — and per the rollout spec's verdict-rules table (3.4), that only blocks **once**
per conversation: `Canonical.StopActive` is `executionNum > 1`, and a Stop verdict answers
`{"decision":"continue",...}` only while `StopActive` is false. A skip (ungoverned
workspace) is neutral and always answers `{}`, never blocks.

**Unverified** (decision row 7 again): whether `executionNum` is 1-based (assumed here
from the docs' own un-labelled example, matching how `stepIdx` and `invocationNum` are
shown above zero too, never stated as zero-based), the real process shell/cwd/exit-code
behaviour, any argument key besides `CommandLine`, and any edit-tool name. A redacted
native AGY record is still absent, so none of these docs-derived fields counts as observed
activation. Record mode above remains the qualification path.

## Checkpoint evaluators

`pre-edit`, `post-tool` and `stop` call the two existing checkpoint evaluators directly, in
the governed repository root, with no Lefthook hop:

| Event | Script | Arguments / stdin | Marker |
| :-- | :-- | :-- | :-- |
| `pre-edit` | `.config/lefthook/scripts/checkpoint_scope.py` | stdin: `{"hook_event_name", "tool_name", "tool_input":{"file_path"}, "cwd"}` normalised from the decoded payload | `PRAETOR_CHECKPOINT_SCOPE_OK` |
| `post-tool` | `.config/lefthook/scripts/checkpoint.py` | `--event tool --json --marker` | `PRAETOR_CHECKPOINT_RESULT=<json>` |
| `stop` | same script | `--event stop --json --marker`; runs on every stop pass, independent of the prose-question check and the ledger checks (`state.VerifyStateSync`, `state.AuditWorkingDirContext`) | same |

Neither script changes; the marker contract is the one the Lefthook job already relied on
(exactly one marker line, JSON that satisfies `schema_version: 1`, and a `due` result that
never comes back without `actions`). Reading the wrong number of marker lines, invalid JSON,
or a timeout is treated as the evaluator failing, with the outcome below.

**Session preparation.** When the payload carries a session id, the hook first runs
`checkpoint.py --event <event> --prepare-session`, so the evaluator judges only the worktrees that
session touched. An adopted `checkpoint.py` older than that flag is refused before the interpreter
starts: the hook reads the script (at most 1 MiB, within 5 s) for the exact argparse definition of
`--prepare-session` and, without it, fails with the script path and the refresh command
`praetorctl adopt --lock-source-root=REVIEWED_PRAETOR_CHECKOUT`. An `unrecognized arguments` reply
from the interpreter maps to the same error, and `praetorctl audit` without a source root names the
same command (`internal/agenthook/python.go`, `checkpointSessionContext`).

**Interpreter resolution.** `hooks.python` (a layered operator setting) names the candidates,
tried in order through `PATH`: the built-in default is `python3`, then `python`, then the
two-token `py -3` for a stock Windows install. Each candidate is a bare command or, in the
workstation layer only, a clean absolute path, with up to eight of its own literal arguments
(`-X utf8`, for example); `-B` (no `.pyc` writes) is always appended. `hooks.scope` (the
`pre-tool` gate) and `hooks.command_policy.deny` (the command policy) come from the same
`hooks` settings section (`internal/config/operator_sections.go`); a fleet or workstation
document named by `PRAETOR_FLEET_CONFIG` / `PRAETOR_WORKSTATION_CONFIG` or the install
manifest is merged through `config.LoadOperatorSettings` before every hook call, with the
built-in defaults (`python3`, `python`, `py -3`, governed scope, no operator deny patterns)
when neither is configured. The whole call, this settings resolution included, runs under a
two-minute bound (`hookTimeout` in `cmd/standardsctl/hook.go`). Settings load failures,
including a recorded SHA-256 mismatch, an unreadable document or invalid settings, refuse
guarded events through the client's blocking dialect. The refusal begins with
`[BLOCKED BY HISS] operator settings unavailable:` and names the cause and repair command.
Annotation events (`post-tool`, prompt clocks, subagent-start notes and dispatch/handback
receipts or aborts) instead emit a stated skip with the same cause. Stop checks and guarded
subagent boundaries retain their existing blocking and repeated-stop behavior.

The repair command uses the recorded fleet and workstation paths:

```sh
praetorctl workstation install --source "<engine checkout>" --fleet-config "<recorded fleet path>" --workstation-config "<recorded workstation path>"
```

Replace the checkout placeholder with the engine source checkout; an unconfigured document
has no corresponding flag in the diagnostic. A valid pre-tool shell payload containing one
literal `praetorctl workstation install` or `standardsctl workstation install` command remains
allowed with a settings-unavailable notice, so the repair can run. Shell chains, substitutions
and redirects do not receive this exception. Tests use temporary manifests and documents
(`TestHookSettingsUnavailableBlocks`, `TestHookSettingsRepairAndSkip`,
`TestHookSettingsMatchedAllows`, `TestSettingsRepairCommand`).

Order: `engine-hook-digest-mismatch-fail-closed-20261028`. See
[effective policy](effective-policy.md) for the layering model this section shares with
`complexity`.

**No interpreter resolves.** `pre-edit` and `stop` fail closed (deny); `post-tool` can only
annotate, so it is a stated skip. A `stop` deny after a Python failure reads `checkpoint
evaluator unavailable: no Python interpreter` the same way a due checkpoint reads `Praetor
checkpoint due: …`; both are `[BLOCKED BY HISS]` on `claude`/`codex`/`gemini`. A
checkpoint evaluator that runs and fails reads `Praetor checkpoint could not be verified:
<exit status>: <its stderr>`: the script's stderr stays beside the run error, trimmed. Past
64 KiB its first quarter and its end are kept and the middle is left out, marked
`... [truncated] ...` (`checkpointFailureReason` through `util.CommandDiagnostic`;
`TestRunStopFailedScriptIncludesStderr`, `TestCheckpointFailureReason`). The client is then sent
the first 4096 bytes of the whole reason (`boundReason`), so of a long stderr it sees the start.

**`stop` state verification.** Besides the checkpoint, which runs on every pass on its own, `stop` calls the Go state-sync
verifier (`internal/state.VerifyStateSync`, the function behind `praetorctl state sync
--verify .`) and the state audit (`internal/state.AuditWorkingDirContext`, the cancellable form of `AuditWorkingDir`, which is the
function behind `praetorctl state audit .`) against the governed root, the two steps the former
`agent-state-stop` job ran. A missing, stale or unverifiable `.workingdir` ledger, or an
audit violation such as an unresolved P0 row, blocks on its own, independent of whether a
checkpoint is due; the reason names the repair (`praetorctl state sync .`,
`TestRunStopBlocksOnAnUnresolvedP0Row`).

**`stop` OPEN.md size.** After the ledger verifies, `stop` reads `OPEN.md` through the same
bounded snapshot reader as state sync (`state.OpenLedgerSizeWarning` in
`internal/state/open_size.go`). Above 800 KiB the pass is a stated skip whose reason names the
size, the warning threshold, the 1 MiB read limit and `praetorctl state task archive`; the
stop is not blocked. Past the read limit the read fails with the same command named, and the
stop is denied (`stopLedgerSizeVerdict` in `internal/agenthook/evaluate.go`,
`TestStopLedgerOpenSize`). State sync logs the same warning once per sync.

**`stop_hook_active`.** The `claude`, `codex` and `gemini` stop decoders read the client's
`stop_hook_active` flag into `Canonical.StopActive` (`fillMainStop` in
`internal/agenthook/dialect_agent.go`); a malformed flag reads as false. A repeated pass
changes the wording of a checkpoint block (`Checkpoint remains incomplete: …`) and turns the
prose-question deny below into a stated skip. `stop` runs every check on each pass (the
prose question, own pull request reviews, the ledger verify, the checkpoint): on the first pass one deny lists each
failing check, so the single continuation is not spent on the question alone; on the
repeated pass the question is skipped and what still fails halts the session
(`TestRunStopQuestionAndDueCheckpointPerClient`). A failing ledger verify does not
hide the checkpoint: both reasons show on the first pass
(`TestRunStopStaleLedgerAndDueCheckpointShareOneDeny`).

### Own pull request review check and background wait

`stop` reads the authenticated `gh` user's open pull requests in the origin GitHub repository in three steps: `OwnOpen` lists, `ReadBatch` reads all in one query, and a truncated thread list is read on, page by page, for that pull request (`internal/agenthook/stop_reviews.go`, `internal/forge/review_batch.go`). An unresolved review thread denies the stop, naming each thread's path, line and author, and directs the session to take that work immediately: fix through a lane, reply with verification evidence, and resolve the thread. No controller order is needed. `evaluateStopReviewThreads` gives identity and inventory discovery four seconds, then scales the batch budget from four seconds by 100 ms per pull request up to twelve seconds (sixteen seconds overall), and reuses complete `Allow` verdicts without notices for two minutes from `praetor-stop-reviews.json` under the worktree's Git directory, keyed by repository, GitHub account and local HEAD; a `Deny` verdict always re-reads so resolving a thread takes effect without a new commit. A pull request still unread when the budget ends is named in the deny text, "Own pull request review state not read for #N, #M within the stop budget", and is never only listed as skipped (fail closed). A cache write failure also remains visible; it does not suppress a known review deny.

The inventory covers every open pull request of the account, and several sessions can share one account. `internal/agenthook/stop_reviews_owner.go` therefore compares each head branch with the local branches of the checkout, which all its worktrees share. A local branch counts under its own name and under the name of the branch it tracks. An open thread on a pull request whose head branch the checkout lacks is a notice and does not deny the stop. A pull request with a local head branch, or with its head commit checked out, keeps the deny, in a worker session too. So does everything the hook cannot tell: an unreadable branch list (the deny text says so), a snapshot without a head branch, a pull request that could not be read. Delete a local branch you no longer work on to hand its pull request over.

Review reads set `PRAETOR_GH_NOWAIT=1` so the pacing wrapper can return immediately. The stop hook retries every exit 75 without a parsed budget bucket, except a locked keyring. It waits 1 s, 2 s and 4 s before successive retries, reserving 1 s for the next read. The four-second inventory budget normally permits two tries. A third would require the first two reads, identity discovery and wakeup overhead to take no time at all. The largest twelve-second batch can fit four tries. Slow reads or a late wakeup can reduce either count.

The final read determines what the hook reports.

- A successful retry uses the latest snapshot for each pull request. Earlier snapshots survive when a later batch omits that pull request, or reads only some of its thread pages and finds no open thread on them.
- A read that only pacing stopped is a deferral ([rules below](#paced-review-reads)). Pacing means exit 75 with a line of the guard's error output that starts `gh_guard: paced`; the mark quoted inside another line does not count. It covers the local minute cap, the floor refusal (`graphql 630 < 800 until 08:20:15`) and the slowdown refusal (`graphql 1882 of 5000 below 40% of the limit`). The slowdown refusal states budget numbers and is not retried.
- GitHub's own refusals (an API or secondary rate limit, or budget numbers without the pacing mark) defer the check even after a local throttle, for example `review inventory deferred: graphql 37 of 100, reset 22:45`. Without numbers the notice keeps the cause. Alone they use no completed read and have no 2-hour bound; beside a paced read the rules below apply to both.
- A locked keyring (`gh_guard: keyring locked:` on exit 75) ends retries immediately and shows the wrapper's unlock instructions. It defers the check. Alone it uses no completed read and has no 2-hour bound; beside a paced read of another pull request the rules below apply to both. An ordinary failure in the same attempt still denies the stop without another wait.
- An exit 75 with neither the pacing mark, budget numbers nor the locked-keyring line denies the stop, and so does an ordinary failure beside pacing or after a throttle. An ordinary failure in an earlier try denies too, unless the last try succeeds or ends on a locked keyring or on GitHub's own refusal. These denials use no cached verdict. An ordinary failure without a prior throttle remains eligible for the completed-read fallback.

A deferral names unread pull requests when the inventory is known. It allows the stop unless a known unresolved thread, an ordinary failure, the 2-hour bound below or another stop check denies it. Partial reads and deferrals never replace a completed read in the cache. The next stop retries the read. The bounded error walk keeps each command's pull request name, exit status and stderr together (`TestStopReviewLockedAndThrottledPRs`). When a command exits as its deadline expires, the deadline appears once as a separate denial (`TestStopReviewCommandDeadline`). Unchecked errors deny the stop.

#### Paced review reads

When only pacing stopped the read, the check decides in this order (`internal/agenthook/stop_reviews_deferral.go`).

1. A completed read of the same repository and GitHub account younger than 30 minutes decides, at any HEAD. The account is the one `gh` uses: a token in `GH_TOKEN` or `GITHUB_TOKEN`, else the user in its `hosts.yml` (`internal/agenthook/stop_reviews_account.go`). A verdict of another account, or one whose account cannot be read, never counts. The account is not read either while `GH_HOST`, or a `hosts.yml` with one other host alone, sends `gh` away from github.com. The notice states its age and the live failure, and a thread known open there still denies the stop. A thread this read saw before pacing stopped it denies too, also one on a page of a pull request whose further pages were not read. A completed read that let another session's threads pass decides only at the same commit and with the same local branches.
2. Without such a read the stop passes with `review inventory deferred:` and the guard's line, or its budget numbers.
3. Deferrals that last longer than 2 hours without one completed read deny the stop. The reason states that age and the next step: read the open threads by hand with `praetorctl pr wait --repo owner/name --timeout 2m`, answer those of this checkout's branches, then stop again. The command lists the pull requests of every session of the account. It reads with the same no-wait setting, so it exits 2 while the guard still refuses. Reading by hand does not end the deferral: the stop denies until this check completes a read of its own.

The start of a run is `DeferredSince` in `praetor-stop-reviews.json`, and the next completed read written there removes it. The next paced read that no completed read decides starts a new run, however long the session was idle. A run that no completed read ended keeps its start over idle time: two paced stops 20 hours apart with nothing between them deny the second one. Parallel stops that record a first deferral together share one start. If the start cannot be written, the stop is denied, because the 2-hour bound could not hold.

Regression coverage lives in `internal/agenthook/stop_reviews_deferral_test.go`, `internal/agenthook/stop_reviews_retry_test.go`, `internal/agenthook/stop_reviews_rate_limit_test.go` and `internal/forge/review_rate_limit_test.go`.

The check reaches Claude Code `Stop`, Codex `Stop`, Gemini `AfterAgent`, and agy `Stop` through `dispatch` (`evaluateStop` for the checkpoint-wired clients and the `EventStop` branch for `agy`); see `internal/agenthook/registrations.go` and `internal/agenthook/evaluate.go`. OpenCode currently has no stop registration. Its existing plugin (`internal/clientsetup/opencode_clock.go`) handles message transforms only. The [OpenCode plugin documentation](https://opencode.ai/docs/plugins/#session-events) lists `session.idle` and an event-handler example, but that event is not connected to this evaluator. OpenCode therefore remains a coverage gap for automatic review enforcement; an explicit wait can still read reviews. Documentation checked 2026-11-01.

Between units, run:

```sh
praetorctl pr wait --repo owner/name --timeout 50m --interval 60s
```

Omit `--pr` to select the authenticated user's own open pull requests at startup. Repeat `--pr N` to watch named requests, including requests by another author. The selected numbers stay fixed for the wait so a merged or closed request remains observable. A fresh invocation discovers the current own open set. Discovery is capped at 100 requests; overflow is an explicit read failure. Every PR read requests the first 100 review threads, first 100 reviews, first comment per thread, and first 100 check contexts on the latest commit. A connection with another page fails explicitly instead of silently dropping findings. The first comment supplies the thread's author and creation time; file-level threads have line `0`.

Claude Code runs the command through its shell tool with `run_in_background: true` and consumes its completion when review work arrives. Codex, Gemini and agy run it as a blocking call between units. The wait is bounded by `--timeout`; start a fresh wait when the timeout expires and the session still owns open work. A pending or absent check rollup keeps waiting. Checks finish only when every selected PR's individual check contexts are terminal; a failed rollup cannot hide a still-running check.

| Exit | Meaning and text contract |
| :--- | :--- |
| `10` | Standing thread: `review owner/name#7: unresolved thread main.go:9 by reviewer (1h0m0s)`; return before waiting. After the baseline: `review owner/name#7: new thread main.go:9 by reviewer (0s)` or `review owner/name#7: new review COMMENTED by reviewer`. Every reviewer is included, people and bots. |
| `0` | Every selected PR's checks are terminal with no review item: one `checks owner/name#7: SUCCESS` line per PR; the conclusion may also be `FAILURE` or `ERROR`. Empty discovery reports `checks owner/name: no own open pull requests`. |
| `11` | A selected PR merged or closed: `merged owner/name#7` or `closed owner/name#7`. |
| `124` | Overall timeout: `timeout owner/name: <cause>`. The cause is `context deadline exceeded` when `--timeout` ran out during a read, `wait interval: context deadline exceeded` when it ran out between two reads, or `poll bound reached` after the last poll. A bound that runs out during the first read leaves the threads unread, so run it again with a longer `--timeout`; one that runs out later follows a read that found no open thread. A command that is interrupted prints no line and exits with the signal's code. |
| `2` | Invalid input or failed read, with the cause named. No failed read counts as clean checks. |

`--json` emits one object with `exit_code` and an `items` array containing those same lines; process exit codes are unchanged. Existing reviews form the baseline. A new review ID, state or submission timestamp wakes the wait, including a pending review that becomes submitted. Review findings take precedence over terminal checks. Tests use offline forge fixtures: `internal/prwait/`, `internal/agenthook/stop_reviews_test.go`, and `cmd/standardsctl/pr_test.go`.

### Prose-question check

Rule 4 of the agent harness (ask in a popup, never in prose) is checked by the stop engine
in `internal/agenthook/stop_question.go`, alongside the ledger and the checkpoint. The check
itself needs no I/O. It judges the final assistant message of the turn. When the question
and another stop check fail on the first pass, the deny carries both reasons, the second
after `Also failing:`.

Limit: the check runs only where `praetorctl hook <client> stop` is registered. This
repository's `.claude/settings.json` (`Stop`), `.codex/hooks.json` (`Stop`) and
`.gemini/settings.json` (`AfterAgent`) register it through the launcher
`.config/agent/hooks/praetor_hook.py`; the engine's stop path runs the ledger verify and
`checkpoint.py --event stop` itself, so the registration replaced the direct
`checkpoint.py` stop call instead of adding a second one (two different files
share the name `checkpoint.py`: the engine runs `.config/lefthook/scripts/checkpoint.py`
(`checkpointScriptDir` in `internal/agenthook/python.go`), the claude and gemini post-tool
rows, the codex post-tool row (`.codex/hooks.json`, PostToolUse) and the launcher's
no-engine stop fallback all run the same adapter `.config/agent/hooks/checkpoint.py`;
see `checkpoint-cadence.md`, "Agent activation and failure handling")
(`TestTrackedStopRegistrationReachesTheEngine`, `TestRegisteredStopCommandDeniesAClosingQuestion`).
A repository that adopted Praetor does not get the stop rows yet: adoption registers
the pre-tool and [compaction](#compaction) rows and no other (`internal/adopt/agent_hooks.go`,
`adoptedEvents`), so there the engine answers the call correctly and no client makes it (see
[Not in this change](#not-in-this-change)). `agy` registers through its plugin and has no
message to judge.

| Client | Stop event | Final-message field | Question tool named in the deny |
| :-- | :-- | :-- | :-- |
| `claude` | `Stop` | `last_assistant_message` ([hooks](https://code.claude.com/docs/en/hooks)) | `AskUserQuestion` |
| `codex` | `Stop` | `last_assistant_message`, nullable (`codex-rs/hooks/src/events/stop.rs`, rust-v0.145.0) | `request_user_input` (offered in some collaboration modes only, so the reason adds "or the client's own equivalent") |
| `gemini` | `AfterAgent` | `prompt_response` (`packages/core/src/hooks/types.ts`, v0.61.0) | `ask_user` |
| `agy` | `Stop` | none: the payload holds `executionNum`, `terminationReason` and `fullyIdle` | none: a stated skip (`agy stop payload carries no final message, prose questions not judged`) |

Fenced code (read by `util.MarkdownFence`, the one fence tracker; a fence closes only on the same character and at least the opener's length, and ```` ```make``` passes ```` is an inline span), inline code (`util.MarkdownCodeSpans`),
4-space or tab indented code, blockquotes, table rows with or without leading
pipes (a delimiter cell needs one or more hyphens, `-|-` included, as GFM allows) and URLs are removed first (a URL's trailing punctuation stays, so `merge <url>?` is still a
question). Code spans are masked one paragraph at a time, so a lone backtick cannot pair with
one in a later paragraph and hide the closing question. Only the last two paragraphs are
judged. The stop is denied once when any sentence of the closing prose paragraph ends in `?`
or the full-width `？` (a trailing `Happy to.` does not hide it). Nothing else is a question:
a choice written without a question mark (`Let me know which one.`) passes, because every
phrase heuristic tried for it added false positives. A question in an earlier paragraph,
followed by more report, passes as rhetorical. A list in the last paragraph counts as a
question when one of its items holds a `?` or `？` (rule below) (`Two decisions needed:` then `1.
Rebase or merge?`), because a list of questions is the usual way to ask in prose; a list in
the earlier paragraph, followed by more report, is not judged. A `?` inside a quoted word
mid-sentence (`the 'why?' case`) still counts, in a list item as in prose: both use one
rule, a `?` followed by whitespace or the end of the text (`questionEnd`), so `- Fixed the
why? case.` is denied like `Fixed the why? case.`, while `a?b` is not a question
(`stopFixtures`). The false positive is bounded to one turn by the `stop_hook_active` skip. The fixtures are `stopFixtures` in
`internal/agenthook/stop_question_test.go`, replayed for every client.

Trade-off: the check cannot tell a rhetorical question from a real one inside a single
paragraph, so a one-paragraph report that asks and answers ("Why did it fail? The cache was
stale.") is denied once, and so is a rhetorical heading answered by a list in the last two
paragraphs. The block-once skip bounds either false positive to one turn.

The deny reason names the client's question tool, tells the agent to re-ask the same
choices through it, then end the turn, and adds that a client without a structured question
tool in its current mode (Codex outside the modes that offer `request_user_input`) should
restate the choice as a decision or a statement without a question. In a worker session
(`PRAETOR_SESSION_ROLE=worker`), `stop` omits the structured question tool and directs the
session to the ask channel instead; see
[Worker session question refusal](#worker-session-question-refusal).

A stop that is still denied on the repeated pass (`stop_hook_active` set, for a ledger or
checkpoint the agent cannot clear) is answered with `{"continue": false, "stopReason": ...,
"systemMessage": ...}` and exit 0 for `claude`, `codex` and `gemini` instead of exit 2 again,
the shape `checkpoint.py`'s direct stop registration used, so the session ends with the reason stated instead of looping. The
test is `TestRegisteredStopCommandHaltsARepeatedDeny`. Codex and Gemini CLI honouring
`continue: false` on stop is unverified beyond that precedent.

The prose-question deny is block-once: with `stop_hook_active` set (agy: `executionNum` above 1) the check
is a stated skip, so a false positive costs one extra turn and cannot loop. An empty or
absent message is a stated skip as well. The check follows the existing `hooks.scope`
setting: an ungoverned workspace is skipped under the default `governed` scope before any
stop check runs, and no separate switch exists. Fixtures for every case and client are in
`internal/agenthook/stop_question_test.go`.

The Go post-tool and stop hooks reuse the Python adapter's session recorder through
`checkpoint.py --prepare-session`. The shared helpers in `common_session.py` hash the
payload's session ID to the first 16 hexadecimal SHA-256 characters, record touched
linked worktrees under the Git common directory (one marker file each, and a bounded
JSON list for earlier releases), and return only that hash. Go passes it as `PRAETOR_CHECKPOINT_SESSION`
to the evaluator; another session's worktree does not block this session's stop.
Go sets the variable empty when it has no hash to pass, so an inherited value is never
used. An evaluator of an earlier release reads the list alone, so a stop passes it the hash
only while that list names every marked worktree and no `pending-` file remains
(`checkpointSessionScope` in `internal/agenthook/checkpoint_record.go`,
`TestStopCheckpointListOnlyEvaluator`).
A session with an ID and no record owns no other worktree, as long as records can be written;
a list that is there is read from a read-only store too.
A missing session ID, a `pending-` file of a recorder that did not end, an unreadable session file
or records that cannot be written where no list is there trigger the
`worktree ownership unknown: judged by recent activity` fallback. A recorder compares every
listed worktree, also beyond the 1,024 that a stop judges. A tool listing that times out or
exceeds 1 MiB leaves its `pending-` file, so ownership stays unknown even if a later tool
succeeds; the [checkpoint cadence guide](checkpoint-cadence.md) names the way out.
Overlapping recorders of one session keep the
worktrees of each other. A recorder that is cut off before its `pending-` file is there, as in
a store that turned read-only, leaves no trace; its tool hook reports the failure. A
preparation failure is reported and blocks stop.

Gate scratch paths beneath any linked checkout of the same repository are skipped
only when `/proc/<pid>/cmdline` identifies `praetorctl gate` for the PID in
`.standards/worktrees/gate-<pid>-<n>`. Dead or unverifiable owner PIDs remain
blocking with an explicit reason, including scratch outside the session record.
The real Go hook regressions are in `scripts/test_checkpoint_hooks.py`.

## Worker session question refusal

When `PRAETOR_SESSION_ROLE` equals `worker` (exact match), `praetorctl hook <client> pre-tool`
denies any call whose `tool_name` matches that client's structured question tool in
`questionTools` (`AskUserQuestion` for `claude`, `request_user_input` for `codex`, `ask_user`
for `gemini`; `internal/agenthook/worker_question.go`, `internal/agenthook/evaluate.go`):

```text
[BLOCKED BY HISS] worker session (PRAETOR_SESSION_ROLE=worker): structured question tool <tool> refused; send questions through <channel>
```

`<channel>` comes from `PRAETOR_SESSION_ASK_HINT` with leading white space, tabs, invalid
UTF-8 bytes and every rune `caveman.IsUnsafeTextRune` names dropped (control characters,
U+2028 and U+2029, bidi and other format controls, default-ignorable runes and variation
selectors; `internal/caveman/check.go`), and the remaining text capped at 200 characters
(runes). When `PRAETOR_SESSION_ASK_HINT` is unset or empty, `<channel>` is
`controller's ask channel`. A set hint that is not used says why: over 4096 bytes it is not
read (`controller's ask channel (PRAETOR_SESSION_ASK_HINT over 4096 bytes, not read)`), and
blank after cleaning it reads
`controller's ask channel (PRAETOR_SESSION_ASK_HINT blank after cleaning)`. At `stop`, `evaluateStopQuestionForRole`
(`internal/agenthook/stop_question.go`) uses the same channel phrase instead of steering the
worker toward the structured question tool:

```text
[BLOCKED BY HISS] worker session (PRAETOR_SESSION_ROLE=worker): final message asks operator in prose; send questions through <channel>, or restate without question mark
```

Both diagnostics stay in internal Caveman register. `readSessionRole` reads
`PRAETOR_SESSION_ROLE` and `PRAETOR_SESSION_ASK_HINT` at most once per hook invocation through
`Invocation.Getenv`. An unset role, `controller`, or any other value leaves both `pre-tool`
and `stop` unchanged, and a worker calling any other tool still passes to normal command
policy. Each command-hook client has two built-in `pre-tool` rows in
`internal/agenthook/registrations.go`: one selects its command tool, the other its question
tool (`^AskUserQuestion$`, `^request_user_input$`, `^ask_user$`), so adoption registers the
question tool with the same `praetorctl hook <client> pre-tool` call, and this repository's
`.claude/settings.json`, `.codex/hooks.json` and `.gemini/settings.json` route it through
`praetor_hook.py`. Claude Code fires `PreToolUse` for `AskUserQuestion`
([hooks reference](https://code.claude.com/docs/en/hooks)); Codex builds a `PreToolUse`
payload for every function tool (`codex-rs/core/src/tools/registry.rs`,
`pre_tool_use_payload`); Gemini CLI's `BeforeTool` matches every tool name. Both refusals
also apply outside a governed repository: `judge` runs them before the governed-root skip
(`evaluateWorkerOutsideRoot`), and every other check keeps that skip. Tests:
`TestRunWorkerQuestionGoldensPerClient`, `TestWorkerQuestion_Positive_AllowedRolesAndOtherTools`,
`TestWorkerQuestion_Negative_CommandPolicyStillRunsForWorker`,
`TestWorkerQuestion_Boundary_HintBoundsAndCleaning`,
`TestWorkerQuestion_Boundary_EnvironmentReadOncePerInvocation` and
`TestRunStopWorkerQuestionSteersToAskChannelPerClient`,
`TestWorkerQuestion_Boundary_OverLimitHintIsStated`,
`TestWorkerQuestion_Negative_UnsafeUnicodeDropped`,
`TestWorkerQuestion_Positive_RefusedOutsideGovernedRoots` and
`TestWorkerQuestion_Positive_QuestionToolHasPreToolRow` in
`internal/agenthook/worker_question_test.go`. Order:
`engine-worker-tab-question-refuse-20261125`.

## Platform notes

The command is one Go binary and needs `git` on `PATH`; nothing else. It does not need a
POSIX shell or a Python interpreter on Linux, macOS or Windows. Git answers with forward
slashes on Windows; the root is converted to the native separator before it is used.
Where `git` is absent the tests skip with that reason, and the command itself denies,
because it cannot tell a governed workspace from an ungoverned one.

## Parity with the Python guard

The JSON-expressible payloads of the Python suites
(`.config/lefthook/scripts/test_hooks.py`) live in one fixture file,
`internal/agenthook/testdata/pre-tool/cases.json`; the byte-level cases (empty, truncated,
invalid UTF-8, two documents, exactly 1 MiB, 1 MiB plus one byte) are generated beside it.
One Go test feeds every payload to `.config/agent/hooks/block_evasion.py` and to the Go
entrypoint in the `lefthook` dialect and requires the same exit code and the same marker.
Both sides run their built-in rules only, so an `operator: true` case, which only an
operator deny pattern refuses, is allowed by both (`TestParityWithThePythonGuardOnTheSuitePayloads`
in `internal/agenthook/parity_test.go`). A second test does the same for the environment check. Both skip with a stated reason on
a host without a working `python3` or `python`. The replay is removed together with the
Python guard.

White space means the same to both: the built-in rules are compiled with the class
Python's `\s` matches on text (Unicode separators, the vertical tab, the information
separators), because RE2's `\s` is ASCII only. Operator patterns are plain RE2.

Measured differences, both on the closed side: the Go decoder rejects the non-standard
JSON literals Python accepts (`NaN`, `Infinity`), and RE2's word boundary is ASCII, so a
skip flag directly followed by a non-ASCII letter is denied by Go and allowed by Python.

One difference by contract: a payload that names a tool outside the command-tool list is
allowed without a command. The Python guard never sees such a payload, because its
registrations match the shell tool only, and the `lefthook` dialect keeps its behaviour.

## Not in this change

- `agy`'s `PostToolUse`, `PreInvocation` and `PostInvocation`, and its edit-tool
  classification (unverified, see
  [The agy (Antigravity) dialect](#the-agy-antigravity-dialect)); its `stop` also skips
  the checkpoint evaluators below (`checkpointWired`, `internal/agenthook/evaluate.go`) and
  states a skip for the prose-question check, because its payload has no message text.
- AGY return capture: its public `PostToolUse` and `Stop` payloads expose no subagent
  return body, so capability reporting keeps the boundary `unenforceable`.
- Gemini return capture: its public hook schema does not establish the exact nested report
  field for `invoke_agent`, and no redacted native recording is tracked. Capability
  reporting keeps return capture and register enforcement `unenforceable`.
- Codex return register enforcement: `SubagentStop` exposes the returned text, but the
  spawn receipt exposes no documented dispatch-to-agent correlation key. Capability
  reporting keeps enforcement `unenforceable` instead of guessing ownership.
- The per-dialect encoding that comes with the `agy` dialect, except the repeated stop
  (`continue: false`, above): `post-tool`'s due-checkpoint note and the first `stop` block still reach the
  client through the same generic `Deny`/`Skip` encoding `pre-tool` uses (stderr text and
  an exit code), not the native JSON shape (`hookSpecificOutput.additionalContext`,
  `decision: block` vs `continue: false`) those two events are specified to use; that
  needs `Dialect.Encode`'s per-dialect override the way agy's own already has one.
- `dialect.Decode` populating `Canonical.FilePath`, `ConversationID` and `Step` from a
  real payload outside the agent-traffic events (`post-return` and the `claude`, `codex`
  and `gemini` `stop` decoders already read `stop_hook_active`); `pre-edit`'s normalised
  stdin is ready for it but a real payload does not carry it yet, so a real `pre-edit` call
  denies fail-closed.
- The session receipt log.
- Adoption rendering the `stop` rows (`NativeHooks` for `EventStop` beside `EventPreTool`)
  for adopting repositories, migrating an existing `checkpoint.py` stop registration
  without `--force` and keeping every other handler. Tracked: cordanaLLM/praetor#1118
(follow-up to #1095).
- Moving the `post-tool` and `pre-edit` client registrations and the Lefthook jobs to this
  entrypoint, and deleting the Python adapters (`.config/agent/hooks/checkpoint.py` and
  `checkpoint_scope.py` keep running there today; `praetorctl hook <client> post-tool|pre-edit`
  is a second, parallel path to the same two scripts until that flip lands). The `stop`
  registrations of this repository already moved.
