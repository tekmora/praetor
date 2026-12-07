# Admission for heavy local steps

`praetorctl admit` holds a heavy step, such as a full gate, a race-detector test run or a
large build, until an executor has the memory, swap and load headroom it asks for. It then runs the
step in its own memory-limited systemd scope and exits with the step's own status. The policy and
the scope live in `internal/admission/`, the host readings in `internal/sentinel/`, and the
command in `cmd/standardsctl/admit.go`.

Several sessions often share one workstation. When each starts its heavy step as soon as it is
ready, the steps start into a host that is already full: memory goes to swap, and the
out-of-memory daemon kills whatever scope is largest, which can be the editor with every session
in it. Admission makes a step wait for room instead, and the scope makes a step that grows past
its limit die alone.

## Run a step

```sh
PRAETOR_ADMIT_EXECUTORS=/path/to/executors.json praetorctl admit --label verify-all -- make verify-all
praetorctl admit --local --label verify-all -- make verify-all
```

Everything after `--` is the step. `PRAETOR_ADMIT_EXECUTORS` points to the remote inventory.
Use `--local` or `PRAETOR_ADMIT_EXECUTOR=local` to select a Linux workstation. While the workstation
is under a threshold, the command prints one
line per reading and keeps waiting:

```text
19:04:05 admission wait verify-all on local (named): available 8.0 GiB < 12.0 GiB
```

Once the host has room, it prints one admission line, runs the step and returns when the step
ends:

```text
19:09:05 admitted verify-all on local (named): available 21.4 GiB, swap free 52.0 GiB, load 9.3
```

An agent runs `praetorctl admit` as a background command. Its client then reports the step's end,
and the admission line in the output shows when the step started.

Local admission allows three concurrent builders by default. Set
`PRAETOR_ADMIT_MAX_LOCAL_BUILDERS` to change the default or pass `--max-local-builders N`
for one invocation. Both accept integers from 1 through 256. Every invocation by the same
Linux user counts the same slots, including shells and services with different
`XDG_RUNTIME_DIR` or `TMPDIR` settings. Leases live in
`/tmp/praetor-admit-<uid>/praetor-admit-leases/local`, which outlives a logout. When another
user holds that path, new leases go to `/run/user/<uid>/praetor-admit/praetor-admit-leases/local`
instead, as long as `/run/user/<uid>` is a private (0700) directory of the user; other users
cannot create a directory there. Admission locks both directories in one fixed order, checks
under the locks that neither appeared, vanished or was replaced since it looked (and looks
again, a few times at most, if one did), and counts live leases in both, so a lease still
counts when the root it was created in stops being the first choice. With neither directory
usable, admission refuses and names the path another user holds; providing `/run/user/<uid>`
(for example with `loginctl enable-linger`) restores it. A directory of the user's own with a
wrong mode, and any entry at `/run/user/<uid>` that is not the user's own 0700 directory or
cannot be read, is refused rather than skipped, since it may hold live leases.
When all slots are occupied, the caller polls until a lease is released or `--wait`
expires. The refusal names the occupancy, for example `admit: local builders 3 of 3 busy`.
Waiters are not queued: each one polls, so a newcomer can take a slot an earlier waiter
was waiting for, and every waiter is bounded by its own `--wait`.

Known limits of the local cap, each tracked for a follow-up change:

- **Lease store.** The count can split in two cases. Leases held in the
  `/run/user/<uid>` directory are lost when that directory is removed (the user's last
  session ends without lingering) while another user still holds the `/tmp` path. A
  service started with a private `/tmp` (systemd `PrivateTmp=`) counts its own leases
  apart from login shells.
- **Host and list reading.** The memory, swap and load reading and the read of the remote
  executor list are not bound by `--wait`, so a stalled filesystem can delay admission
  past it.
- **Lease lifetime.** A lease ends with the `praetorctl admit` process. If that process
  dies while a step's grandchild keeps running outside a scope, the slot is free again
  while the grandchild still builds.

A nested `praetorctl admit` inside a local step rechecks host headroom and runs in the
outer step’s scope using its slot. The child environment carries the lease holder’s PID in
`PRAETOR_ADMIT_LOCAL_LEASE_PID`. Admission verifies that an ancestor with that PID holds
a live local lease and that the start tick recorded in the lease matches the ancestor’s
start tick in `/proc/<pid>/stat`. The directory lock keeps this check and stale-file reclamation mutually
exclusive. When a holder exits, Linux releases its flock and the next reservation can
reclaim the file.

## Remote executor inventory

The inventory is a regular file of at most 64 KiB holding 1–32 executors, in one of two forms.
The command rejects unknown fields, duplicate keys and repeated names in both.

The published form is the object a cluster repository generates, `schemaVersion` 1, with an
`executors` array whose entries name `name`, `host`, `port`, `user`, `workspaceRoot`, `cores`,
`memoryGiB`, `class` and `knownHosts`:

```json
{
  "schemaVersion": 1,
  "source": "apps/dev/build-executor/values.yaml",
  "executors": [
    {
      "name": "build-executor-0",
      "host": "192.0.2.20",
      "port": 22,
      "user": "runner",
      "workspaceRoot": "/workspace",
      "cores": 12,
      "memoryGiB": 24,
      "class": "cpu-offload",
      "knownHosts": "192.0.2.20 ssh-ed25519 AAAA... build-executor-host"
    }
  ]
}
```

Another `schemaVersion` is refused by name. `knownHosts` is the executor's known_hosts line: its
host field must name `host` (or `[host]:port`), and admission writes it to a private file in the
executor's runtime directory and passes that file to `ssh` in place of the workstation's
known_hosts files, with `VerifyHostKeyDNS=no`, so an SSHFP record in DNS cannot stand in for the
pinned key. `port` is 1–65535.

The bare form is a JSON array of entries that require `name`, `ssh_host`, `ssh_user`,
`workspace_root`, `memory_gib` and `class`, with optional `ssh_port` and `known_hosts`. `cores` is
optional in both forms when the executor pod publishes a `cpu.max` quota.

```json
[
  {
    "name": "cpu-builder",
    "ssh_host": "builder.example.invalid",
    "ssh_user": "builder",
    "workspace_root": "/srv/praetor/workspaces",
    "cores": 16,
    "memory_gib": 64,
    "class": "cpu-offload"
  }
]
```

`name` is a unique identifier. `local` is reserved. `ssh_host` is a hostname or IP address,
and `ssh_user` is the SSH account. `workspace_root` is an existing, writable absolute Linux
directory below `/`. `memory_gib` is a positive integer; when present, `cores` is a positive integer used with
the pod cgroup. `cpu-offload` is the supported class. Home executors run in a pod whose cgroup
is the memory barrier: the pod carries a small CPU request, a memory limit equal to the step's
`MemoryMax`, and an `emptyDir` workspace. The executor needs a POSIX login shell, Bash, Git and
GNU coreutils over SSH. Without a `knownHosts` line its SSH host key must already be trusted by the
workstation.

Admission reads `/proc/loadavg`, `/proc/meminfo`, and the pod cgroup counters under
`/sys/fs/cgroup/` (`memory.max`, `memory.current`, `cpu.max`, `cpu.pressure`) over SSH with a
two-second bound per executor. Free memory for ranking is the lesser of `MemAvailable` and
`memory.max` minus `memory.current`; an unreadable cgroup file makes that executor unusable for
the wait, named on the wait line. An executor that reports no swap at all (`SwapTotal` 0, as a
container on a swapless node does) skips the swap floor, and the admission line says so; an
executor with swap keeps the floor. The node's load average counts every pod on the node, so it
does not gate a remote executor: the pod's `cpu.pressure` does. The waiting cores (the `some
avg10` share times the effective cores) may not exceed the load bound's oversubscription
allowance, `(--max-load per core − 1)` times the effective cores (0.25 per core by default, so a
25 % stall is the limit). Eligible executors are ranked by measured headroom above the floor, then
by the node's load per core (a preference among admitted executors; it never gates one). Effective
cores are the lesser of the inventory `cores` and the pod `cpu.max` quota (rounded down, at least
1); one bound alone when the other is absent or `max`; neither bound refuses by name. Inventory
order breaks exact ties. Failed probes and held executors are reported by name. When `--wait`
expires without a choice, the command returns 75 and lists the final readings or probe errors.
A missing or unreadable inventory fails with its setting or path.

The executor unpacks a Git bundle containing the exact HEAD and staged index tree into a per-run
directory. Before the step starts the session reads the pod's `memory.max` and refuses unless it
equals the step's `MemoryMax` byte for byte (`max`, a different value, or an unreadable file
refuses by name and the step does not start). The step runs in the corresponding repository
subdirectory with a detached HEAD and the staged changes visible. Unstaged and untracked files
stay on the workstation. Remote steps are noninteractive and stream stdout and stderr back over SSH.
Build parallelism is `cores` divided by concurrent admitted steps on that executor (at least one
job), passed as `MAKEFLAGS=-jN` and `GOMAXPROCS=N`; the admission line names the executor, core
source, concurrent steps and jobs. Up to 256 lease lock files are scanned per executor, and a
lease directory past that bound refuses admission by name rather than undercounting active steps.
If the SSH session ends without the step's exit status (for example SSH status 255, wrapper signal
exit 129, 130 or 143, a reset, or the pod gone), admit fails with `executor <name> lost the step
mid-run (evicted or unreachable)` and does not rerun on its own. Pass `--fallback=local` to run the
step on the workstation instead; the command prints the substitution on stderr. The remote session
removes its working directory when it exits. Use named local mode for steps that require the
workstation checkout or stdin.

## Thresholds

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--min-available-gib` | `12` | least `MemAvailable` the host must report |
| `--min-swap-free-gib` | `15` | least `SwapFree` the host must report |
| `--max-load` | 1.25 per CPU | highest one-minute load average |
| `--wait` | `6h` | longest the step is held; after it the step is refused |
| `--poll` | `1m` | time between readings while held |
| `--timeout` | `6h` | longest the step runs once admitted |

A host exactly at a threshold is admitted. In named local mode a host that stays under one
until `--wait` passes refuses the step with `still held after ...`. A failed local reading
refuses the step at once.

## Scope limits

| Flag | Default | What systemd does at the limit |
| :--- | :--- | :--- |
| `--memory-high` | `16G` | throttles the step and reclaims its memory |
| `--memory-max` | `24G` | moves the step's pages to swap |
| `--memory-swap-max` | `4G` | past `MemoryMax` plus this, kills the step |

Each limit is a whole number with `K`, `M`, `G` or `T`. The swap limit may also be `0`, which
keeps the step out of swap entirely. Any other value is refused before anything runs. The
properties are described in
[systemd.resource-control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).

The swap limit is part of the containment. With `MemoryMax` alone, a step that grew past it was
swapped out and finished, so a growing step pushed the rest of the host into swap. With
`MemoryHigh` below `MemoryMax`, a step that grew was throttled rather than killed, and ended only
at its deadline. Both cases were measured on 2026-10-17. The defaults leave room for a full gate
on a workstation with 64 GiB; a step that needs less should ask for less.

## Make agents use it

A host can make every agent session route heavy steps through `praetorctl admit`. Set this
in one of the host's operator layers, usually the workstation or fleet document
([operator settings](effective-policy.md#operator-settings)):

```yaml
hooks:
  admission:
    enforce: true
    scope_form: true
    max_jobs_divisor: 3
```

The engine's pre-tool hook (`praetorctl hook <client> pre-tool`) and the engine checkout's
own Python guard (`praetorctl admission-check`) then refuse a recognised heavy command,
such as `make`, `go test`, `cargo build` or `git push`, that does not run through an admitted
form, and name the command to run instead. The recognised shapes and how commands are read
are in [heavy-step admission](agent-hooks.md#heavy-step-admission). The hook refuses rather
than rewriting the command: a rewritten step that waits for room would wait inside the
client's tool timeout, while a refused one is started again in the background.

### Worktree-isolated sessions

Claude Code's worktree isolation check can refuse a command that runs Git under a launcher
such as `praetorctl admit` or `systemd-run`. In such a session, put an admission label directly
before the push:

```sh
PRAETOR_ADMIT=git-push git push -u origin topic
```

The hook reads the leading assignment with the existing command parser and accepts this form
only for the recognised `git push` shape, including `git -C dir push` and `git -c key=value push`.
The label must match `[a-z0-9][a-z0-9._-]{0,30}`. An empty or invalid label, an assignment passed
through `env`, or an assignment after the command does not admit the push. The assignment applies
only to its own simple command: `PRAETOR_ADMIT=git-push git push; make` still refuses `make`.

This form requests admission; it does not exempt a push. The hook reads the live host through
`internal/admission` and applies `HostCappedPolicy` and `Judge`, retaining the load limit as well
as the memory and swap bounds. A host exactly at the thresholds is admitted. Under pressure,
the hook refuses immediately with the readings and advice to wait and retry; a failed host
reading also refuses. The assignment does not start a scope or wait for headroom itself.

Plain `git push` remains refused under enforcement, and `PRAETOR_ADMIT=x make` or
`PRAETOR_ADMIT=x go test` still requires another admitted form. Use
`praetorctl admit --local --label git-push -- git push ...` for a scoped workstation push. The policy cases are
covered by `TestAdmission_IsolatedPush_*` in `internal/agenthook/admission_test.go`; the Claude
pre-tool payload and exit codes are covered by `TestHookClaudeIsolatedPushAdmission` in
`cmd/standardsctl/hook_test.go`.

<a id="merged-and-closed-pull-request-heads"></a>

### Pull request heads

The pre-tool hook checks the destination branch of a ref upload even when host admission is disabled or the repository is ungoverned. It refuses an open pull request that is ready for review and names its number. On GitHub, convert it to draft with `gh pr ready N --undo` before pushing. Draft heads and branches with no pull request may proceed. Merged and closed heads remain blocked when there is no open pull request. See [the head check][upload-head] and [the dialect and ungoverned-repository tests][upload-tests].

The check recognizes `git push`, `git send-pack`, their dashed forms, and aliases from inline settings or the target checkout's Git configuration. It follows known launchers, command substitutions, literal `eval` arguments, shell `-c` arguments, and scripts invoked through a shell, by path, or through PATH. A direct executable is inspected when its shebang names a shell. A shebangless file is read as shell text unless the host kernel runs its format (ELF on Linux and the BSDs, Mach-O on macOS, PE on Windows) or bash refuses it as binary (a NUL byte in its first line): another platform's magic bytes or a NUL further down do not stop a shell from running the text. A nested shell resolves bare names from the `PATH` it inherits, including the launching command's own `PATH=` assignment, and a `PATH` change the shell may skip (behind `&&` or `||`, in a pipeline or sent to the background) makes a later lookup refuse when the two outcomes differ. Removing or renaming alias configuration (`git config unset`, `--unset`, `--unset-all`, `remove-section`, `rename-section` from or to `alias`) counts as a write, so a later non-built-in alias lookup refuses. Nested uploads remain subject to host admission when enabled. The reader bounds the scan to 256 words per command and 16 shell sources, including the original command. If the reader cannot parse a source, visible upload syntax is refused even when it could be quoted text or a comment. See [the upload scanner][upload-scan], [alias lookup][upload-alias], [script handling][upload-shell], and [the regression tests][upload-tests].

A shell reading standard input can receive a literal `echo` or simple `printf` pipeline, here-string, or here-document. The hook checks that input as shell code. A producer whose standard output goes to a file or another descriptor (`> notes.txt`, `>&2`) feeds the shell nothing, unless a `|&` pipe also carries its standard error. A here-document sent to a command such as `cat` is data. Visible uploads behind opaque shell input, runtime program names, or an ambiguous directory change are refused. A literal `cd` at the start of the command, followed only by commands joined with `&&`, sets the directory for the whole chain; a `cd` after another command, a computed destination, or any other separator (`;`, `||`, `|`, `&`) makes the directory ambiguous. See [stdin handling][upload-stdin], [the upload scanner][upload-scan], and [the literal and opaque input tests][upload-tests].

The check also recognizes `gh api` writes to `git/refs` and GraphQL mutations named `createRef`, `updateRef`, `updateRefs`, or `deleteRef`, including query files. GraphQL node IDs do not identify an owner, repository and branch in the command text, so those writes are refused. Use `--hostname` or `GH_HOST` to identify the host for relative write endpoints. The hook refuses an unresolved default host or a host its reader does not support. See [API target handling][upload-api] and [the API tests][upload-tests].

A repository can delegate the check to its own guard by setting `adoption.push_guard.path` and `adoption.push_guard.sha256` in the `.standards.yaml` committed to its origin default branch. The hook uses the checkout's `origin/HEAD` or the committed default branch declaration and reads the origin-tracking commit. The path may be absolute or relative to the repository root. Invoke the script directly by path or pass it as the shell's script operand. The hook hashes the bytes it reads before approving the invocation. A later script replacement or pull request state change can still occur before the command executes. See [guard verification][upload-guard], [the head check][upload-head], and [the committed guard and ready-head tests][upload-tests].

[upload-head]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission.go
[upload-scan]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload.go
[upload-alias]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_alias.go
[upload-shell]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_shell.go
[upload-stdin]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_stdin.go
[upload-api]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_api.go
[upload-guard]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_guard.go
[upload-tests]: https://github.com/tekmora/praetor/blob/main/internal/agenthook/admission_upload_test.go

The hook resolves:

- the repository directory from the invocation's working directory or `git -C <dir>`;
- the remote from the named argument (`--repo` or positional remote, or the remote named by `@{push}` when omitted, else `origin` for `--all`) through `util.ReadOriginRemote`, `util.ReadGitRemote` and `util.ParseGitRemote` (`internal/util/util.go`);
- the destination branch from an explicit refspec destination (`src:dst`, plain branch name, or `HEAD` / `@` resolved to the current branch through `git symbolic-ref --quiet --short HEAD`), from `git rev-parse --symbolic-full-name @{push}` when the refspec is omitted (refusing when Git cannot resolve `@{push}`, such as no upstream, `push.default=nothing`, or a detached `HEAD`), or from `git for-each-ref refs/heads` for `git push --all` / `--branches` (up to `agenthook.MaxPushAllBranches = 32` local branches, refusing above the bound).

`git push --mirror` is refused because it rewrites every branch on the remote; callers push branches one by one instead. Delete pushes (`--delete`, `-d`, `:branch`) and tag pushes (`--tags`, `tag <name>`, `refs/tags/<name>`) are not judged. For branch pushes, the hook checks pull requests in this order under a 15-second context timeout:

1. Query open pull requests for the head branch, starting at `page=1` with a bounded page size of `forge.HeadPullRequestsPerPage = 20`. Filter each page to the pushed repository and branch. A ready pull request blocks immediately. A draft permits the push once the open results end and every matching open pull request is a draft. After a full page, continue to the next page, up to `forge.HeadPullRequestsMaxPages = 5`. A full fifth page without a ready match refuses the push because the open results are incomplete.
2. Only after the open results end without a matching open pull request, query the first page of closed pull requests, newest-created first. GitHub uses `state=closed&head={owner}:{branch}&sort=created&direction=desc&per_page=20&page=1`. Forgejo uses `state=closed&head={branch}&page=1&limit=20`, with `sort` omitted to select its newest-created-first default. The first terminal page decides; a full page does not trigger a history walk or a pagination-ceiling refusal.
3. Filter each response to the destination head branch and, when present, its repository metadata. Prefer the first `MERGED` match over the first `CLOSED` match on the terminal page. No matching pull request admits the push; network, HTTP status and parsing errors refuse it.

The open queries use the same driver parameters with `state=open`. The drivers are `forge.GitHubDriver.ListPullRequestsByHead` and `forge.GiteaDriver.ListPullRequestsByHead`; the reader interface and `PullRequestHead` shape are shared. Query parameters follow the [GitHub pull request API](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests) and [Gitea pull request API](https://docs.gitea.com/api/1.25/operations/repo-list-pull-requests/). Forgejo v17.0.1's [OpenAPI schema](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/templates/swagger/v1_json.tmpl) confirms `state`, `head`, `page` and `limit`; its [pull listing](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/models/issues/pull_list.go) calls the [default sort implementation](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/models/issues/issue_search.go), which orders by creation time descending, then ID descending. Gitea's [default sort](https://github.com/go-gitea/gitea/blob/v1.25.0/models/issues/issue_search.go) uses the same order. These references were checked on 2026-11-04.

When a `MERGED` or `CLOSED` pull request heads the branch and no `OPEN` pull request does, the push is refused naming the pull request number and state and instructing the caller to push to a new branch:

```text
[BLOCKED BY HISS] git push to branch merged-topic on acme/widgets refused: pull request #42 is MERGED; push to a new branch instead (docs/guides/admission.md)
```

When the target repository, remote, branch or forge pull request listing cannot be read, the check fails closed with a named refusal (`git push target resolution failed` or `git push forge pull request check failed`).

### Scope form and memory refusal

With `hooks.admission.scope_form: true`, the pre-tool hook also accepts a direct
`systemd-run` transient user scope around the heavy step when the wrapper carries `--user`,
`--scope`, a `MemoryHigh=` property (`-p MemoryHigh=8G` or `--property=MemoryHigh=8G`) and
`--expand-environment=no`:

```sh
systemd-run --user --scope -p MemoryHigh=8G --expand-environment=no make verify-all
```

A `systemd-run` wrapper missing any of those four parts is refused with the missing flags
named. When the wrapper is complete, the hook reads the host's live memory and swap headroom
through `internal/admission` (`HostReader`, `HostCappedPolicy`, `Judge`): if `MemAvailable`
is below `12 GiB` (or a quarter of total RAM on a smaller host) or `SwapFree` is below
`15 GiB` (or half of total swap), the hook refuses the scope and names both readings so the
session waits or uses `praetorctl admit`.

### Job count cap

While `hooks.admission.enforce` is on, any heavy step carrying `-j N`, `-jN`, `--jobs N` or
`--jobs=N` above `floor(cores / max_jobs_divisor)` (default divisor `3`), or a bare `-j` /
`--jobs` with no count, is refused naming the requested job count, the host's core count and
the computed limit.

| Operator key | Default | Meaning |
| :--- | :--- | :--- |
| `hooks.admission.enforce` | `false` | refuse heavy steps outside `praetorctl admit`, an admitted scope or a live-judged isolated push |
| `hooks.admission.scope_form` | `false` | accept `systemd-run --user --scope` with `MemoryHigh` and `--expand-environment=no` when host memory and swap clear the admission bounds |
| `hooks.admission.max_jobs_divisor` | `3` (when `enforce: true`) | cap `-j` / `--jobs` on heavy steps at `floor(cores / divisor)` (`>= 1`) |
| `hooks.admission.commands` | `[]` | up to 32 additional RE2 heavy-step shapes, appended across layers |

Enforcement is off by default, so an adopter who sets nothing sees no change. Once a layer
turns it on, a later layer cannot turn it off. With `hooks.scope: governed`, the default, the
hook runs only in repositories that carry `.standards.yaml`; `hooks.scope: all` covers every
workspace.

## Platforms

On Linux with a systemd user manager the step runs in a transient scope:

```sh
systemd-run --user --scope --quiet --collect --expand-environment=no \
  --unit=admit-<label>-<time> \
  --property=MemoryHigh=16G --property=MemoryMax=24G --property=MemorySwapMax=4G -- <command>
```

`--expand-environment=no` keeps systemd from rewriting `$` in the command's arguments. Before each
outer local step on Linux the command checks that scopes work by starting an empty one. If the
Linux user manager is unavailable, the step retains its builder lease and logs why it runs unscoped.

```text
admission verify-all: runs unscoped, <reason>
```

Local admission requires Linux. On macOS and Windows, explicit local selection and a
remote-to-local fallback return an error naming the platform before polling the host or
running a step. On macOS, select a remote Linux executor through the inventory. Windows
also lacks the Unix advisory locks required for remote executor leasing.

On Linux, admission reads `MemAvailable` and `SwapFree` from `/proc/meminfo` and load
from `/proc/loadavg`.

## Evidence

The tests in `internal/admission/admission_test.go` and `cmd/standardsctl/admit_test.go` cover the
cases this guide describes:

- `TestRunAdmit_Negative_UnderThresholdRefused`: a step asked to start under a threshold the host
  cannot meet is held, then refused, and never runs.
- `TestWait_Positive_HeldThenAdmitted`: a held step is admitted once the readings clear, with one
  wait line per held reading.
- `TestRun_Positive_ScopeCarriesTheLimit`: inside its scope the step reads its own `memory.max`
  back as the limit it was given.
- `TestRun_Negative_SpikeKillsOnlyTheStep`: a step that tries to hold 1 GiB under a 128M limit with
  no swap is killed, and the test process that started it keeps running.

The two scope tests skip on hosts without user scopes.

## Why not a queue tool

The [admission runner survey](../research/admission-runners.md) compares Pueue, nq, Task Spooler,
systemd-run and GNU parallel. None of them both waits for memory and swap headroom and contains
the step once it runs:

- Pueue, nq and Task Spooler admit by slot count and contain nothing.
- GNU parallel waits for free memory and load, but it is a batch tool for one producer.
- systemd-run contains a step in cgroups, but it starts the step at once.

`praetorctl admit` therefore reads the host through the existing sentinel, waits in a short loop
and uses systemd-run for containment.
