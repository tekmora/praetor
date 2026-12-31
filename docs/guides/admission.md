# Admission for heavy steps

`praetorctl admit` holds a heavy step, such as a full gate, a race-detector test run or a
large build, until the selected host has enough headroom. It runs the step under the host's
memory limits and exits with the step's own status, with two exceptions on an executor: [a step that
writes into the checkout](#a-step-that-writes-into-the-checkout) and a step whose
[machine is lost](#remote-executor-inventory), which ends with 74. The policy and
the scope live in `internal/admission/`, the host readings in `internal/sentinel/`, and the
command in `cmd/standardsctl/admit.go`.

Several sessions often share one workstation. When each starts its heavy step as soon as it is
ready, the steps start into a host that is already full: memory goes to swap, and the
out-of-memory daemon kills whatever scope is largest, which can be the editor with every session
in it. Admission makes a step wait for room instead, and the scope makes a step that grows past
its limit die alone.

## Run a step

```sh
PRAETOR_ADMIT_EXECUTORS=/path/to/executors.json praetorctl admit --label test -- make test lint
praetorctl admit --local --label verify-all -- make verify-all
```

Everything after `--` is the step. Set `PRAETOR_ADMIT_EXECUTORS` to the inventory path
for remote runs. Select the workstation explicitly with `--local` or `PRAETOR_ADMIT_EXECUTOR=local`.

A step that stays on this host and names no program here is refused at once with exit status 2, before it takes a
place in the queue. `praetorctl admit status` used to wait there, once for an hour. The command behind a memory scope
counts too, where `admit` reads all options of that scope. One behind another program, such as `nice`, does not. A program that another step still builds has to exist when `admit` is called. A step that an executor runs is
not judged, because that has programs of its own (`checkProgram` in `cmd/standardsctl/admit_queue.go`).

`praetorctl admit --list` shows the queue of the workstation, in the order in which a free slot asks the waiting steps. A
step held by its own host check, or by its own builder limit, is passed over:

```text
4 local builder(s) running, 2 step(s) waiting
1. push or landing of pid 3038121, waits 47m15s, builder limit 4
2. step of pid 1475078, waits 31m2s, builder limit 4, held by its own host check
```

The list takes no place. Like each poll of a waiting step, reading creates the folder of the queue where there is none
and removes the tickets and leases of processes that have ended. The queue records no label and no command, so `ps -p <pid>` tells what waits. Commits in the
[lane for light commits](#a-lane-for-light-commits) hold no ticket and are not listed.

## Where a step runs

Admission sends a step automatically only when every word matches the tables below, the checkout holds
exactly what is staged, and Git here has nothing that the executor would miss. Use the plain program
name. Paths to programs, assignments, shells, shell strings, `bash FILE` and unknown words keep the
step local. Some words in front are read through: a memory scope, and behind it the
[wrappers](#wrappers-in-front-of-the-command) `nice`, `ionice`, `timeout` and `env`. The scope is
`systemd-run --user --scope` with nothing but the options of the second table. On an executor the pod
sets the limit and no user manager runs, so the step starts there without the scope. A step with a `$`
stays local unless the scope has `--expand-environment=no`: `systemd-run` would replace the variable
first. If the step comes back to the workstation, it runs in its scope. For example, `go test -c` prints
`may need the workstation: go test; its words are not all on the list; pass --remote to send it`.

| Command | Accepted words after the command |
| :--- | :--- |
| `go test` | `-race`, `-short`, `-v`, `-failfast`, `-json`, `-benchmem`. With a value, `-count`, `-run`, `-skip`, `-timeout`, `-p`, `-parallel`, `-tags`, `-shuffle`, `-bench`, `-benchtime`. Optional package patterns. |
| `go vet` | `-tags` with a value, optional package patterns; not `-json`, as for `go list` |
| `go list` | `-deps`, `-tags` with a value, optional package patterns; `-json` and `-f` can print folders of the host they run on |
| `golangci-lint run` | Optional package patterns |
| `gofmt -l` | One or more tracked files or directories |
| `cargo check`, `cargo clippy`, `cargo test` | No further words |
| `npm test`, `pnpm test` | No further words |
| `npm run`, `pnpm run` | One of `test`, `check`, `lint`, `typecheck`, `type-check`, `format:check`, `format-check` |
| `python3 -m unittest` | Dotted test names and tracked test files, or `discover`, alone or with tracked folders. `-v`, `-q`, `-f`, `-b` and their long forms. With a value in the next word, `-s`, `-t`, `-p`, `-k`. |
| `python3 FILE.py` | No further words, for a file named `test_*.py` or `*_test.py` |
| `make` | One or more of `test`, `lint`, `vet`, `check`, `unit`, `fmt-check`. Optional `-j`, `-jN` for positive N, `-s`, `-k`. |

### A folder in front

`go -C DIR` stands in front of `test`, `vet` and `list`, as in `go -C internal/admission test ./`. `DIR` is a
folder of the staged tree, written from the current folder, without `..` and not through a symbolic
link. Package patterns are seen from `DIR`. `make -C DIR`, `make --directory DIR` and
`make --directory=DIR` stand in front of the targets in the same way, from the checkout root, when the
first of `GNUmakefile`, `makefile` and `Makefile` in `DIR` is a tracked regular file. The step runs on
the executor in the same words. Every other form, such as `go test -C DIR`, `go -C=DIR test` or
`make -CDIR`, stays local.

### Wrappers in front of the command

| Wrapper | Accepted words behind it, before the command |
| :--- | :--- |
| `nice` | none, `-n N` or `-N`, with N from 0 to 19 |
| `ionice` | `-c N -n N` in this order, with class 2 or 3 and level 0 to 7 |
| `timeout` | one duration such as `300`, `1.5h` or `10m`, and no option |
| `env` | one or more `NAME=VALUE` words, and no option |

A memory scope stands outside them. Behind it the wrappers stand in any order, at most four. `env`
takes only the names that [keep nothing local](#variables-that-keep-a-step-local), with
`GOFLAGS=-p=N` and `MAKEFLAGS=-jN` in that exact form. The words of a step show in the process list of
an executor, so each name takes only a value of its kind. An empty value is taken for every kind.

| Names | Accepted value |
| :--- | :--- |
| places of tools and caches, such as `GOCACHE` or `CARGO_HOME` | a path of letters, digits, spaces and `. _ + - / :` |
| switches and bounds, such as `GOGC` or `CARGO_TERM_COLOR` | at most 24 letters, digits and `. _ , -` |
| `GOPROXY`, `CARGO_HTTP_PROXY`, `npm_config_proxy`, `npm_config_https_proxy` | entries separated by `,` or `\|`, each a host such as `off` or `direct`, at will with `http://`, `https://`, `socks5://` or `socks5h://` in front and `:port` and `/path` behind |
| `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `npm_config_noproxy` | host and module patterns of letters, digits and `. * _ , : / -` |

So a URL with a user or a password in it, such as `https://user:password@host`, keeps the step local, as
does a name that holds `token`, `password`, `secret`, `key` or `auth`. The line gives the name and never
the value. A token written into the path of a URL cannot be told from a path. A value goes along as
written: a path of the workstation in it names the same path on the executor, and `MAKEFLAGS=-jN` takes
the place of the job count Admission sets there.

On the executor the step runs with the same words. Where the executor has no `nice` or `ionice`, the
step runs without that one, and a line on standard error names it. `timeout` has to be there, since the
remote command runs the step under it. A `timeout` among the words ends the step with status 124 there
as it does here. The
[limit of admission, a cancel and a lost connection](#remote-executor-inventory) reach the processes
under such a `timeout` too.

### Options of a memory scope

The scope is read through with these options and values only:

| Option of the scope | Accepted values |
| :--- | :--- |
| `--quiet`, `-q`, `--collect`, `-G`, `--expand-environment=no` | none |
| `--unit=NAME` | letters, digits, `_` and `-`, at most 200 |
| `--nice=N` | 0 to 19 |
| `-p MemoryHigh=`, `-p MemoryMax=` | a whole number with `K`, `M`, `G` or `T`, up to six digits, or `infinity` |
| `-p MemorySwapMax=` | the same, or `0` |
| `-p TasksMax=` | a whole number, or `infinity` |
| `-p CPUQuota=` | a whole percentage |
| `-p CPUWeight=` | 1 to 10000, or `idle` |
| `-p IOWeight=` | 1 to 10000 |

`--property=NAME=VALUE` and `-pNAME=VALUE` are read the same way. Any other option or value leaves the
scope in place, so the step stays local and runs as written: `systemd-run` may refuse such a value, a
`--slice` brings the limits of that slice along, and a variable, folder or user changes the step.

A scope with a bound that an executor would not hold the step to keeps it on the workstation too:
`TasksMax`, `CPUQuota`, a `MemorySwapMax` other than `infinity`, or a `MemoryMax` below the step's
`--memory-max`, which is what the pod of an executor enforces. No bound of a pod on swap, tasks or CPU
time is known. The line names the property, and `--remote` refuses such a step with status 2.
`MemoryHigh` throttles a step and caps nothing, and `CPUWeight` and `IOWeight` only share a busy host,
so they do not keep it here.

Write values as `-run X`, `-run=X` or `--run=X`. Flags can follow patterns, as in
`go test ./... -run X`. Start in the checkout root or a staged directory. Package
patterns start with `./` and name tracked directories. The only wildcard is a trailing `/...`,
as in `./pkg/...` or `./...`. A directory can end in a slash, as in `gofmt -l ./pkg/`.
Admission checks the path and passes the original arguments through unchanged.
`python3` may be followed by `-B`.

A Node step needs `package.json` and the lockfile of its manager in the current directory, both
tracked: `package-lock.json` for npm, `pnpm-lock.yaml` for pnpm. The executor has no
`node_modules`, so it installs the locked packages before the step, without their install
scripts. The time counts against `--timeout`. A failed install ends the step with
`installing the Node packages failed`, so it does not read as a finding of the check. An explicit
`--remote` run of `test` or `run` installs in the same way; in a folder without the lockfile it
says so and installs nothing.

### Why a step stayed on the workstation

The line `may need the workstation` gives one reason, such as a command no rule lists, words that are
not on the list, a path or folder outside the checkout or written with `..` or as an absolute path, a
file where only a folder is taken, the number of unstaged and untracked files, an index flag, a
submodule, a variable, or Git state outside the snapshot. Behind the name of the program
it repeats no word of the step except the name of a variable.

- `go build` can leave an executable in the current directory, which the executor deletes after the step.
- What a step reads cannot be told from its words: a Go test opens a file in `testdata`, a Make target includes `local.mk`. So one unstaged edit or one untracked file anywhere in the checkout keeps every step local. Files that Git ignores, also by your `core.excludesFile` at any level of the configuration, are not sent and not counted. Neither are line endings that `core.autocrlf` or `core.eol` changed on checkout: the executor gets those of the index.
- A variable that sets up a build tool keeps every step local, since it is not sent and a test can start any of these tools. [These names](#variables-that-keep-a-step-local) count, and the line names the first one it finds.
- An executable bit or a symbolic link that differs from the index is an edit, also where `core.fileMode` or `core.symlinks` is off, except on Windows: the executor checks both out as staged.
- The index or `HEAD` was written while Admission compared the checkout: what it compared is then not what it would send.
- Git can skip edits to paths marked `assume-unchanged` or `skip-worktree`, so either flag keeps the step local.
- A submodule keeps the step local, since the executor gets the name of its commit and none of its files.
- Make needs the checkout root and the same tracked first match for `GNUmakefile`, `makefile`, or `Makefile` so both hosts select the same rules.
- `pytest`, `uv` and `python3 -m pytest` depend on packages of a local environment. Send them with `--remote` when the executor has what they need.
- The self test verb of a script often needs tools of the workstation, so `python3 FILE.py selftest` stays local.
- A missing or untracked operand, a symbolic link or a path outside the checkout cannot be matched safely to the staged tree.
- A Git clean, smudge or process filter that a tracked file selects, such as Git LFS, makes the file here another one than the index holds, and the executor gets what the index holds. It does not matter whether the repository or the user's own Git configuration defines the filter. `--remote` still works there and reports an `unknown` count.
- An unreadable, changing, split, oversized or unmerged index prevents admission from preparing a reliable snapshot.
- An attributes file that no bundle holds can convert a checkout, for example with `working-tree-encoding`, `eol` or `ident`: `.git/info/attributes`, your own file (`core.attributesFile`, else the default one), the system's, or a `.gitattributes` beside tracked files that is ignored. A line counts unless it only sets `diff`. `GIT_ATTR_SOURCE` and `attr.tree` move the source of attributes and count too.
- A shallow or partial clone, a replace ref and `.git/info/grafts` give the executor another history or content, or leave the bundle without objects. The line names which of these states it is.
- An executor gets `HEAD` with its history and the staged index: no other branch, tag, remote or stash, and none of your Git settings. Of the origin remote it gets the forge kind alone, `github` for `github.com`, never the address, so an audit in the root of the checkout finds the same forge there as here. Any other host sends no kind, and an audit that needs one then asks for `repository.forge` there as it does here. The kind is a Git setting of the workspace, `praetor.workspaceForge`, beside `praetor.remoteWorkspace`, which names the workspace. Both count for an audit only, and only as Admission leaves the workspace: `HEAD` on no branch, no branch, tag, stash or other ref, and no remote on another host. A gate that runs there makes a linked worktree for a stage, on a branch `wt/` and a name: such a branch does not count as a ref, and in that worktree the `HEAD` of the main worktree counts. A step that makes a branch, a tag or a stash or adds a remote on another host before its audit gets a refusal that names it. Written by hand in a checkout on the workstation the settings do not count, since `HEAD` is on a branch there or another ref is beside it. An audit would follow them only in a repository that someone brought into the state of a workspace by hand: `HEAD` on no branch, no ref but `wt/` branches, and no remote on another host. Admission never sends the settings of a checkout. `praetorctl adopt` and `praetorctl paperclip harness` never read them. Settings files of tools outside the checkout, such as a Cargo or npm configuration in your home folder or a `go.work` above the checkout, are neither sent nor checked. Admission cannot tell from the words whether a step reads one of these: run such a step with `--local`.

Admission checks the checkout a second time when the bundle for the executor is ready. If it no longer
holds exactly what is staged, if `HEAD` or the staged tree is not what the bundle holds, or if no
snapshot can be made of it any more, such as during a merge with conflicts, the step runs on the
workstation after all, and one line says so. A change that was staged while the step waited
goes along.

### Variables that keep a step local

Admission sends an executor no variable of the workstation and no setting of `go env -w`. Such a
setting counts like a variable of its name. Admission knows the names in this table and no others. Run
a test that reads another one, such as a switch of its own, with `--local`, or it runs without it. An
empty value counts too, except for the names of Make.

Your own `ssh` configuration is the one way past this. `ssh` sends the variables that `SendEnv` names
there and the values that `SetEnv` sets there, and the executor takes those that `AcceptEnv` of its
`sshd` allows. Admission switches neither off. For `SendEnv` it cannot: `-o SendEnv=-NAME` on its
command line is read before your file and removes nothing that the file adds, as `ssh -G` shows. A
`SetEnv` on that command line would take the place of yours, but Admission passes none.

| For | Names (a star stands for any rest, brackets for one character) |
| :--- | :--- |
| Go | `GO[A-Z0-9]*`, `GO_EXTLINK_ENABLED`, `CGO_*` |
| Programs for C, C++ and Fortran, each also with HOST\_ or TARGET\_ in front, or with an underscore and more behind | `CC`, `CPP`, `CXX`, `AR`, `AS`, `LD`, `NM`, `FC`, `RANLIB`, `STRIP` |
| Their settings | `GCC*`, `*FLAGS`, `*FLAGS_*`, `LDLIBS`, `LOADLIBES`, `CPATH`, `COMPILER_PATH`, `*INCLUDE_PATH`, `*LIBRARY_PATH`, `LD_*`, `DYLD_*`, `PKG_CONFIG*` |
| Cargo and Rust | `CARGO_*`, `RUST*` |
| Python | `PYTHON*` |
| Node; npm and pnpm in any case | `NODE_*`, `npm_config_*`, `PNPM_*` |
| Make | `MAKEFLAGS`, `GNUMAKEFLAGS`, `MAKEFILES`, when not empty |
| Package scripts | `CI` |

These do not count, because each only names a place or a proxy, or sets how much runs or what is
printed, cached or reported:

- `GOPATH`, `GOROOT`, `GOBIN`, `GOCACHE`, `GOMODCACHE`, `GOTMPDIR`, `GOMAXPROCS`, `GOMEMLIMIT`, `GOGC`, `GOPROXY`, `GOSUMDB`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOTELEMETRY`, `GOTELEMETRYDIR`, `GOTOOLCHAIN_INTERNAL_*`, `GOLANGCI_LINT_CACHE`
- `CARGO_HOME`, `CARGO_TARGET_DIR`, `CARGO_BUILD_JOBS`, `CARGO_INCREMENTAL`, `CARGO_HTTP_PROXY`, `CARGO_TERM_*`, `RUSTUP_HOME`, `RUST_BACKTRACE`
- `PYTHONDONTWRITEBYTECODE`, `PYTHONUNBUFFERED`, `PYTHONPYCACHEPREFIX`
- `NODE_EXTRA_CA_CERTS`, `npm_config_cache`, `npm_config_proxy`, `npm_config_https_proxy`, `npm_config_noproxy`, `PNPM_HOME`
- `FC_DBG_MATCH_FILTER`, `FC_DEBUG`, `FC_FONTATIONS`, `FC_LANG`: fontconfig, not a Fortran compiler
- `GOFLAGS=-p=N` and `MAKEFLAGS=-jN` with nothing else in them

### A step that writes into the checkout

Nothing written on an executor comes back. The executor lists its copy of the checkout before the step
and after it, and only the difference counts: a file that Git converted on the way there, such as a CRLF
blob under `eol=lf`, is no write. Each listing is made of the files as they are, unconverted, in a
repository of its own, so no flag, setting or exclude that the step left in the copy hides anything.
Files that a `.gitignore` of the checkout names are left out. If a file was changed,
added or removed, it says `the step wrote into the checkout`, and a step that was sent automatically fails
with status 1 even if it succeeded itself. Run such a step with `--local`. A step sent with
`--remote` keeps its own status and gets the line.

`--remote` skips the word and path checks, not the check of the scope above. Admission reports that
the executor receives HEAD and the staged index and counts the unstaged and untracked files left
behind. Counts are `unknown` if Git cannot complete a bounded listing, and the unstaged count is
`unknown` if an index flag hides paths. A snapshot refusal stops an explicit remote run.
Use `--local` for steps that need workstation credentials, unstaged edits or
persistent output. Neither mode changes the words of the step or inserts `env` before an
assignment; on an executor a plain memory scope in front of it is left out, and so is a `nice` or
`ionice` the executor lacks, with a line that names it. Combining `--remote` with `--local` or `--fallback=local` is an error.

## Workstation admission

While the workstation is under a threshold, the command prints one line per reading
and keeps waiting.

```text
19:04:05 admission wait verify-all on local (named): available 8.0 GiB < 12.0 GiB
```

Once the host has room, it prints one admission line, runs the step and returns when the step
ends:

```text
19:09:05 admitted verify-all on local (named): available 21.4 GiB, swap free 52.0 GiB, load 9.3, 11 threads running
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
Waiters queue: each holds a ticket in the first lease directory, named by its request time
and locked while it waits (`internal/admission/local_queue.go`). A free slot goes to the
first waiting ticket that can take it; a newer waiter that polls first is held with the
number of tickets ahead of it. A dead waiter's ticket is
removed, and a waiter whose own host check fails parks its ticket, holding no one up, and
takes its place back by request time once the check passes. Every waiter is still bounded by
its own `--wait`.

### Pushes and landings go first

A step that commits, pushes or lands a change goes before every other step of this release or a later one
that waits for a local slot, since finished work that waits holds up more than work that starts. Admission knows `git commit`,
`git push` and `gh pr merge` by their words, also behind a program such as `env` or `systemd-run`, so
`echo git push` counts too. A script that does so says it with `--landing`.

The lead lasts 30 minutes (`landingLead`). A step that has waited that long ranks with the pushes, by request time, so a
steady line of pushes cannot hold it without end (`TestRankWaitTickets_AgedBuildRanksWithPushes`,
`TestLocalQueue_AgedBuildPassesNewerPush`). A step of an earlier release does not age, because its waiter would not take
the slot that a push leaves to it: update the installed `praetorctl` and start the step again.

Such a step is held by the threads that run, not by the load average. The load average also counts
threads that wait for a disk, and it follows a change slowly. Admission reads the number of threads
that run or wait for a CPU 16 times within 75 milliseconds (`/proc/loadavg`), leaves its own thread out
and compares the mean with `--max-load`. A build is held by either figure. The bounds for memory and
swap hold for every step.

Threads with a nice value above 0 are left out, since they give way to others. The kernel names no number
for them, so this is an estimate: the mean is reduced by the share of the CPU time that niced threads had
in user mode over the same 75 milliseconds (`/proc/stat`,
`TestRunningThreads_LeavesNicedOnesOut`). The time in the kernel is booked for all threads together and
counts as that of the others. On busy CPUs niced threads get less time than their number, so some of them
still count. The load average does not hold a landing step at any height.

What an admitted landing step admits itself, such as the race tests of a pre-push gate, is judged
the same way (`PRAETOR_ADMIT_LANDING=1`), and so is a push in the
[assignment form](#worktree-isolated-sessions) with its gate. Where the number of threads cannot be read, the load
average holds a landing step too.

The variable is a hint and no proof that a push was admitted: whoever sets it could give `--landing` as well. It
changes the place in the queue and the CPU figure. The number of slots, the bounds for memory and swap and
the checks of a gate do not depend on it.

### A lane for light commits

By default, local commits join the builder queue. Set `--max-light-commits N` or
`PRAETOR_ADMIT_MAX_LIGHT_COMMITS` to let up to N eligible commits run beside the builders.
At 0 the lane is closed. Admission skips hook inspection and keeps the usual output and queue order.

The same checks apply to a `git commit` that opens no editor and to a manually started
`lefthook run pre-commit`, with or without named files. See `Judge` in `internal/lightcommit/`.

- Admission checks every section in the merged Lefthook configuration except `pre-push`. Lefthook can
  install a newly configured hook during a run. A checkout of partly staged files can also trigger
  `post-checkout`. The checks include `reference-transaction`, `post-index-change` and `pre-auto-gc`.
- Every executable in Git's hook folder except `pre-push` and Git's samples must match the file in a fresh
  installation with the same Git and Lefthook. A hook in Git configuration requires a builder.
- The allowed commands are `gofmt`, the licence lint, engine checks and agent checkpoint commands
  listed in `internal/adopt/light_hooks.go`. Only a `pre-commit` command can be left out for its file
  patterns. Each pattern must name a simple extension absent from both staged and explicitly named
  files, and the command must request no other file list. A Go or Rust change that starts `go vet` or
  `cargo clippy` requires a builder. So does `cargo fmt`, a name that a Cargo alias can give to a build.
- A script in either `jobs` or `scripts` must be the `commit-msg` job's `praetor-message.sh` run by
  `sh` or `bash`. Lefthook runs each copy it finds in its source folders. At least one must exist,
  and every copy must match a released text. The script calls the engine launcher to check the message.
- When a job uses the launcher, its text must match a release and the engine must already be installed.
  Admission checks the pin with Go downloads and version control disabled, even for private modules.
  A partly staged message script, launcher or workflow that could change the pin requires a builder,
  and so does one behind a link.
- Unknown options, job keys, settings and Git or Lefthook environment overrides require a builder.
  This includes `remotes`, which Lefthook can fetch after inspection. So do the variables that give a
  program of a hook more to run: `BASH_ENV`, exported shell functions, `PYTHONPATH`, `PYTHONHOME`,
  `PYTHONUSERBASE`, `LD_PRELOAD` and `PRAETOR_JSCPD_BIN`. Other variables are not looked at.

Admission assumes the programs on `PATH` are trusted. It does not inspect programs Git calls independently,
such as a signer, file system monitor or filter.

A light commit needs the usual host headroom and its own user scope. The scope has at most 3 GiB
`MemoryHigh`, 4 GiB `MemoryMax` and 1 GiB `MemorySwapMax`. A tighter bound from an admission flag or
a leading `systemd-run --user --scope` takes precedence for each property, including zero swap. A host
without user scopes or a wrapper with a unit name or other resource controls uses the builder path.

Admission checks the hooks and files again after the light slot opens. If a local commit has to wait
for a builder, a line beginning with `waits for a builder` explains why. A light commit holds no builder
slot, so a hook that calls `praetorctl admit` requests its own.

The lane has no queue. The next caller takes the next free place. While the lane is full a light
commit waits there even if a builder is free. A non-integer count or one outside 0 through 256
refuses each local step outside another admitted step.

### Waiters with different limits

Waiters may ask for different `--max-local-builders`. A waiter starts when it would also start
if every waiter ahead of it took its turn first, and none of them loses its turn by that
(`mayStart`, `TestMayStart_EveryShortQueue`). One whose limit is reached has no turn, so no slot
stays free for it (`TestLocalQueue_WaiterOverItsOwnLimitHoldsNoSlot`), with one exception: the
waiters with the highest limit in the queue leave the last slot below that limit empty while a
waiter ahead of them is one builder away from its turn. The next builder that ends then lets that
one in. A limit one below the highest therefore gets its turn beside a steady line, and at most one
slot is held. A limit two or more below the highest may wait until fewer builders run, also when the
highest belongs to a waiter that the fair share keeps behind the line.

### Order of the queue

Tickets of [pushes and landings](#pushes-and-landings-go-first) and of steps that have waited 30 minutes come before all others. Within both
groups the queue order has two fair-share tiers before request time: tickets of sessions that hold
no local lease come first, every other ticket second, each tier in request order. A session
is the client session the step runs in: `PRAETOR_SESSION_ID` when set, else the session
variable of the coding client that started the step. It is stored only as the first 128 bits
of its SHA-256. `internal/admission/session_key.go` lists the variables in the order they
are tried, with their sources: Claude Code, Codex, opencode 2, Cursor, GitHub Copilot and
Antigravity for the commands their agents start, Gemini CLI for hooks only. When one client
starts another, a step carries the variables of both and the one higher in that list counts.
So the inner client counts as a session of its own or to the session of the outer one. A
subagent of opencode or Cursor counts as a session of its own. A systemd user service does
not inherit these variables, a `--scope` does. A launcher that starts a service whose steps
ask for admission hands the session on with `--setenv=PRAETOR_SESSION_ID=<value>`, where the
value is its own `PRAETOR_SESSION_ID` unless that is blank, else that of the first listed
variable that is not blank, unchanged: with another one the steps in the service and those
beside it count as two sessions. Without it the steps count to no session. A ticket name
carries the hashed key of its session; a granted lease keeps it in a `.session` file beside
the lease, which a stale lease takes along when it is removed. A ticket without a session
key ranks in the first tier even if its session already holds a lease, since no lease can
name it. A session alone in the queue still takes every free slot: the tiers order waiters
and reserve nothing. A lease whose payload or session file is oversized or unreadable counts
as a held slot of no session, and an oversized one is logged once.

Known limits of the local cap, each tracked for a follow-up change:

- **Different limits.** A step that wants the host for itself (`--max-local-builders 1`) starts only
  when no builder runs. Only a queue whose highest limit is 2 lets a busy host run empty for it. A step that raises its limit above
  the others' passes the older waiters. The rules hold between waiters of the same release: a
  ticket of an earlier one names no limit, and its waiter counts every ticket ahead.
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

A nested `praetorctl admit` inside a local step defaults to rechecking host headroom and running in the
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
`memoryGiB`, `class`, `knownHosts` and, optionally, `workspaceGiB` and `stepWorkspaceGiB`.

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
      "workspaceGiB": 30,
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

`workspaceGiB` is the most the work folder may hold, in whole GiB; the bare form calls it
`workspace_gib`. Admission judges the [room in the work folder](#room-in-the-work-folder) against it, and
that section says which number belongs there. `stepWorkspaceGiB` (`step_workspace_gib` in the bare form)
sets the expected size of one run folder on this executor. Readers refuse unknown fields. Update every
`praetorctl` that reads the list before adding a new field.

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

`name` is a unique identifier, and no two entries name the same host and port. `local` is reserved. `ssh_host` is a hostname or IP address,
and `ssh_user` is the SSH account. `workspace_root` is an existing, writable absolute Linux
directory below `/`. `memory_gib` is a positive integer; when present, `cores` is a positive integer used with
the pod cgroup. `cpu-offload` is the supported class. Home executors run in a pod whose cgroup
is the memory barrier: the pod carries a small CPU request, a memory limit equal to the step's
`MemoryMax`, and an `emptyDir` workspace. The executor needs a POSIX login shell, Bash, Git, GNU
coreutils 8.31 or later, GNU `sed` with `-z`, and `setsid` and `flock` of util-linux over SSH. Without a
`knownHosts` line its SSH host key must already be trusted by the workstation.

Admission reads `/proc/loadavg`, `/proc/meminfo`, and the pod cgroup counters under
`/sys/fs/cgroup/` (`memory.max`, `memory.current`, `memory.stat`, `cpu.max`, `cpu.pressure`) and the
[work folder](#room-in-the-work-folder) over SSH with a ten-second bound per executor. Free memory for ranking is the lesser of `MemAvailable` and
`memory.max` minus the memory in use. `inactive_file` from `memory.stat` does not count as in use:
it is file cache, such as warm build caches, that the kernel gives back on demand. It is taken off
`memory.current` and off the sum of `anon`, `file`, `kernel` and `sock` from the same read of
`memory.stat`, and the larger result counts. `memory.current` is read first, so cache that grows before
the second read would make memory in use look free by the first result alone. The second leaves out a
part of `memory.current`, such as swap cache no process maps, or hugetlb pages where the cgroup is
mounted with `memory_hugetlb_accounting`. So growing cache can still show too much room, by no more
than the smaller of its growth and that part. An unreadable
cgroup file makes that executor unusable for the wait, named on the wait line; without a readable
`memory.stat`, or with one that lacks a counter (`kernel` came with Linux 5.18), the whole of
`memory.current` counts as used. An executor that reports no swap at all (`SwapTotal` 0, as a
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
If remote execution needs an inventory and it is missing or unreadable, the error names the setting or path.

Admission disables Git hooks, filesystem monitoring and lazy fetches while inspecting the checkout.
It runs `git write-tree` on a private copy of the worktree's index so concurrent steps never
compete for the live index lock. The copy is limited to 16 MiB and the tree operation to 15 seconds.
An absent index gives an empty tree.

The executor unpacks a Git bundle containing the exact HEAD and staged index tree into a per-run
directory. Before the step starts the session reads the pod's `memory.max` and refuses unless it
equals the step's `MemoryMax` byte for byte (`max`, a different value, or an unreadable file
refuses by name and the step does not start). The step runs in the corresponding repository
subdirectory with a detached HEAD and the staged changes visible. Unstaged and untracked files
stay on the workstation. The per-run directory, which is the root of the checkout, is private (0700),
and so is the Git data in it. The checked out files and the step get the umask 022. Remote steps are noninteractive and stream stdout and stderr back over SSH.
Build parallelism is `cores` divided by concurrent admitted steps on that executor (at least one
job), passed as `MAKEFLAGS=-jN` and `GOMAXPROCS=N`; the admission line names the executor, core
source, concurrent steps and jobs. Up to 256 lease lock files are scanned per executor, and a
lease directory past that bound refuses admission by name rather than undercounting active steps.
The script on the executor reports the status of the step on standard error as soon as nothing can
change it: right after the step ends, or, for a green step that was sent automatically, after the check
for [writes into the checkout](#a-step-that-writes-into-the-checkout). The report line names the run by
a random word that admit sends as the first line of the session's input. It is in no argument and no
variable of the step, so the line of another run, such as one the step itself starts at the same commit,
counts for nothing. A step that reads the memory of the session's shell, which the same user may do where
the kernel allows it, can still forge the line. Admit takes the reported status whatever happens to the
connection afterwards, with one exception: where the script ends red after a green report, as when it
cannot remove its working folder, the step is red. A connection that drops at that moment too leaves it
green, and for a step sent with `--remote` admit then says that the note on what the step wrote into the
checkout may be missing.

If the connection ends before the report (SSH status 255 after a reset or with the pod gone, or a stopped
wrapper with status 129, 130 or 143), the machine is lost and nothing about the step was judged. Admit says
`executor <name> lost the step mid-run (evicted or unreachable): machine lost, nothing about the step
was judged`, exits 74 and does not rerun on its own. The step may have run in part or whole: check what
it already did before you run it again. A step that never started, because no executor was admitted
within `--wait`, ends with 75, so the status tells the two apart. A step that ends with 74 or 75 on its
own keeps it, and a line says `status 74 is the step's own` or `status 75 is the step's own`. Any other
status without a report is passed on too, and it alone does not say whether the step ran: 124 and 137 mean
that a time bound ended the run, that of the step or the outer one, which also covers the checkout in front
of it, and a refusal before the step, as with status 1 where the memory limit of the
pod is not the declared one, always has a line of the script on stderr. Take a step as not started only
where that line says so. Pass
`--fallback=local` to run a lost step again on the workstation, so only for a step that is safe to run
twice; the command prints the substitution on stderr. The remote session removes the folder of its own
run as it exits, after a failed step, a cancel or a lost connection too, also when its stderr is already
closed, and no other folder. A step can leave folders that nobody may write into, as the Go module cache
does: the session then gives their owner the rights back and removes the folder once more. A session that
is killed outright leaves the directory behind.

At `--timeout` every process of the step gets TERM, and what still runs gets KILL 5 seconds later. Admit
then reports status 124, or 137 after a KILL. A cancel and a lost connection send TERM and KILL at once.
The step runs in a session of its own, which `setsid` opens. Its processes are those of that session,
also one in a process group of its own, as under a `timeout` among the words, and one whose parent has
ended, and every process below one of them. Each is known by its number and its start, so a number that
went to another process since is not signalled for it. Before the KILL the executor stops what runs and
lists it again until two listings in a row find nothing new, at most 64 times. A process that opened a
session of its own and whose parent ended before the first listing, as a daemon does, keeps running on
the executor until it ends. The step starts with SIGINT and SIGQUIT at their defaults, which `env` of
the executor sets.

Admission asks each listed executor for `setsid` and for an `env` that takes `--default-signal`, with
its readings. An executor that lacks one is skipped. When every listed executor does, `admit` refuses
at once with status 69 and starts no step.
Use named local mode for steps that require the workstation checkout or stdin.

### The Go build cache of an executor

One Go build cache on the executor serves every run: a cache of its own for each run would be compiled
anew every time, which costs a step minutes. Where `go` is on the executor, the session asks it for the
cache before the step and removes the oldest entries until the entries take at most 8 GiB. Only files named
as entries go, a hash of 64 hex digits in a folder of two, so other data in the same folder stays. The
programs that `go run` and `go tool` keep there are neither counted nor removed. An entry that was changed
within the last two hours stays as well, and so does one read within the last hour: Go sets the time of an
entry it reads when that is over an hour old. A step that sets `GOCACHE`
itself has its own cache, which admission does not trim. The trim runs only where a step starts, so it
frees nothing on a held executor: what has to shrink there without a step needs a job of the executor's own.

### Room in the work folder

A step writes its checkout, and often its build caches, below `workspaceRoot`. In a pod that folder is
an `emptyDir` with a size limit, and the kubelet evicts the pod once the folder passes it, with every
step on it. `df` does not know this limit: it shows the disk of the node. So, unless the floor is 0, the
probe reads the free space of that disk with `df` and, where a limit is known, what the folder holds.

#### Which number belongs in `workspaceGiB`

The kubelet also evicts a pod that passes its limit for all local storage, `ephemeral-storage`: the work
folder, the writable layer of the containers and their logs together. So `workspaceGiB` is the smaller of
the size limit of the work folder and the pod's `ephemeral-storage` limit less what the pod holds outside
the work folder. Module and package caches in the home folder of the SSH user count there and grow to
several GiB; `du -sxh` of that folder on a busy executor says how much to keep back. With a limit of 40 GiB
for the pod, 34 GiB for the folder and 10 GiB of caches in the home folder, the number is 30.

An executor may publish the number itself, a whole number of GiB in
`/etc/praetor-admit/workspace-gib`. Admission then judges by the smaller of the published and the declared
one, also where the inventory declares none. An empty file, or one of blanks alone, publishes no limit. A
file that holds anything else holds the executor by name.

#### How the folder is read

`du` of a folder with a million files takes several seconds, longer while the executor works. So it does
not run inside the probe. The probe starts it detached, one at a time on an executor and under a bound of
300 seconds, and keeps what it wrote in `.praetor-admit-du` in the work folder. `flock` on
`.praetor-admit-du.flock` beside it keeps a second one away; the lock ends with the `du` that holds it, so a
killed one leaves none:

| Age of the kept reading | What the probe does |
| :--- | :--- |
| under 2 minutes | takes it, starts no `du` |
| 2 to 10 minutes | starts `du`, waits up to 6 seconds, else takes the kept one |
| over 10 minutes, or none | starts `du`, waits up to 6 seconds, else holds the executor until a later probe |

However slow `du` is under its bound, a later probe takes its result, and any number of waiting sessions
cause one `du`. The admission line says how old the reading is.

The room is the limit less the use, or the free space when that is less. Without a limit it is the free
space alone, and the line says `limit undeclared`. For each running step of this user on this workstation,
admission subtracts the part of its expected size that the run folder has yet to reach. A 1 GiB step
whose folder already holds 0.4 GiB reserves 0.6 GiB. A folder at or above its estimate reserves zero.

The estimate defaults to 1 GiB. Set `stepWorkspaceGiB` for an executor or pass `--step-workspace-gib 20`
to override it for one step. Both take whole numbers from 1 to 1,048,576 GiB. The lease records the chosen
size so later admissions use it even if their own settings differ. The estimate does not cap writes.

The same `du` walk supplies the folder total and individual run sizes. A missing or unreadable run folder,
a reading without that folder, or a disk check without a folder limit leaves the full estimate reserved.
An older lease without a recorded size reserves 1 GiB. The line gives the total reserve, the number of
running steps and how many lack a usable reading.

The executor waits while the room is below `--min-workspace-free-gib`, 6 GiB by default. A hold names
its cause, the next step and, where `du` ran, the three largest folders with their size and the time
since their own content changed. Hidden folders are labelled as caches. The hold is one line. Here it is broken to
fit, and its end, with the swap and the processor of the executor, is left out:

```text
10:20:01 admission test: build-executor-0 held: workspace room 5.0 GiB < 6.0 GiB floor
(used 25.0 GiB of 30.0 GiB limit, read 40s ago, 100.0 GiB free on its disk, 0.0 GiB reserved for 0 running step(s), 0 without a reading);
next: if no step runs there, remove what a killed session left or trim the caches;
largest folders: ".cache" (cache) 14.0 GiB, changed 5m0s ago, ".tmp" (cache) 6.0 GiB, changed 10s ago,
"praetor-admit.a1b2c3d4e5" (run folder) 2.0 GiB, changed 13h0m0s ago
```

Admission removes none of these folders and ends no process of an earlier run: a name, an age and a
missing process do not prove that nobody works there.

| Line says | Cause | Next step it names |
| :--- | :--- | :--- |
| `workspace room ... < ... floor` | the folder or the disk is full | wait for running steps; with none, remove leftovers |
| `workspace use unread: du is still reading the folder` | no reading young enough yet | wait |
| `workspace room at most ... < ... floor` | the disk alone is too full, whatever the folder holds; `du` may have had no room to write its reading | wait for running steps; with none, remove leftovers |
| `workspace use unread: du could not start` | the SSH user may not write into the work folder, or the lock file there cannot be used | the cause in the line |
| `workspace use unread: du over its 300s bound` | too much to read at all | wait for running steps; with none, remove leftovers |
| `workspace use unread: ... Permission denied` | a folder `du` may not read, such as one of mode 000 | `chmod u+rwx` or remove it |
| `workspace free space unread: ...` | `df` could not read the folder | check that the folder exists |
| `published workspace limit unread: ...` | the published file holds no number | correct the file |
| `workspace limit ... is not above the ... floor` | no step ever fits | raise `workspaceGiB` or lower the floor |

Admission keeps the leases under the executor's name below
`XDG_RUNTIME_DIR`, or without it below `TMPDIR` (`/tmp` by default). So every launcher of one user that
shares an executor needs the same one of these and one name for that executor in every list: a service or a
cron job without `XDG_RUNTIME_DIR`, or a second list with another name for the machine, counts its steps
apart. A list that names one host and port twice is refused.

Where every executor declares a limit that is not above the floor, admission refuses at once with status
1 and does not wait; a folder is never wholly empty, so a limit equal to the floor leaves too little. An
executor whose lease count fails is skipped by name; where it fails for every executor, admission
refuses. Files that a step removes while `du` reads are no fault. `--min-workspace-free-gib 0` judges
nothing and reads nothing of the folder.

The gate has these limits:

- Growth beyond a step's estimate consumes room until the next reading accounts for it.
- The reserve covers the run folder alone. What a step writes elsewhere in the work folder, such as its temporary
  files and caches, counts only once a reading has it. Where steps write much there, set `stepWorkspaceGiB` to what a
  whole step needs at its peak.
- A step is not judged by its own estimate: it needs the floor to start, and its estimate holds back the later ones.
- A kept reading is up to 10 minutes old: what grew since is not in it.
- Steps of other users and other workstations show in the use only.
- Two waiters can both pass before either publishes its estimate. An empty lease counts as 1 GiB
  until the launcher records the size and folder, before sending the checkout.
- What the pod holds outside the work folder is not read; it is part of the number above.

## Thresholds

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--min-available-gib` | `12` | least `MemAvailable` the host must report |
| `--min-swap-free-gib` | `15` | least `SwapFree` the host must report |
| `--max-load` | 1.25 per CPU | highest one-minute load average, and highest number of threads that run or wait for a CPU |
| `--min-workspace-free-gib` | `6` | least [room in the work folder](#room-in-the-work-folder) of an executor; `0` judges none |
| `--step-workspace-gib` | executor setting or `1` | expected final size of this remote run folder in whole GiB |
| `--landing` | off | the step pushes or lands a change ([pushes go first](#pushes-and-landings-go-first)) |
| `--wait` | `6h` | longest the step is held; after it the step is refused |
| `--poll` | `1m` | time between readings while held |
| `--timeout` | `6h` | longest the step runs once admitted |

A host exactly at a threshold is admitted. A local or remote admission that exhausts
`--wait` returns 75 without starting the step. A list of executors of which none has what a step
starts with returns 69 ([remote executors](#remote-executor-inventory)). A failed local reading refuses the step at once.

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
`internal/admission` and applies `HostCappedPolicy` and `Judge`, retaining the limit on running
threads as well as the memory and swap bounds. A host exactly at the thresholds is admitted. Under pressure,
the hook refuses immediately with the readings and advice to wait and retry; a failed host
reading also refuses. The assignment does not start a scope or wait for headroom itself.

Plain `git push` remains refused under enforcement, and `PRAETOR_ADMIT=x make` or
`PRAETOR_ADMIT=x go test` still requires another admitted form. Use
`praetorctl admit --local --label git-push -- git push ...` for a scoped workstation push. The policy cases are
covered by `TestAdmission_IsolatedPush_*` in `internal/agenthook/admission_test.go`; the Claude
pre-tool payload and exit codes are covered by `TestHookClaudeIsolatedPushAdmission` in
`cmd/standardsctl/hook_test.go`.

### Merged and closed pull request heads

Every judged `git push` (`PRAETOR_ADMIT=<label> git push ...` and `praetorctl admit ... -- git push ...` alike) also checks that the destination branch is not the head of an already merged or closed pull request (`internal/agenthook/admission.go`: `judgePush`, `judgePushHead`).

The hook resolves:

- the repository directory from the invocation's working directory or `git -C <dir>`;
- the remote from the named argument (`--repo` or positional remote, or the remote named by `@{push}` when omitted, else `origin` for `--all`) through `util.ReadOriginRemote`, `util.ReadGitRemote` and `util.ParseGitRemote` (`internal/util/util.go`);
- the destination branch from an explicit refspec destination (`src:dst`, plain branch name, or `HEAD` / `@` resolved to the current branch through `git symbolic-ref --quiet --short HEAD`), from `git rev-parse --symbolic-full-name @{push}` when the refspec is omitted (refusing when Git cannot resolve `@{push}`, such as no upstream, `push.default=nothing`, or a detached `HEAD`), or from `git for-each-ref refs/heads` for `git push --all` / `--branches` (up to `agenthook.MaxPushAllBranches = 32` local branches, refusing above the bound).

`git push --mirror` is refused because it rewrites every branch on the remote; callers push branches one by one instead. Delete pushes (`--delete`, `-d`, `:branch`) and tag pushes (`--tags`, `tag <name>`, `refs/tags/<name>`) are not judged. For branch pushes, the hook checks pull requests in this order under a 15-second context timeout:

1. Query open pull requests for the head branch, starting at `page=1` with a bounded page size of `forge.HeadPullRequestsPerPage = 20`. Filter each page to the pushed repository and branch; any matching `OPEN` pull request admits the push immediately, regardless of the number of closed pull requests on that branch. If no match is found on a full raw page, request the next open page, up to `forge.HeadPullRequestsMaxPages = 5`. A short raw page ends the open results. A full fifth page without a match refuses the push with `open pull request head listing ... exceeded 5 pages of 20 items`; closed pulls are not queried when the open-page bound is reached.
2. Only after the open results end without a matching open pull request, query the first page of closed pull requests, newest-created first. GitHub uses `state=closed&head={owner}:{branch}&sort=created&direction=desc&per_page=20&page=1`. Forgejo uses `state=closed&head={branch}&page=1&limit=20`, with `sort` omitted to select its newest-created-first default. The first terminal page decides; a full page does not trigger a history walk or a pagination-ceiling refusal.
3. Filter each response to the destination head branch and, when present, its repository metadata. Prefer the first `MERGED` match over the first `CLOSED` match on the terminal page. No matching pull request admits the push; network, HTTP status and parsing errors refuse it.

The open queries use the same driver parameters with `state=open`. The drivers are `forge.GitHubDriver.ListPullRequestsByHead` and `forge.GiteaDriver.ListPullRequestsByHead`; the reader interface and `PullRequestHead` shape are shared. Query parameters follow the [GitHub pull request API](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests) and [Gitea pull request API](https://docs.gitea.com/api/1.25/operations/repo-list-pull-requests/). Forgejo v17.0.1's [OpenAPI schema](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/templates/swagger/v1_json.tmpl) confirms `state`, `head`, `page` and `limit`; its [pull listing](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/models/issues/pull_list.go) calls the [default sort implementation](https://codeberg.org/forgejo/forgejo/src/tag/v17.0.1/models/issues/issue_search.go), which orders by creation time descending, then ID descending. Gitea's [default sort](https://github.com/go-gitea/gitea/blob/v1.25.0/models/issues/issue_search.go) uses the same order. These references were checked on 2026-11-04.

When a `MERGED` or `CLOSED` pull request heads the branch and no `OPEN` pull request does, the push is refused naming the pull request number and state and instructing the caller to push to a new branch:

```text
[BLOCKED BY HISS] git push to branch merged-topic on acme/widgets refused: pull request #42 is MERGED; push to a new branch instead (docs/guides/admission.md)
```

When the target repository, remote, branch or forge pull request listing cannot be read, the check fails closed with a named refusal (`git push target resolution failed` or `git push forge pull request check failed`). A branch with no pull request or with an `OPEN` pull request passes (`TestAdmission_GitPushHead_*` in `internal/agenthook/admission_test.go`).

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

The tests in `internal/admission/admission_test.go`, `internal/admission/remote_workspace_test.go` and
`cmd/standardsctl/admit_test.go` cover the cases this guide describes:

- `TestWorkspaceGate`: a full work folder is held although its disk has room.
- `TestRunAdmit_RemoteWorkspaceTwoSteps`: with room for one more step, the second waits while the first
  holds its lease.
- `TestRunAdmit_RemoteStatusSurvivesLostConnection`: a status the script reported stands when the connection
  drops afterwards, red or green, and a step's own 74 or 75 is told apart from a lost machine and a refusal.
- `TestRunAdmit_RemoteForeignEndLine`: the report of another run at the same commit counts for nothing.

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
