# Boxed mutant runner

`praetorctl mutant run` executes exact-string mutation cases in per-case scratch copies
inside Praetor's Linux `mutant` sandbox lane (`internal/mutantrun/`,
`internal/sandbox/spec.go`, `internal/sandbox/network.go`, `cmd/standardsctl/mutant.go`).
The repository under `--repo` is read-only input: mutations are planted only inside fresh
temporary directories, and every test command runs inside `bwrap` with its own PID
namespace, isolated networking and a read-only view of the host root.

## Why mutation runs require a box

Hand-rolled mutation scripts running directly on a workstation share the caller's PID
namespace, writable filesystem and runtime sockets. A single planted mutation can damage
the host before the test suite turns red:

- **Process-group signals.** Mutating a child-process cleanup or signal-target guard can
  pass process group `0`, `1` or `-1` to `kill(2)`, terminating the user's desktop session
  and every concurrent terminal or coding agent on the host. Inside an unshared PID
  namespace (`--unshare-all` with `--die-with-parent`), PID `1` is the sandbox init and no
  host process is visible or reachable.
- **Filesystem and worktree corruption.** Mutating a path-confinement or cleanup branch can
  delete files outside the test fixture, and mutating files in place inside a live checkout
  can leave mutated bytes staged in the Git index if a hook or formatter runs concurrently.
  `praetorctl mutant run` never edits `--repo`; each control and mutant case receives its
  own fresh scratch directory, mounted as the sole persistent writable bind at its own host
  path.
- **Host sockets under `/run`, `/tmp` and `/var/tmp`.** A read-only bind of `/` prevents
  filesystem writes, but Unix domain sockets under `/run` (such as the systemd user bus at
  `/run/user/<uid>/bus`, `/run/docker.sock`, `/run/user/<uid>/podman/podman.sock`, and
  `/var/run` which symlinks to `../run`) remain connectable via `connect(2)` through a
  read-only mount. The `mutant` lane (`Spec.HostReadOnly` in `internal/sandbox/spec.go`)
  therefore mounts fresh bounded `tmpfs` filesystems over `/tmp`, `/var/tmp` and `/run`,
  alongside private `/proc` and `/dev`, so host sockets and temporary files are absent
  inside the box while compilers still have writable ephemeral scratch space.
- **Clean environment.** After `--clearenv`, the `mutant` lane passes only `PATH`, `HOME`
  and `LANG` from the host environment and sets `GOCACHE=/tmp/go-cache` and `GOTMPDIR=/tmp`,
  since a build folder below `$HOME` is read-only in the box
  (`LaneProfile("mutant", nil)` in `internal/sandbox/network.go`). Session identifiers,
  forge tokens and SSH or GPG agent variables never enter the sandbox.

## Run a mutation specification

<!-- praetor:docs-references:off mutants.json and internal/calc/* are illustrative adopter inputs -->

Create a JSON specification file (`mutants.json`) naming the relative repository paths to
copy, the per-command timeout in seconds, and the cases to evaluate:

```json
{
  "copy": [
    "go.mod",
    "internal/calc"
  ],
  "timeout_seconds": 60,
  "cases": [
    {
      "name": "add-to-sub",
      "file": "internal/calc/calc.go",
      "old": "return a + b",
      "new": "return a - b",
      "command": ["go", "test", "./internal/calc"]
    },
    {
      "name": "zero-guard",
      "file": "internal/calc/calc.go",
      "old": "if b == 0 {",
      "new": "if false {",
      "command": ["go", "test", "./internal/calc"]
    }
  ]
}
```

Run the specification against the repository root:

```sh
praetorctl mutant run --spec mutants.json --repo .
```

<!-- praetor:docs-references:on -->

Pass `--json` (`praetorctl mutant run --spec FILE --repo DIR --json`) to emit the structured
report (`mutantrun.Report` in `internal/mutantrun/report.go`) on standard output.

## Specification rules and execution stages

`mutantrun.LoadSpec` and `mutantrun.DecodeSpec` (`internal/mutantrun/spec.go`) decode the
specification through `internal/strictjson`:

- **Strict schema.** Unknown fields, duplicate keys (case-folded), `null` values, trailing
  bytes and files larger than `mutantrun.MaxSpecBytes` (1 MiB) are refused before any
  process starts.
- **Bounds.** `timeout_seconds` must lie in `1..600` (`MinTimeoutSeconds`..`MaxTimeoutSeconds`).
  `cases` must contain `1..64` entries (`MaxCases`) with unique single-component `name`
  values. `copy` must contain `1..256` unique relative paths (`MaxCopyPaths`), and each
  case `command` is an argv list of `1..256` words (`MaxCommandWords`) executed without a
  shell.
- **Devices.** `devices` is optional and names up to 16 device nodes of the host that the commands
  need, such as `["/dev/kvm"]`. Without it the box has only its private `/dev` with `null`, `zero`,
  `random` and the like. Each name is a clean path below `/dev` of a character device that exists.
  A link, a folder, a block device and a node the box has of its own are refused, and the whole
  `/dev` cannot be named. A command can do with a named device what your user can, which a mutated
  one may do too: some character devices, such as `/dev/nvme0`, give access to a disk. Every control
  and case gets the named ones. The report names each, and so does the error of a control run.
- **The parent of a command.** In the box a command is the child of the shell that starts it. A command
  that signals its parent (`kill "$PPID"`, `os.kill(os.getppid(), ...)`) ends that shell, and the whole
  box with it, unless the signal is one the shell ignores. The reason of the case or the error of the
  control run then says that the shell ended before the command. Let such a test start a parent of its
  own. The memory limit of the box can end the shell too, and the reason holds the same sentence then.
- **Path confinement.** Every `copy` entry and case `file` must be relative and resolve
  inside `--repo` (`mutantrun.ValidateRepoPaths` in `internal/mutantrun/copy.go`, using
  `util.ConfinePath`). Symbolic links inside copied directories that use absolute targets
  or resolve outside `--repo`, and non-regular mutation target files, are refused upfront.
  Private scratch directories (`util.IsScratchDir`) are skipped during directory copies.

Once validation succeeds, `mutantrun.Runner.Run` (`internal/mutantrun/runner.go`) executes
three stages strictly through `sandbox.Runner`:

1. **Start probe (`internal/mutantrun/probe.go`).** Before the first control or mutant
   command runs, a probe executes inside the `mutant` box and checks three invariants: at
   most 10 visible numeric PID entries in `/proc`, a `/proc/self/ns/pid` target distinct
   from the host process's PID namespace, and refusal of write checks outside the scratch
   workspace. If the host is not Linux, `bwrap`, `systemd-run`, `prlimit` or the systemd
   user manager is unavailable, or any probe assertion fails, execution stops with exit
   code `97` (`mutantrun.ErrNoBox`) and zero cases run. The runner creates a fresh probe
   directory below `$HOME`; the probe writes neither that directory nor the workspace and
   never falls back to `/`.
2. **Unchanged control runs.** Each distinct `command` across `cases` runs once in its own
   unmodified scratch copy. Every control run must exit `0` within `timeout_seconds`; any
   non-zero exit or timeout stops the run immediately with exit code `1` before evaluating
   mutants.
3. **Per-case mutation runs.** Each case gets a fresh scratch directory. If `old` is empty,
   equals `new`, or does not occur exactly once in `file`, the case is recorded as
   `invalid` without starting a command. Otherwise the single occurrence of `old` is
   replaced with `new` via `util.WriteFileConfined` and `command` runs inside the box under
   a `context.Context` deadline of `timeout_seconds`: a non-zero exit is `killed`, exit `0`
   is `survived`, and exceeding the deadline is `timeout` (never `killed`); the next case still
   runs. Every control and case command starts behind a line of `internal/mutantrun/startproof.go`
   in which `/bin/sh` writes a fresh random token to standard error and then starts the command, so
   the token stands in front of all the command prints. Behind the command it writes a second line with
   the token, which is missing when the shell ended first. The runner takes both lines out of the
   output. The command leads a session and a process group of its own (`setsid`, of
   util-linux or BusyBox), so a test may signal its own group. Where the box has no `setsid`, it did not start. The time of a case includes the start of its box. Without the token the box did not start, which is never `killed` or `survived`: before the
   first case the run ends with `97`, later it returns `1` and records `box_failure` for the
   affected and unrun cases. Exit `137`, `143`, `152` or `153`, and a box that a signal ended, are
   `limit` (never `killed`). The words a command prints never decide the status, so a command that
   catches a limit itself and exits `1` counts as `killed`. Stdout and stderr are each retained as
   a 64 KiB tail. Each scratch copy has a 512 MiB total byte cap and two minutes of its own.

A copied file keeps the bits of its source for reading, writing and running, with reading and
writing for its owner; a set-user-ID bit is not kept, and folders are `0700`. A folder that a
command leaves without the right to write is removed all the same. A report line shows at most 400
bytes of the output, its end above all. Open files of the caller do not reach a command: the runner marks every
descriptor above 2 to be closed when it starts one. The limits of the `mutant` lane apply to each
command (4 GiB memory and address space, 128 tasks, a 1 GiB `/tmp`; see
[the sandbox profile](adoption-verification.md)), so a test under the race detector can need more
address space than it gets.

The mutant lane reads `/proc/net/unix` at launch with a 1 MiB bound. Every existing absolute
socket path outside `/tmp`, `/var/tmp`, `/run` and the case workspace is resolved and masked by
`--ro-bind /dev/null PATH`; more than 256 masks refuses the box. One below a folder that the user
cannot enter needs no mask, since the box runs as the same user. These are outside this
inventory: a socket created after launch, one renamed after its program opened it, one of another
network namespace, one opened by a relative name, whose folder the list does not say, and one
opened by a name below `/proc`. The check of writes outside the workspace uses a folder below `$HOME`; where that lies below `/tmp`, `/var/tmp` or `/run` it shows
nothing, since the box has fresh ones of its own.

## Output and exit codes

Text mode writes one line per named device (`device /dev/kvm`), one line per case and one summary
line with all seven counts (`internal/mutantrun/report.go`):

```text
killed add-to-sub internal/calc/calc.go rc=1: command exited 1
killed zero-guard internal/calc/calc.go rc=1: command exited 1
summary: total=2 killed=2 survived=0 timeout=0 invalid=0 limit=0 box_failure=0
```

| Exit code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `mutantrun.ExitOK` | Every case ran inside the verified box and was `killed`. |
| `1` | `mutantrun.ExitFailed` | At least one case `survived`, hit `timeout`, was `invalid` or `limit`, had a `box_failure`, or an unchanged control command did not exit `0`. |
| `97` | `mutantrun.ExitNoBox` | Sandbox unavailable, start probe failed, or a control command or the first case found no box to start in. |
| `128` + signal | none | A signal such as `SIGTERM` ended the run (`143`), so there is no result. |

## Pre-tool hook guard against unboxed private runners

`praetorctl hook <client> pre-tool` enforces boxed mutation testing in
`internal/agenthook/mutrun.go` (see [Agent hooks](agent-hooks.md#unboxed-mutant-runners)).
When the hook process runs in the host's initial Linux PID namespace (`PID_NS_INIT_INO` in
`<linux/nsfs.h>`), it refuses a command that calls a file whose base name starts with `mutrun`, and
names `praetorctl mutant run --spec FILE --repo DIR`. It is a reminder for a habit, not a barrier, so
it knows these calls alone:

- the script or `-m` module of `python`, `python3` or `python3.N`, behind no other option than a
  group of `-B -E -I -O -S -s -u -v`;
- the script of `sh`, `bash`, `dash`, `zsh` or `ksh`, behind no other option than a group of
  `-e -u -x`;
- the word behind `uv run`;
- each of them behind the wrappers that the [admission check](agent-hooks.md) follows, such as `env`,
  `timeout`, `nice`, `nohup`, `systemd-run` and `praetorctl admit --`.

Everything else passes, so reading, searching, editing, checking and committing such a file does too.
So do other ways to start it: a text behind `sh -c`, `source`, a redirected input, `find -exec`, `node`,
`go run`, `bwrap`, an option with a value in front of the script, the file called by its own
path as in `./mutrun.py`, and a
file with another name such as `judge-mutants.sh` (`TestMutrunFormsOutsideTheReminder`). On another system
than Linux the hook says nothing, since `praetorctl mutant run` has no box there.

Tests: `internal/sandbox/mutant_test.go`, `internal/sandbox/mutant_integration_linux_test.go`,
`internal/mutantrun/spec_test.go`, `internal/mutantrun/runner_test.go`,
`internal/mutantrun/startproof_test.go`, `internal/mutantrun/descriptors_linux_test.go`,
`internal/mutantrun/integration_test.go`, `internal/agenthook/mutrun_test.go` and
`cmd/standardsctl/mutant_test.go`.
