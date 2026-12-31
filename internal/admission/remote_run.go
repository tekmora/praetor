// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	snapshotTimeout   = 5 * time.Minute
	remoteOverhead    = snapshotTimeout + 30*time.Second
	remoteCancelGrace = 2 * time.Second
	// maxReadLimit bounds the limit the read of the workspace script waits for, past any step and within what it takes.
	maxReadLimit = 1e9 * time.Second
	// MaxRemoteStepTimeout leaves room for transfer and cleanup in a Go duration.
	MaxRemoteStepTimeout = time.Duration(1<<63-1) - remoteOverhead - time.Second
	maxRemoteArgs        = 256
)

// ErrCheckoutChanged refuses an automatic step whose checkout no longer holds what the bundle holds.
var ErrCheckoutChanged = errors.New("the checkout changed while the step waited for an executor")

// RecordRunFolder binds this invocation's remote lease to the run folder before sending the checkout. A launcher
// holds one remote lease at a time. Refuse an ambiguous owner instead of assigning the estimate to another step.
func (e *Executor) RecordRunFolder(ctx context.Context) error {
	if err := e.validateStepWorkspace(); err != nil {
		return err
	}
	return withRunLeases(ctx, e.Name, e.recordRunLease)
}

// recordRunLease identifies this launcher's lease by its PID prefix within the selected executor.
func (e *Executor) recordRunLease(root *os.Root, locks []string) error {
	prefix := strconv.Itoa(os.Getpid()) + "-"
	var lock string
	for _, name := range locks {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if lock != "" {
			return errors.New("multiple leases for this process")
		}
		lock = name
	}
	if lock == "" {
		return fmt.Errorf("executor %s: no lease for this process", e.Name)
	}
	folder := e.folderName()
	size := uint64(stepWorkspaceBytes / gib)
	if e.StepWorkspaceGiB != nil {
		size = *e.StepWorkspaceGiB
	}
	record := fmt.Sprintf("%d %d %s", time.Now().Unix(), size, folder)
	if err := writeRunLease(root, lock, record); err != nil {
		return err
	}
	e.runFolder = folder
	return nil
}

// writeRunLease writes once to the existing empty inode. Replacing it would drop the link to the held lock.
func writeRunLease(root *os.Root, name, record string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return fmt.Errorf("expected empty step lease %q", name)
	}
	f, err := root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.Join(errors.New("step lease changed during publication"), err, f.Close())
	}
	_, err = f.WriteString(record)
	return errors.Join(err, f.Close())
}

// RunRemote runs a noninteractive step in a disposable executor workspace. The SSH input
// carries the source bundle and stays open as a lease until the command ends. When ctx is
// canceled first, the lease closes before the command ends: the executor sees EOF, stops
// the step and removes its workspace, and SSH gets a short grace to report that cleanup.
func RunRemote(ctx context.Context, executor Executor, step Step, timeout time.Duration, jobs int, memoryMaxBytes uint64) (code int, resultErr error) {
	jobs, memoryMaxBytes, err := validateRemoteRun(executor, step, timeout, jobs, memoryMaxBytes)
	if err != nil {
		return 0, err
	}
	bundle, err := os.CreateTemp("", "praetor-admit-*.bundle")
	if err != nil {
		return 0, fmt.Errorf("executor %s: create temporary bundle: %w", executor.Name, err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, bundle.Close(), os.Remove(bundle.Name()))
	}()
	snapshot, err := bundleSnapshot(ctx, bundle)
	if err == nil {
		snapshot.forge, err = checkoutForge(ctx)
	}
	if err != nil {
		return 0, preparationFailure(executor.Name, step.Automatic, err)
	}
	if step.Automatic {
		// The first answer came before the wait for an executor. This one holds for the bundle itself.
		if now, _, ok := automaticSnapshot(ctx, step.Argv); !ok || !now.sameRevision(snapshot) {
			return 0, ErrCheckoutChanged
		}
	}
	return runRemoteSnapshot(ctx, executor, step, snapshot, bundle, timeout, jobs, memoryMaxBytes)
}

// preparationFailure names a snapshot that could not be made. For a step sent without being asked, a
// checkout that no longer gives one is a changed checkout, so the step runs on the workstation.
func preparationFailure(executor string, automatic bool, err error) error {
	var invalid invalidCheckout
	if automatic && errors.As(err, &invalid) {
		return fmt.Errorf("%w: %w", ErrCheckoutChanged, err)
	}
	return fmt.Errorf("executor %s: prepare Git snapshot: %w", executor, err)
}

// validateRemoteRun validates executor configuration, arguments, limits, and timeout durations prior to execution.
func validateRemoteRun(executor Executor, step Step, timeout time.Duration, jobs int, memoryMaxBytes uint64) (int, uint64, error) {
	if err := executor.validate(); err != nil {
		return 0, 0, fmt.Errorf("executor %s: %w", executor.Name, err)
	}
	if len(step.Argv) == 0 || len(step.Argv) > maxRemoteArgs || timeout <= 0 || timeout > MaxRemoteStepTimeout {
		return 0, 0, fmt.Errorf("executor %s: invalid remote step arguments or timeout", executor.Name)
	}
	if err := step.Limits.Check(); err != nil {
		return 0, 0, err
	}
	if memoryMaxBytes == 0 {
		var err error
		memoryMaxBytes, err = LimitsMemoryMaxBytes(step.Limits)
		if err != nil {
			return 0, 0, err
		}
	}
	return max(1, jobs), memoryMaxBytes, nil
}

type gitSnapshot struct {
	head, tree, objectFormat, prefix string
	size                             int64
	forge                            config.Forge // the kind the origin remote names, "" for none
}

// sameRevision reports whether two readings hold one HEAD and one staged tree.
func (snapshot gitSnapshot) sameRevision(other gitSnapshot) bool {
	return snapshot.head == other.head && snapshot.tree == other.tree
}

// bundleSnapshot creates a Git bundle stream containing HEAD and index objects for remote transmission.
func bundleSnapshot(ctx context.Context, bundle *os.File) (gitSnapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	snapshot, err := readSnapshot(ctx)
	if err != nil {
		return gitSnapshot{}, err
	}
	ctx, err = util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return gitSnapshot{}, err
	}
	args := util.GitProbeArgs("-c", "pack.threads=1", "-c", "pack.windowMemory=64m",
		"bundle", "create", "--quiet", "-", "HEAD", snapshot.tree)
	stderr, err := util.RunCommandStream(ctx, "", "git", nil, bundle, 4096, args...)
	if err != nil {
		return gitSnapshot{}, util.CommandDiagnostic(err, stderr)
	}
	ref, err := util.RunGit(ctx, "", util.GitProbeArgs("bundle", "list-heads", bundle.Name(), "HEAD")...)
	if err != nil {
		return gitSnapshot{}, err
	}
	if ref != snapshot.head+" HEAD" {
		return gitSnapshot{}, invalidCheckout{errors.New("HEAD changed while preparing the bundle")}
	}
	snapshot.size, err = bundle.Seek(0, io.SeekEnd)
	if err != nil {
		return gitSnapshot{}, err
	}
	_, err = bundle.Seek(0, io.SeekStart)
	return snapshot, err
}

// readSnapshot reads Git commit and tree identifiers along with prefix path and object format information.
func readSnapshot(ctx context.Context) (gitSnapshot, error) {
	head, err := util.ResolveGitCommit(ctx, "", "HEAD")
	if err != nil {
		return gitSnapshot{}, err
	}
	if !util.ValidGitObjectID(head) {
		return gitSnapshot{}, invalidCheckout{errors.New("HEAD does not resolve to a commit")}
	}
	tree, err := snapshotTree(ctx)
	if err != nil {
		return gitSnapshot{}, err
	}
	if !util.ValidGitObjectID(tree) || len(head) != len(tree) {
		return gitSnapshot{}, errors.New("invalid index object ID from git")
	}
	format := "sha1"
	if len(head) == 64 {
		format = "sha256"
	}
	out, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--show-prefix")
	if err != nil {
		return gitSnapshot{}, util.CommandDiagnostic(err, out.Stderr)
	}
	return gitSnapshot{head: head, tree: tree, objectFormat: format, prefix: strings.TrimSuffix(string(out.Stdout), "\n")}, nil
}

// runRemoteSnapshot streams the Git bundle and executes the remote workspace command over SSH.
func runRemoteSnapshot(ctx context.Context, executor Executor, step Step, snapshot gitSnapshot, bundle *os.File, timeout time.Duration, jobs int, memoryMaxBytes uint64) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout+remoteOverhead+time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return remoteRunFailure(ctx, executor.Name, &remoteStepStderr{}, err)
	}
	input, lease, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("executor %s: open SSH input: %w", executor.Name, err)
	}
	word := rand.Text() // names this run in its end line
	transfer := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(lease, io.MultiReader(strings.NewReader(word+"\n"), bundle))
		if copyErr != nil {
			copyErr = errors.Join(copyErr, closeLease(lease))
		}
		transfer <- copyErr
	}()
	command := remoteCommand(executor, step, snapshot, timeout, jobs, memoryMaxBytes)
	stepErr := newRemoteStepStderr(step.Stderr, word)
	stdout, stepOut := stepStdout(step.Stdout)
	args, err := executor.sshArgs(ctx, command)
	if err != nil {
		return 0, errors.Join(err, input.Close(), closeLease(lease), <-transfer)
	}
	sshCtx, finishSSH := remoteSSHContext(ctx, lease)
	sshErr := util.RunCommandPassthrough(util.WithCommandContextCancellation(sshCtx), "", "ssh", input, stdout, stepErr, args...)
	sshErr = errors.Join(sshErr, finishSSH())
	closeErr := errors.Join(input.Close(), closeLease(lease))
	copyErr := <-transfer
	if sshErr == nil && !stepErr.stepFinished {
		return 0, errors.Join(copyErr, closeErr)
	}
	code, err := remoteRunFailure(ctx, executor.Name, stepErr, sshErr)
	unlisted := noteUnlisted(step, executor.Name, code == 0 && err == nil && sessionCut(sshErr, stepOut, &stepErr.out))
	return code, errors.Join(err, outputFailure(executor.Name, err, stepOut, &stepErr.out), closeErr, unlisted)
}

// remoteSSHContext keeps SSH open briefly after the step context ends so the remote watcher
// can see EOF on the lease, stop the step, and finish workspace cleanup.
func remoteSSHContext(ctx context.Context, lease *os.File) (context.Context, func() error) {
	deadline, _ := ctx.Deadline() // runRemoteSnapshot always supplies a deadline.
	sshCtx, cancelSSH := context.WithDeadline(context.WithoutCancel(ctx), deadline.Add(remoteCancelGrace))
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		err := closeLease(lease)
		timer := time.NewTimer(remoteCancelGrace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancelSSH()
		case <-sshCtx.Done():
		}
		closed <- err
	})
	return sshCtx, func() error {
		stopped := stop()
		cancelSSH()
		if stopped {
			return ctx.Err()
		}
		return errors.Join(ctx.Err(), <-closed)
	}
}

// closeLease closes an open lease file descriptor, ignoring already-closed errors.
func closeLease(lease *os.File) error {
	if err := lease.Close(); !errors.Is(err, os.ErrClosed) {
		return err
	}
	return nil
}

// remoteCommand formats the POSIX shell invocation for setting up and running the remote workspace step.
func remoteCommand(executor Executor, step Step, snapshot gitSnapshot, timeout time.Duration, jobs int, memoryMaxBytes uint64) string {
	args := []string{"timeout", "--kill-after=15s", timeoutSeconds(timeout + remoteOverhead), "sh", "-c", remoteWorkspaceScript,
		executor.folderName(), executor.Name, executor.WorkspaceRoot, strconv.FormatInt(snapshot.size, 10), snapshot.objectFormat,
		snapshot.head, snapshot.tree, snapshot.prefix, strconv.FormatUint(memoryMaxBytes, 10),
		strconv.Itoa(jobs), writesWord(step.Automatic), limitSeconds(timeout)}
	args = append(args, forgeWords(snapshot.forge, remoteStepWords(step))...)
	for i, arg := range args { // every word: one left unquoted is read by the shell of the executor
		args[i] = util.QuotePOSIXShellArg(arg)
	}
	return strings.Join(args, " ")
}

// folderName also gives direct RunRemote callers without a recorded lease a private run folder.
func (e Executor) folderName() string {
	if e.runFolder != "" {
		return e.runFolder
	}
	return "praetor-admit." + rand.Text()
}

// remoteStepWords is the command the workspace script starts, in a session of its own.
func remoteStepWords(step Step) []string {
	if !step.Landing {
		return executorStep(step.Argv)
	}
	// A shell sets the variable: env would take a program whose path holds "=" for another assignment.
	return append([]string{"sh", "-c", "export " + LandingEnv + `=1; exec "$@"`, "praetor-admit"}, executorStep(step.Argv)...)
}

// limitSeconds is the limit of a step as the workspace script waits for it: at least a millisecond, since read takes 0 for no wait.
func limitSeconds(d time.Duration) string {
	return strconv.FormatFloat(min(max(d, time.Millisecond), maxReadLimit).Seconds(), 'f', 3, 64)
}

// writesWord tells the workspace script what a step that writes into the checkout means: a step sent
// without being asked fails, one sent with --remote is told.
func writesWord(automatic bool) string {
	if automatic {
		return "refuse"
	}
	return "report"
}

// timeoutSeconds formats a time.Duration as a fractional seconds string suitable for the timeout command.
func timeoutSeconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', 9, 64) + "s"
}

// goCacheCapKiB is what the Go build cache of an executor may hold before a step trims it: 8 GiB, in the KiB find counts.
const goCacheCapKiB = "8388608"

// One SSH session owns the directory. The pod cgroup is the memory barrier; the step does not
// run in a systemd user scope on the executor.
const remoteWorkspaceScript = `
set -eu
umask 077
execname=$1 root=$2 size=$3 format=$4 head=$5 tree=$6 prefix=$7 want=$8 jobs=$9
shift 9
writes=$1 limit=$2
shift 2
# The first line of the input is the word of this run for its end line, ahead of the bundle. Read here, it is in no
# argument and no variable the step gets, so nothing the step prints, a run it starts at the same commit too, passes for
# that line. A step that reads the memory of this shell still can.
IFS= read -r word
bundle_fail() {
    head -c "$size" >/dev/null 2>&1 || :
}
cgroup=${PRAETOR_ADMIT_CGROUP_DIR:-/sys/fs/cgroup}
have=$(cat "$cgroup/memory.max" 2>/dev/null || echo __MISSING__)
case "$have" in
    max)
        bundle_fail
        echo "executor $execname: pod memory.max max is not the step MemoryMax $want" >&2
        exit 1
        ;;
    ''|*[!0-9]*)
        bundle_fail
        echo "executor $execname: pod memory.max unreadable is not the step MemoryMax $want" >&2
        exit 1
        ;;
esac
if [ "$have" != "$want" ]; then
    bundle_fail
    echo "executor $execname: pod memory.max $have is not the step MemoryMax $want" >&2
    exit 1
fi
# The launcher chose this random basename before publishing the run. Never clean up an existing folder.
run=$root/$0
mkdir -- "$run"
watcher= runner= born= starting= stopping= ran= forced= grace=0
# Reads the stat of process $1 into $fields, the words behind its name: state, parent, group, session and, as the 20th, the start.
# A name can hold line ends and ")", so the last line counts and what follows its last ")". Fails when the process is gone.
stat_of() {
    fields=
    { while IFS= read -r line; do fields=${line##*) }; done <"/proc/$1/stat"; } 2>/dev/null
    [ -n "$fields" ]
}
# When process $1 started, into $born: with its number that names one process, since a number is used again once its process ended.
born_of() {
    born=
    if stat_of "$1"; then
        set -- $fields
        born=${20}
    fi
}
# Whether process $1 is listed, as the one it is now.
listed() {
    case $known in *" $1:"*) ;; *) return 1 ;; esac
    stat_of "$1" || return 1
    set -- "$1" $fields
    case $known in *" $1:${21} "*) ;; *) return 1 ;; esac
}
# Lists what runs of the step into $running, in one pass over /proc: the runner, every process of its session, and every process
# below one listed before, each known by number and start. setsid gives the step that session. A timeout among its words changes
# the process group only, and a parent that ends changes neither; a process that opened a session of its own is found below its
# parent, in this pass or a later one. Fails when nothing is listed.
step_running() {
    running= session=$runner
    if stat_of "$runner"; then
        set -- $fields
        if [ "${20}" != "$born" ]; then session=; fi # the number is another process now, and so would be its session
    fi
    for stat in /proc/[0-9]*/stat; do
        pid=${stat%/stat} pid=${pid#/proc/}
        stat_of "$pid" || continue
        set -- $fields
        case $1 in [ZX]*) continue ;; esac
        case $known in
            *" $pid:${20} "*) ;;
            *)
                if [ "$4" != "$session" ]; then
                    listed "$2" || continue
                fi
                known="$known$pid:${20} "
                ;;
        esac
        running="$running $pid"
    done
    [ -n "$running" ]
}
# Ends the step with every process of it: TERM first, then KILL for what still runs $grace seconds later. A process born while a
# listing reads /proc is not in it, and its parent can be gone before the listing reads it. So nothing runs only when the next
# listing says so too.
end_step() {
    known=" $runner:$born "
    if step_running; then kill -TERM $running 2>/dev/null || :; fi
    if [ "$grace" -gt 0 ]; then
        last=$(($(date +%s) + grace))
        while { step_running || step_running; } && [ "$(date +%s)" -le "$last" ]; do
            sleep 0.2
        done
    fi
    # A stopped process starts no other. So what runs is stopped and listed again until two listings in a row find nothing new,
    # at most 64 times, and then killed.
    stopped= same=0 rounds=0
    while [ "$same" -lt 2 ] && [ "$rounds" -lt 64 ]; do
        rounds=$((rounds + 1))
        step_running || :
        if [ "$running" = "$stopped" ]; then
            same=$((same + 1))
        else
            same=0 stopped=$running
            if [ -n "$running" ]; then kill -STOP $running 2>/dev/null || :; fi
        fi
    done
    if [ -n "$running" ]; then
        forced=yes
        kill -KILL $running 2>/dev/null || :
    fi
}
# The one way out for the limit, a cancel, a lost connection and the end of the step.
cleanup() {
    trap '' HUP INT TERM ALRM
    trap - EXIT
    rc=$1
    # Kill the step before waiting for any child. The watcher signals and exits, and Bash can then lose its status:
    # waiting for it returns only once the step ended.
    if [ -n "$runner" ]; then
        end_step
        # As timeout reports a step at its limit: 124, and 137 once KILL was needed.
        if [ "$grace" -gt 0 ] && [ -n "$forced" ]; then rc=137; fi
    fi
    if [ -n "$watcher" ]; then
        kill -KILL "$watcher" 2>/dev/null || :
        wait "$watcher" 2>/dev/null || :
    fi
    if [ -n "$runner" ]; then
        wait "$runner" 2>/dev/null || :
    fi
    # A step can leave folders nobody may write into, as the Go module cache does. Then the owner of each folder gets the
    # rights back and the run folder is removed once more. find follows no link, and no file changes.
    if ! rm -rf -- "$run" 2>/dev/null; then
        find "$run" -type d ! -perm -u+rwx -exec chmod u+rwx {} \; 2>/dev/null || :
        if ! rm -rf -- "$run"; then
            if [ "$rc" -eq 0 ]; then rc=1; fi
        fi
    fi
    exit "$rc"
}
stop() {
    # Defer cleanup until the shell records the PID of the child it is starting.
    if [ -n "$starting" ]; then
        stopping=$1
    else
        cleanup "$1"
    fi
}
trap 'cleanup "$?"' EXIT
trap 'stop 129' HUP
trap 'stop 130' INT
trap 'stop 143' TERM
# The limit of the step: five seconds between TERM and KILL, where a cancel and a lost connection give none.
trap '[ -n "$ran" ] || { grace=5; stop 124; }' ALRM
# A handler, not an ignore: a write to a closed stderr then fails instead of ending this shell, so the EXIT trap still
# removes the workspace, and every command, the step too, gets SIGPIPE at its default.
trap ':' PIPE
cd -- "$run"
physical=$(pwd -P)
git init -q --template= --object-format="$format"
git config ` + config.RemoteWorkspaceKey + ` true
head -c "$size" | git bundle unbundle - >/dev/null
git update-ref --no-deref HEAD "$head"
# This folder, the root of the checkout, stays private. What comes into it and the step get the usual mask.
umask 022
git read-tree --reset -u "$tree"
cd -- "./$prefix"
case $(pwd -P)/ in
    "$physical/"*) ;;
    *) echo 'working directory escapes the remote workspace' >&2; exit 1 ;;
esac
# Nothing written here goes back. The checkout is listed before the step and after it, and only the difference
# counts, so a file Git converted on its way here is no write. A listing is a tree of the files as they are,
# unconverted, made in a repository of its own, which no flag, setting or exclude of the clone reaches. Files
# that a .gitignore of the checkout names are caches and build output.
check="$physical/.git/praetor-admit-check"
as_is() {
    git --git-dir="$check" --work-tree="$physical" -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.autocrlf=false \
        -c core.fileMode=true -c core.symlinks=true -c core.excludesFile=/dev/null "$@"
}
listing() {
    as_is read-tree "$tree" && as_is -C "$physical" add --all >/dev/null 2>&1 && as_is write-tree
}
git init -q --bare --template= --object-format="$format" "$check"
mkdir -p "$check/info" "$check/objects/info"
printf '%s\n' "$physical/.git/objects" >"$check/objects/info/alternates"
echo '* -text !eol -ident -filter !working-tree-encoding' >"$check/info/attributes"
# One Go build cache serves every run, since a cold one costs each step minutes. Before the step its oldest entries go until
# it holds at most the cap. The cache itself may be a link, which -H follows. Only files named as entries go, a hash of 64 hex digits in
# a folder of two, and none that was read within the last hour: Go sets the time of an entry it reads when that is over an hour old, so two hours leave room for it.
trim_go_cache() {
    [ "$1" -gt 0 ] || return 0
    cache=$(cd / && GOTOOLCHAIN=local go env GOCACHE 2>/dev/null) || return 0
    case $cache in /*) ;; *) return 0 ;; esac
    find -H "$cache" -mindepth 2 -maxdepth 2 -type f -regextype posix-extended -regex '.*/[0-9a-f]{2}/[0-9a-f]{64}-[ad]' -printf '%T@ %k %p\n' 2>/dev/null | sort -n |
        awk -v cap="$1" -v old="$(($(date +%s) - 7200))" '
            { at[NR] = $1; size[NR] = $2; held += $2; sub(/^[^ ]+ [^ ]+ /, ""); path[NR] = $0 }
            END { for (i = 1; i <= NR && held > cap && at[i] < old; i++) { held -= size[i]; print path[i] } }' |
        tr '\n' '\0' | xargs -0 -r rm -f --
}
trim_go_cache "${PRAETOR_ADMIT_GOCACHE_KIB:-` + goCacheCapKiB + `}" || echo "executor $execname: the Go build cache could not be trimmed" >&2
before=$(listing </dev/null) || before=
exec 3<&0
parent=$$
export MAKEFLAGS=-j"$jobs" GOMAXPROCS="$jobs"
# The idle lease becomes readable on EOF, also when that came before the watcher runs.
bash -c 'if read -t 0; then exit 143; fi' <&3 || cleanup "$?"
starting=yes
# A shell starts a background command with SIGINT and SIGQUIT ignored, which the step would keep, so env sets both back. The sh
# behind it takes the words: env would read a program whose path holds "=" as an assignment.
setsid env --default-signal=INT,QUIT sh -c 'exec "$@"' praetor-admit-step "$@" </dev/null 3<&- &
runner=$!
born_of "$runner"
# The watcher reports the end of the lease, or the limit, which counts from here.
bash -c 'rc=0; IFS= read -r -t "$1" unused || rc=$?; if [ "$rc" -gt 128 ]; then kill -ALRM "$2"; else kill -TERM "$2"; fi' \
    praetor-admit-watch "$limit" "$parent" <&3 &
watcher=$!
starting=
if [ -n "$stopping" ]; then cleanup "$stopping"; fi
rc=0
wait "$runner" || rc=$?
ran=yes
runner=
# The status leaves as soon as the step ended: the listing takes time, and a connection that drops then must not lose it.
# A green step can still turn red below. One that may be refused for what it wrote waits for the listing before it is
# told. One whose folder cannot be removed ends this script with another status, which admission takes over a green line.
tell_status() { printf 'praetor-admit-step-complete %s %s\n' "$word" "$rc" >&2 || :; }
late=
if [ "$rc" -eq 0 ] && [ "$writes" = refuse ]; then late=yes; else tell_status; fi
changed=unreadable
if [ -n "$before" ] && after=$(listing); then
    changed=$(as_is diff-tree -r --name-only --no-renames "$before" "$after") || changed=unreadable
fi
if [ -n "$changed" ]; then
    echo "executor $execname: the step wrote into the checkout ($(printf '%s\n' "$changed" | grep -c '') files), and nothing written here comes back; run it with --local" >&2 || :
    if [ "$writes" = refuse ] && [ "$rc" -eq 0 ]; then rc=1; fi
fi
if [ -n "$late" ]; then tell_status; fi
exit "$rc"
`
