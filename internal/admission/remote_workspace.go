// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// workspaceFloorBytes is the least room a work folder needs by default: two Go test runs.
	workspaceFloorBytes = 6 * gib
	// Measured run folders held 0.13 to 0.48 GiB. Allow twice the largest, rounded up to a whole GiB.
	stepWorkspaceBytes = gib
	// usageMaxAge is the oldest reading of a work folder that admission still judges by.
	usageMaxAge = 10 * time.Minute
	// usageScanLimit bounds the du that reads a work folder. It runs on the executor beside the probe, so it may take far
	// longer than a probe.
	usageScanLimit = "300s"
	// publishedLimitFile holds, where an executor publishes it, the limit of its work folder in whole GiB.
	publishedLimitFile = "/etc/praetor-admit/workspace-gib"
)

var (
	// errScanBound marks a du that did not end inside its bound.
	errScanBound = errors.New("over its " + usageScanLimit + " bound")
	// errStillReading marks a work folder without a reading that admission can judge by, while du reads it.
	errStillReading = errors.New("du is still reading the folder")
	// errNotStarted marks a work folder whose reading cannot begin.
	errNotStarted = errors.New("du could not start")
)

// usageRefreshScript reads what the folders below "$1" hold, for the probe that started it and every later one. It writes
// the result beside them: the time it began, rc=STATUS of du, the first complaint that is not a file that vanished while
// du read, and then, each ended by NUL, "BYTES CHANGED PATH" for the whole folder and for its three largest folders.
// Compact "run BYTES NAME" records from the same walk cover smaller runs too. Older readers skip the nonnumeric tag.
// The count and name bounds keep the extra records below 26 KiB even for long workspace roots.
// The probe that starts it opened the lock file as descriptor 9 and holds its lock, which this script and its du inherit:
// the lock ends with the last of them, however they end, so none is left behind. Only its holder touches the work folder.
var usageRefreshScript = `export LC_ALL=C
state=$1/.praetor-admit-du work=$1/.praetor-admit-du.work tab=$(printf '\t')
trap 'rm -rf -- "$work"' EXIT
rm -rf -- "$work"
mkdir -- "$work" || exit
start=$(date +%s) rc=0
timeout --kill-after=1s ` + usageScanLimit + ` du -0 -xD -B1 --max-depth=1 -- "$1" >"$work/raw" 2>"$work/err" || rc=$?
complaint=$(grep -v ': No such file or directory$' "$work/err" | head -n 1 | cut -c 1-300)
{
    printf '%s\n' "$start" "rc=$rc" "$complaint"
    grep -z -v -F -- "$tab$work" "$work/raw" | sort -z -rn | head -z -n 4 |
        xargs -0 -r -n 1 sh -c 'b=${1%%"$0"*} p=${1#*"$0"}; printf "%s %s %s\000" "$b" "$(stat -c %Y -- "$p" 2>/dev/null)" "$p"' "$tab" || exit
    grep -zF -- "$tab$1/praetor-admit." "$work/raw" |
        sed -zEn 's|^([0-9]+)\t[^\t]*/(praetor-admit\.[A-Za-z0-9]{10,64})$|run \1 \2|p' |
        head -z -n ` + strconv.Itoa(maxExecutorLeaseFiles) + `
} >"$work/state" && mv -fT -- "$work/state" "$state"
`

// workspaceProbeScript reads the work folder "$1", each reading as one probe section. With "$2" set: the free space below
// it, as what df printed and then rc=STATUS, and the limit the executor publishes, where it does. With "$3" set, or with
// a published limit: the time on the executor and the last reading of usageRefreshScript, which is "$4". A reading older
// than two minutes starts that script detached, one at a time under a lock file that stays, and the probe waits up to six
// seconds for it. Where the script cannot start, the cause stands in place of a reading. The shell only passes entry names
// on: it never reads or computes with one. The text stays free of single quotes.
const workspaceProbeScript = `export LC_ALL=C; ` +
	`if [ -n "$2" ]; then { df -B1 --output=avail -- "$1"; echo "rc=$?"; } 2>&1; fi; echo ` + cgroupSectionEnd +
	`published=${PRAETOR_ADMIT_LIMIT_FILE:-` + publishedLimitFile + `}; ` +
	`if [ -n "$2" ] && [ -e "$published" ]; then cat -- "$published" 2>&1; set -- "$1" "$2" y "$4"; fi; echo ` + cgroupSectionEnd +
	`if [ -n "$2" ] && [ -n "$3" ]; then state=$1/.praetor-admit-du lock=$1/.praetor-admit-du.flock at=0; ` +
	`if [ -f "$state" ]; then { read -r at <"$state"; } 2>/dev/null; case $at in ""|*[!0-9]*) at=0 ;; esac; fi; ` +
	`if [ $(($(date +%s) - at)) -ge 120 ]; then ` +
	`why=; if [ ! -w "$1" ]; then why="the folder is not writable"; else why=$({ { if flock -n -E 75 9; then ` +
	`setsid sh -c "$4" praetor-du "$1" </dev/null >/dev/null 2>&1 & elif [ $? -ne 75 ]; then echo "flock failed"; fi; } 9>>"$lock"; } 2>&1); fi; ` +
	`if [ -n "$why" ]; then state=; date +%s; date +%s; printf "%s\n" "rc=start" "$(printf "%s" "$why" | tr "\n" " ")"; ` +
	`else flock -w 6 "$lock" true 2>/dev/null; fi; fi; ` +
	`if [ -n "$state" ]; then date +%s; if [ -f "$state" ]; then cat -- "$state"; fi; fi; fi; echo ` + cgroupSectionEnd

// probeWords are the arguments of workspaceProbeScript. A floor of 0 reads nothing of the folder, and du runs only where
// a limit is declared or published.
func probeWords(e Executor, floor uint64) string {
	words := []string{e.WorkspaceRoot, "", "", usageRefreshScript}
	if floor > 0 {
		words[1] = "y"
		if e.WorkspaceGiB > 0 {
			words[2] = "y"
		}
	}
	for i := range words {
		words[i] = util.QuotePOSIXShellArg(words[i])
	}
	return strings.Join(words, " ")
}

// workspaceReading is what one probe and the local leases say about the work folder of an executor.
type workspaceReading struct {
	free, used       uint64 // free on the disk below the folder, and held by the folder
	freeErr, usedErr error
	published        uint64 // the limit the executor publishes, in GiB, 0 when it publishes none
	publishedErr     error
	running          int    // steps of this workstation user that hold a lease on the executor
	reserved         uint64 // bytes those steps may still write
	unmeasured       int    // steps charged in full for lack of a usable reading
	runs             map[string]uint64
	age              time.Duration // of the reading of used and folders
	folders          []folderUse   // the largest folders in the work folder, largest first
}

// folderUse is one folder in a work folder.
type folderUse struct {
	name  string
	bytes uint64
	age   time.Duration // since its own content last changed
}

// kind says what a folder of this name is: a hidden one holds caches, and a run folder the checkout of one step.
func (f folderUse) kind() string {
	switch {
	case strings.HasPrefix(f.name, "."):
		return "cache"
	case strings.HasPrefix(f.name, "praetor-admit."):
		return "run folder"
	}
	return "folder"
}

// readWorkspace reads the three work folder sections of a probe of the folder root.
func readWorkspace(root string, df, published, usage []byte) workspaceReading {
	var reading workspaceReading
	reading.free, reading.freeErr = probedBytes("df", df)
	reading.published, reading.publishedErr = publishedLimit(published)
	reading.used, reading.usedErr = reading.readUsage(root, usage)
	return reading
}

// publishedLimit reads the limit an executor publishes: nothing, or a whole number of GiB.
func publishedLimit(section []byte) (uint64, error) {
	text := strings.TrimSpace(string(section))
	if text == "" {
		return 0, nil
	}
	limit, err := strconv.ParseUint(text, 10, 64)
	if err != nil || limit < 1 || limit > maxExecutorMemoryGiB {
		return 0, fmt.Errorf("%.100q is no whole number of GiB", text)
	}
	return limit, nil
}

// effectiveLimit is the smaller of the declared and the published limit of a work folder, 0 where there is neither.
func effectiveLimit(declared, published uint64) uint64 {
	if declared == 0 || published > 0 && published < declared {
		return published
	}
	return declared
}

// readUsage reads the usage section "NOW\nSTART\nrc=STATUS\nCOMPLAINT\n" with the records of usageRefreshScript behind
// it, fills the age and the folders of the reading and returns what the whole folder holds.
func (r *workspaceReading) readUsage(root string, section []byte) (uint64, error) {
	lines := bytes.SplitN(section, []byte("\n"), 5)
	now, timed := unixSeconds(lines[0])
	switch {
	case !timed:
		return 0, errors.New("du reported no reading")
	case len(lines) < 5:
		return 0, errStillReading
	}
	start, started := unixSeconds(lines[1])
	status, ok := strings.CutPrefix(string(lines[2]), "rc=")
	if !started || !ok {
		return 0, errors.New("du left a damaged reading")
	}
	r.age = secondsSince(now, start)
	total, found := r.readRecords(root, now, lines[4])
	if err := usageFault(r.age, status, string(lines[3]), found); err != nil {
		return 0, err
	}
	return total, nil
}

// usageFault names why a kept reading cannot be judged by, nil when it can.
func usageFault(age time.Duration, status, complaint string, found bool) error {
	switch {
	case age > usageMaxAge:
		return fmt.Errorf("%w, and its last reading is %s old", errStillReading, age)
	case status == "start":
		return fmt.Errorf("%w: %.400q", errNotStarted, complaint)
	case status == "124" || status == "137":
		return fmt.Errorf("du %w", errScanBound)
	case complaint != "" || status != "0" && status != "1":
		return fmt.Errorf("du ended with status %s: %.400q", status, complaint)
	case !found:
		return errors.New("du gave no total")
	}
	return nil
}

// readRecords reads NUL-terminated totals, largest folders and compact run sizes. A partial last record gives no credit.
func (r *workspaceReading) readRecords(root string, now int64, records []byte) (total uint64, found bool) {
	r.runs = make(map[string]uint64)
	records = records[:bytes.LastIndexByte(records, 0)+1]
	for record := range bytes.SplitSeq(records, []byte{0}) {
		size, rest, _ := bytes.Cut(record, []byte(" "))
		changed, path, ok := bytes.Cut(rest, []byte(" "))
		if string(size) == "run" {
			if held, err := strconv.ParseUint(string(changed), 10, 64); ok && err == nil {
				r.runs[string(path)] = held
			}
			continue
		}
		held, err := strconv.ParseUint(string(size), 10, 64)
		if !ok || err != nil {
			continue
		}
		if string(path) == root {
			total, found = held, true
			continue
		}
		r.readLargeFolder(root, now, changed, string(path), held)
	}
	return total, found
}

// readLargeFolder also recovers the sizes available from older refresh scripts that kept only the largest three.
func (r *workspaceReading) readLargeFolder(root string, now int64, changed []byte, path string, held uint64) {
	name, below := strings.CutPrefix(path, root+"/")
	if !below {
		return
	}
	folder := folderUse{name: name, bytes: held}
	if since, ok := unixSeconds(changed); ok {
		folder.age = secondsSince(now, since)
		if folder.kind() == "run folder" {
			r.runs[name] = held
		}
	}
	r.folders = append(r.folders, folder)
}

// unixSeconds reads a time of the executor, as date and stat write it.
func unixSeconds(field []byte) (int64, bool) {
	value, err := strconv.ParseUint(string(field), 10, 32)
	return int64(value), err == nil
}

// secondsSince is the time from then to now of the executor, 0 where then is not before now.
func secondsSince(now, then int64) time.Duration {
	return time.Duration(max(0, now-then)) * time.Second
}

// largest names the largest folders of the work folder with size and age, for whoever has to make room.
func (r workspaceReading) largest() string {
	if len(r.folders) == 0 {
		return "no folder was read"
	}
	named := make([]string, 0, len(r.folders))
	for _, f := range r.folders {
		named = append(named, fmt.Sprintf("%q (%s) %.1f GiB, changed %s ago", f.name, f.kind(), gibs(f.bytes), f.age))
	}
	return "largest folders: " + strings.Join(named, ", ")
}

// probedBytes reads the section of df: the figure starts the one line before rc=STATUS, below the header Avail. Another
// line is a complaint, and a complaint leaves the figure unread.
func probedBytes(command string, section []byte) (uint64, error) {
	lines := strings.Split(strings.TrimSpace(string(section)), "\n")
	last := len(lines) - 1
	status, ok := strings.CutPrefix(lines[last], "rc=")
	if !ok {
		return 0, fmt.Errorf("%s reported no status", command)
	}
	lines = slices.DeleteFunc(lines[:last], func(line string) bool { return strings.TrimSpace(line) == "Avail" })
	if len(lines) == 1 && status == "0" {
		if value, err := strconv.ParseUint(strings.TrimSpace(lines[0]), 10, 64); err == nil {
			return value, nil
		}
	}
	return 0, fmt.Errorf("%s ended with status %s: %.400q", command, status, strings.Join(lines, "; "))
}

// limitBelowFloor reports a declared work folder limit that no step can ever fit under the floor. du counts the folder
// itself, so a limit equal to the floor leaves less than the floor too.
func limitBelowFloor(limitGiB, floor uint64) bool {
	return limitGiB > 0 && limitGiB*gib <= floor
}

// belowFloorText names such a limit and what to change.
func belowFloorText(limitGiB, floor uint64) string {
	return fmt.Sprintf("workspace limit %.1f GiB is not above the %.1f GiB floor, so no step ever fits; next: raise "+
		"workspaceGiB in the inventory or lower --min-workspace-free-gib", gibs(limitGiB*gib), gibs(floor))
}

// clearNext says what to do about a work folder that holds too much. The folders of running steps are in it too, so
// while one runs the advice is to wait and to remove nothing.
func clearNext(disk workspaceReading) string {
	if disk.running > 0 {
		return fmt.Sprintf("wait for the %d running step(s), whose folders are in use there", disk.running)
	}
	return "if no step runs there, remove what a killed session left or trim the caches"
}

// unreadUseNext names what to do about a use that du did not give: a reading that is still on its way needs time, du
// itself names a folder it may not read, as a killed session can leave one of mode 000, and a du past its bound has too
// much to read.
func unreadUseNext(disk workspaceReading) string {
	switch {
	case errors.Is(disk.usedErr, errStillReading):
		return "wait, a later reading takes what du writes"
	case errors.Is(disk.usedErr, errNotStarted):
		return "let the SSH user write into the work folder and its files .praetor-admit-du*"
	case errors.Is(disk.usedErr, errScanBound):
		return clearNext(disk)
	case strings.Contains(util.FailureText(disk.usedErr), "Permission denied"):
		return "chmod u+rwx or remove the folder du names on the executor, unless a running step uses it"
	}
	return "check the work folder on the executor"
}

// reserveStep charges a live lease for the part of its expected size missing from the same du reading as the total. The name of a run
// folder is random and made for one run (folderName), so a reading that holds it was taken after the lease. No time is compared: the
// lease is written by the clock of the workstation and the reading by the one of the executor.
func (r *workspaceReading) reserveStep(expected uint64, name string) {
	held, found := r.runs[name]
	if !found || r.usedErr != nil {
		r.unmeasured++
		held = 0
	}
	r.reserved += expected - min(expected, held)
	r.running++
}

// reservationText names the reserve, the running steps and how many of them have no measured run folder.
func (r workspaceReading) reservationText() string {
	return fmt.Sprintf("%.1f GiB reserved for %d running step(s), %d without a reading", gibs(r.reserved), r.running, r.unmeasured)
}

// shortDisk names a disk with less room than floor while du has given no reading: more use would only take room away, and a full
// disk can be why there is none, so waiting for a reading is the wrong advice. It is "" for enough room and for any other fault.
func shortDisk(limitGiB uint64, disk workspaceReading, floor uint64) string {
	room := disk.free - min(disk.free, disk.reserved)
	if limitGiB == 0 || disk.publishedErr != nil || disk.freeErr != nil || !errors.Is(disk.usedErr, errStillReading) || room >= floor {
		return ""
	}
	return fmt.Sprintf("workspace room at most %.1f GiB < %.1f GiB floor (limit %.1f GiB, %.1f GiB free on its disk, "+
		"%s, use unread: %v); next: %s; %s", gibs(room), gibs(floor), gibs(limitGiB*gib), gibs(disk.free),
		disk.reservationText(), disk.usedErr, clearNext(disk), disk.largest())
}

// unreadHold names the first figure of a work folder that could not be read, "" when there is none. The use is needed
// only where a limit is declared or published.
func unreadHold(limitGiB uint64, disk workspaceReading) string {
	switch {
	case disk.publishedErr != nil:
		return fmt.Sprintf("published workspace limit unread: %v; next: correct %s on the executor", disk.publishedErr, publishedLimitFile)
	case disk.freeErr != nil:
		return fmt.Sprintf("workspace free space unread: %v; next: check that the work folder exists on the executor", disk.freeErr)
	case limitGiB > 0 && disk.usedErr != nil:
		return fmt.Sprintf("workspace use unread: %v; next: %s; %s", disk.usedErr, unreadUseNext(disk), disk.largest())
	}
	return ""
}

// workspaceGate holds a remote executor whose work folder has less room than floor. Room is the folder limit less its
// use, capped by the free space of the disk (that free space alone where no limit is declared or published), less what
// each step that already runs there may still write. An unread figure holds. A hold names its cause, the next step and
// the largest folders. A floor of 0 judges nothing.
func workspaceGate(declaredGiB uint64, disk workspaceReading, floor uint64) (bool, string) {
	limitGiB := effectiveLimit(declaredGiB, disk.published)
	switch {
	case floor == 0:
		return true, "workspace not judged (floor 0)"
	case limitBelowFloor(limitGiB, floor):
		return false, belowFloorText(limitGiB, floor)
	}
	if hold := shortDisk(limitGiB, disk, floor); hold != "" {
		return false, hold
	}
	if hold := unreadHold(limitGiB, disk); hold != "" {
		return false, hold
	}
	room, figures := disk.free, "limit undeclared"
	if limit := limitGiB * gib; limit > 0 {
		room = min(room, limit-min(limit, disk.used))
		figures = fmt.Sprintf("used %.1f GiB of %.1f GiB limit, read %s ago", gibs(disk.used), gibs(limit), disk.age)
	}
	room -= min(room, disk.reserved)
	figures = fmt.Sprintf("%s, %.1f GiB free on its disk, %s", figures, gibs(disk.free), disk.reservationText())
	if room >= floor {
		return true, fmt.Sprintf("workspace room %.1f GiB, floor %.1f GiB (%s)", gibs(room), gibs(floor), figures)
	}
	hold := fmt.Sprintf("workspace room %.1f GiB < %.1f GiB floor (%s); next: %s", gibs(room), gibs(floor), figures, clearNext(disk))
	if limitGiB > 0 {
		hold += "; " + disk.largest()
	}
	return false, hold
}

// neverFits refuses at once a wait that no reading can end: every executor declares a work folder limit below the floor.
func (w RemoteWaiter) neverFits() error {
	held := make([]string, 0, len(w.Executors))
	for i := 0; i < len(w.Executors) && i < maxExecutors; i++ {
		e := w.Executors[i]
		if !limitBelowFloor(e.WorkspaceGiB, w.Policy.MinWorkspaceFreeBytes) {
			return nil
		}
		held = append(held, e.Name+" held: "+belowFloorText(e.WorkspaceGiB, w.Policy.MinWorkspaceFreeBytes))
	}
	return errors.New(strings.Join(held, "; "))
}

// withRunLeases keeps the executor's private directory pinned from listing to the last record read or written.
func withRunLeases(ctx context.Context, name string, visit func(*os.Root, []string) error) (resultErr error) {
	dir, err := executorLeaseDir(ctx, name)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	locks, err := runLeaseNames(root)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return visit(root, locks)
}

// runLeaseNames bounds the listing even if the directory grows after the locked sweep has reaped stale locks.
func runLeaseNames(root *os.Root) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	const bound = 4 * maxExecutorLeaseFiles
	entries, err := f.ReadDir(bound + 1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if len(entries) > bound {
		return nil, ErrExecutorLeaseCap
	}
	var locks []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".lock") {
			locks = append(locks, entry.Name())
		}
	}
	if len(locks) > maxExecutorLeaseFiles {
		return nil, ErrExecutorLeaseCap
	}
	return locks, nil
}

// readStepLease decodes "GiB BASENAME". Older clients publish empty locks without a size or a run name.
func (r *workspaceReading) readStepLease(root *os.Root, name string) error {
	data, err := util.ReadLimitedIn(root, name, 128)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		r.reserveStep(stepWorkspaceBytes, "")
		return nil
	}
	size, folder, _ := bytes.Cut(data, []byte(" "))
	expected, err := strconv.ParseUint(string(size), 10, 64)
	if err != nil || expected == 0 || expected > maxExecutorMemoryGiB {
		return fmt.Errorf("invalid step workspace lease %q", name)
	}
	r.reserveStep(expected*gib, string(folder))
	return nil
}

// readRunLeases reads each live step's estimate while the lease directory is open.
func (r *workspaceReading) readRunLeases(root *os.Root, locks []string) error {
	for _, lock := range locks {
		if err := r.readStepLease(root, lock); err != nil {
			return err
		}
	}
	return nil
}

// measureSteps retries when a lease appears or ends between the locked count and the reading of the records.
func (r *workspaceReading) measureSteps(ctx context.Context, name string) error {
	for range 3 {
		r.running, r.reserved, r.unmeasured = 0, 0, 0
		count, err := runningExecutorSteps(ctx, name)
		if err != nil || count == 0 {
			return err
		}
		err = withRunLeases(ctx, name, r.readRunLeases)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || r.running == count {
			return err
		}
	}
	return fmt.Errorf("executor %s: running leases changed during the reading", name)
}

// countRunningSteps adds to each reading the steps that hold a lease on its executor. It counts after the probe, so a
// step admitted while the probe ran counts too. An executor whose count fails is skipped by name; only a count that fails
// for every executor ends the wait. A floor of 0 counts nothing.
func (w RemoteWaiter) countRunningSteps(ctx context.Context, readings []executorReading) error {
	if w.Policy.MinWorkspaceFreeBytes == 0 {
		return nil
	}
	var failed []error
	for i := 0; i < len(readings) && i < maxExecutors; i++ {
		err := readings[i].disk.measureSteps(ctx, w.Executors[i].Name)
		readings[i].leaseErr = err
		if err != nil && ctx.Err() == nil {
			failed = append(failed, err)
		}
	}
	if len(failed) == len(readings) {
		return errors.Join(failed...)
	}
	return nil
}
