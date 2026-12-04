// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Host admission for heavy commands (#1131, docs/guides/admission.md). With
// hooks.admission.enforce set, the pre-tool policy refuses a command that starts a recognised
// heavy step outside an admitted form, and the refusal names the admitted form. The command
// uses the HISS shell lexer to retain argv without interpreting argument data as commands.
// A command the reader cannot follow is refused while enforcement is on.

const (
	// admissionMaxLines, admissionMaxSegments and admissionMaxWords bound the reading of one
	// command (HISS-02); the hook input is already bounded to 1 MiB.
	admissionMaxLines    = 4096
	admissionMaxSegments = 4096
	admissionMaxWords    = 256
	// admissionMaxScriptBytes bounds each script the hook reads.
	admissionMaxScriptBytes = 64 << 10
	// admissionMaxWrappers bounds how many wrapper commands (nice, timeout, ...) are looked
	// through to the command they run.
	admissionMaxWrappers = 8
	// admissionShapeWords is how many words of a command its shapes see.
	admissionShapeWords = 16
	// admissionLabelEnv is a segment-local label for a live-judged isolated push.
	admissionLabelEnv = "PRAETOR_ADMIT"
	gitPushShape      = `^git( -[Cc] [^ ]+)* push( |$)`
)

// builtinHeavyShapes are the heavy steps the engine recognises: builds, test suites, gates and
// pushes, whose pre-push gate is a full verification. Each is RE2, matched against a command's
// words joined by one space, from the command's base name on. hooks.admission.commands adds
// shapes in the same form.
var builtinHeavyShapes = []string{
	`^(make|gmake|ninja)( |$)`,
	`^go (build|install|test)( |$)`,
	`^cargo (bench|build|check|clippy|install|test)( |$)`,
	`^meson (compile|test)( |$)`,
	`^cmake --build( |$)`,
	`^(npm|pnpm|yarn) (build|test|run build)( |$)`,
	`^(pytest|tox|nox)( |$)`,
	`^(praetorctl|standardsctl) gate run( |$)`,
	gitPushShape,
	`^(docker|podman|buildah) (build|bud)( |$)`,
	`^(bazel|bazelisk) (build|test)( |$)`,
	`^(gradle|gradlew|mvn)( |$)`,
}

// wrapperSpec describes a command that runs another one: the options that take a separate
// value, and how many positional words precede the command it runs.
type wrapperSpec struct {
	values     []string
	positional int
}

// admissionWrappers are the commands looked through to the command they run, so `nice -n 10
// make` and `systemd-run --user --scope -p MemoryMax=8G -- go test ./...` are judged as make
// and go test.
var admissionWrappers = map[string]wrapperSpec{
	"chrt":    {positional: 1},
	"command": {},
	"builtin": {},
	"env":     {values: []string{"-u", "--unset", "-C", "--chdir"}},
	"exec":    {values: []string{"-a"}},
	"flock":   {values: []string{"-w", "--timeout", "-E", "--conflict-exit-code"}, positional: 1},
	"ionice":  {values: []string{"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"}},
	"nice":    {values: []string{"-n", "--adjustment"}},
	"nohup":   {},
	"setsid":  {},
	"stdbuf":  {values: []string{"-i", "-o", "-e"}},
	"systemd-run": {values: []string{"-p", "--property", "-u", "--unit", "-E", "--setenv", "--slice", "-M", "--machine", "-H", "--host",
		"--uid", "--gid", "--nice", "--working-directory", "--description"}},
	"taskset": {positional: 1},
	"time":    {values: []string{"-f", "--format", "-o", "--output"}},
	"timeout": {values: []string{"-k", "--kill-after", "-s", "--signal"}, positional: 1},
	"xargs": {values: []string{"-a", "--arg-file", "-d", "--delimiter", "-E", "-e", "-I", "-i", "-L", "-l", "-n", "--max-args",
		"-P", "--max-procs", "-s", "--max-chars"}},
}

// admissionPrelude are the shell words that may stand before a command name in one segment.
var admissionPrelude = []string{"!", "if", "then", "else", "elif", "do", "while", "until"}

var (
	assignmentWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)
	labelWord      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,30}$`)
	gitPushPattern = regexp.MustCompile(gitPushShape)
	// A directory operand may contain shell literals, but no expansions or unquoted globbing.
	admissionDirectoryOperand = regexp.MustCompile(`^([^\s'"\x60\\$*?\[\]{}<>()|;&]+|'[^']*'|"([^"\x60$\\]|\\[^\n])*"|\\[^\n])+$`)
)

const (
	pushTargetTimeout  = 15 * time.Second
	MaxPushAllBranches = 32
)

// pushJudgement groups the wrapper and command context needed to judge one heavy step or
// git push invocation.
type pushJudgement struct {
	workDir       string
	name          string
	shape         string
	args          []string
	admitted      bool
	sawSystemdRun bool
	scopeMissing  []string
	pushLabel     string
	notice        string
}

// PushTarget identifies the repository directory, parsed network remote, forge kind and
// destination branch of a judged git push.
type PushTarget struct {
	RepoDir string
	Remote  util.GitRemote
	Forge   config.Forge
	Branch  string
}

// PullRequestHeadReader queries the forge for pull requests whose head is target.Branch.
type PullRequestHeadReader func(ctx context.Context, target PushTarget) ([]forge.PullRequestHead, error)

// admissionCheck holds the compiled shapes and scope/job settings of an enforcing policy
// (order engine-hook-build-scope-gate-20261027).
type admissionCheck struct {
	shapes           []*regexp.Regexp
	scopeForm        bool
	divisor          int
	workDir          string
	readScript       func(context.Context, string, string) ([]byte, error)
	readHost         func() (sentinel.HostStats, error)
	numCPU           func() int
	readPullRequests PullRequestHeadReader
}

// newAdmissionCheck compiles the built-in shapes and hooks.admission.commands; it returns nil
// when the settings do not enforce admission.
func newAdmissionCheck(settings config.AdmissionSettings) (*admissionCheck, error) {
	if !settings.Enforce {
		return nil, nil
	}
	if err := config.ValidateAdmissionCommands(settings.Commands); err != nil {
		return nil, err
	}
	divisor := settings.MaxJobsDivisor
	if divisor == 0 {
		divisor = config.DefaultAdmissionMaxJobsDivisor
	}
	if err := config.ValidateAdmissionMaxJobsDivisor(divisor); err != nil {
		return nil, err
	}
	sources := append(slices.Clone(builtinHeavyShapes), settings.Commands...)
	check := &admissionCheck{
		shapes:           make([]*regexp.Regexp, 0, len(sources)),
		scopeForm:        settings.ScopeForm,
		divisor:          divisor,
		readScript:       readAdmissionScriptIn,
		readHost:         admission.HostReader("."),
		numCPU:           runtime.NumCPU,
		readPullRequests: defaultPullRequestHeadReader,
	}
	for index, source := range sources {
		compiled, err := regexp.Compile(source)
		if err != nil {
			return nil, fmt.Errorf("admission shape %d: %w", index, err)
		}
		check.shapes = append(check.shapes, compiled)
	}
	return check, nil
}

// defaultPullRequestHeadReader queries the forge driver for pull requests by head branch.
func defaultPullRequestHeadReader(ctx context.Context, target PushTarget) ([]forge.PullRequestHead, error) {
	declaredHost := declaredForgejoHost(ctx, target.RepoDir)
	return forge.ReadPullRequestsByHead(ctx, target.Forge, target.Remote, target.Branch, declaredHost)
}

// declaredForgejoHost resolves the repository's declared Forgejo host from origin remote when forge is declared.
func declaredForgejoHost(ctx context.Context, repoDir string) string {
	declared, err := declaredManifestForge(ctx, repoDir)
	if err != nil && declared == "" {
		return ""
	}
	if declared != config.ForgeForgejo {
		return ""
	}
	origin, err := util.ReadOriginRemote(ctx, repoDir)
	if err != nil {
		return ""
	}
	return origin.Host
}

// CheckAdmission evaluates command against the admission settings alone
// (order engine-hook-build-scope-gate-20261027).
func CheckAdmission(settings config.AdmissionSettings, command string) (Verdict, error) {
	check, err := newAdmissionCheck(settings)
	if err != nil {
		return Verdict{Outcome: Deny}, err
	}
	if check == nil {
		return Verdict{Outcome: Allow}, nil
	}
	return check.judge(command), nil
}

// WithAdmissionHost overrides the host reader and CPU count of an enforcing policy in tests
// (order engine-hook-build-scope-gate-20261027).
func (p *Policy) WithAdmissionHost(readHost func() (sentinel.HostStats, error), cores int) *Policy {
	if p == nil || p.admission == nil {
		return p
	}
	if readHost != nil {
		p.admission.readHost = readHost
	}
	if cores > 0 {
		p.admission.numCPU = func() int { return cores }
	}
	return p
}

// WithAdmissionPullRequests overrides the default repository directory and forge pull-request
// head reader of an enforcing policy in tests.
func (p *Policy) WithAdmissionPullRequests(workDir string, read PullRequestHeadReader) *Policy {
	if p == nil || p.admission == nil {
		return p
	}
	if workDir != "" {
		p.admission.workDir = workDir
	}
	if read != nil {
		p.admission.readPullRequests = read
	}
	return p
}

// judge refuses command when one of its simple commands is a heavy step outside `praetorctl
// admit`, an admitted scope or a live-judged isolated push, exceeds the job cap, or cannot be read.
func (c *admissionCheck) judge(command string) Verdict {
	ctx, cancel := context.WithTimeout(context.Background(), pushTargetTimeout)
	defer cancel()
	return c.judgeInDir(ctx, "", command)
}

// judgeInDir evaluates simple commands with workDir as the base repository directory.
func (c *admissionCheck) judgeInDir(ctx context.Context, workDir, command string) Verdict {
	ctx, cancel := context.WithTimeout(ctx, pushTargetTimeout)
	defer cancel()
	segments, err := admissionSegments(command)
	if err != nil {
		return admissionScanRefusal(err)
	}
	directories := admissionScriptDirectories{parent: newAdmissionDirectory(workDir)}
	scan := admissionScriptScan{start: workDir, read: c.readScript}
	var notice string
	for _, seg := range segments {
		verdict := c.judgeCommandSegment(ctx, seg, directories.forSegment(seg), &scan)
		notice = appendLaneNotice(notice, verdict.Notice)
		if verdict.Outcome == Deny {
			verdict.Notice = notice
			return verdict
		}
	}
	return Verdict{Outcome: Allow, Notice: notice}
}

// judgeCommandSegment matches a command and inspects a script in its effective directory.
func (c *admissionCheck) judgeCommandSegment(ctx context.Context, seg hiss.ShellSimpleCommand, directory *admissionScriptDirectory, scan *admissionScriptScan) Verdict {
	inv, err := c.admissionCommand(seg)
	if err != nil {
		return admissionScanRefusal(err)
	}
	env := directory.observe(ctx, seg, inv)
	verdict, matched := c.judgeInvocation(ctx, &inv, scan.start, nil)
	if matched || inv.admitted || scan.start == "" {
		return verdict
	}
	target, err := admissionScriptPath(inv.arguments())
	if err != nil {
		return admissionScanRefusal(err)
	}
	if target.name == "" {
		return verdict
	}
	base, err := directory.effective()
	if err != nil {
		return admissionScanRefusal(err)
	}
	return c.judgeScript(ctx, scan, base, env, inv.wrappers, target)
}

// admissionScanRefusal reports shell input that the admission scanner cannot follow.
func admissionScanRefusal(err error) Verdict {
	return Verdict{Outcome: Deny, Reason: refusal("HISS", "heavy-step check: "+err.Error())}
}

// admissionSegments reads bounded simple commands, preserving the original argv spellings.
func admissionSegments(source string) ([]hiss.ShellSimpleCommand, error) {
	segments, overflow, ok := hiss.ShellSimpleCommands(source, admissionMaxLines, admissionMaxSegments)
	if overflow {
		return nil, fmt.Errorf("over %d simple commands; split command", admissionMaxSegments)
	}
	if !ok {
		return nil, errors.New("command unreadable (open quote, open here-document or over bound); split command or write it to file first")
	}
	return segments, nil
}

// admissionShellEnv tracks the two shell variables used for directory and script lookup.
type admissionShellEnv struct {
	path              string
	pathKnown, cdpath bool
}

// assign records a shell variable without guessing the value of an expansion.
func (e *admissionShellEnv) assign(word hiss.ShellCodeWord) {
	name, value, ok := strings.Cut(word.Value, "=")
	if !ok {
		return
	}
	switch name {
	case "PATH", "PATH+":
		e.path = value
		e.pathKnown = name == "PATH" && admissionPathAssignmentLiteral(word)
	case "CDPATH", "CDPATH+":
		e.cdpath = true
	}
}

// admissionPathAssignmentLiteral rejects active tilde expansion in any PATH field.
func admissionPathAssignmentLiteral(word hiss.ShellCodeWord) bool {
	raw := strings.TrimPrefix(word.Text, "PATH=")
	// The lexer masks quoted and escaped colons and tildes in Code.
	return (raw == "" || admissionLiteral(raw)) && !strings.Contains(word.Code, ":~")
}

// admissionScriptDirectories keeps isolated shell scopes from changing the parent.
type admissionScriptDirectories struct {
	parent, subshell, substitution admissionScriptDirectory
	scope                          int
	inSubstitution                 bool
}

// forSegment returns the directory state a segment changes: the parent shell's, the current
// subshell's (entered from the parent and never written back), or the command substitution's.
func (d *admissionScriptDirectories) forSegment(seg hiss.ShellSimpleCommand) *admissionScriptDirectory {
	if seg.Nested {
		return d.forSubstitution()
	}
	d.inSubstitution = false
	if seg.Subshell == 0 {
		d.scope = 0
		return &d.parent
	}
	if seg.Subshell != d.scope {
		d.parent.observeOperator(seg.Before)
		d.subshell = d.parent
		d.subshell.complex = true
		d.parent.andHasCommand = true
		d.scope = seg.Subshell
	}
	return &d.subshell
}

// forSubstitution starts a command substitution from the enclosing directory once and marks it
// complex, since its directory changes never reach the parent.
func (d *admissionScriptDirectories) forSubstitution() *admissionScriptDirectory {
	if !d.inSubstitution {
		d.substitution = d.parent
		if d.scope != 0 && d.subshell.change != "" {
			d.substitution.change = d.subshell.change
		}
		d.substitution.complex = true
		d.inSubstitution = true
	}
	return &d.substitution
}

// admissionScriptDirectory tracks the directory of a script in a simple command list.
type admissionScriptDirectory struct {
	current, change                     string
	env                                 admissionShellEnv
	err                                 error
	complex, andHasCommand, conditional bool
}

// newAdmissionDirectory captures the inherited lookup variables for one command.
func newAdmissionDirectory(workDir string) admissionScriptDirectory {
	search, known := os.LookupEnv("PATH")
	_, cdpath := os.LookupEnv("CDPATH")
	return admissionScriptDirectory{current: workDir, env: admissionShellEnv{path: search, pathKnown: known, cdpath: cdpath}}
}

// observe records directory and variable changes and returns the invocation's local environment.
func (d *admissionScriptDirectory) observe(ctx context.Context, seg hiss.ShellSimpleCommand, inv admissionInvocation) admissionShellEnv {
	env := d.env
	for _, word := range inv.source[:inv.prelude] {
		env.assign(word)
	}
	if !seg.Nested && !seg.Pipeline {
		d.observeVariables(seg, inv, env)
	}
	if d.current != "" && d.err == nil {
		d.observeDirectory(ctx, seg, inv, env.cdpath)
	}
	return env
}

// observeDirectory applies directory builtins and keeps ambiguous transitions for later checks.
func (d *admissionScriptDirectory) observeDirectory(ctx context.Context, seg hiss.ShellSimpleCommand, inv admissionInvocation, cdpath bool) {
	d.observeOperator(seg.Before)
	d.complex = d.complex || seg.Nested || inv.conditional
	args := inv.arguments()
	if len(args) == 0 {
		return
	}
	if seg.PipeToNext || inv.admitted || !slices.Contains(admissionDirectoryBuiltins, args[0].Value) || !inv.shellBuiltin() {
		d.andHasCommand = true
		return
	}
	d.change = args[0].Value
	d.conditional = d.conditional || d.andHasCommand
	// Some shells run the last pipeline stage in the current shell.
	d.complex = d.complex || seg.Pipeline
	if !d.complex {
		d.current, d.err = followAdmissionDirectory(ctx, d.current, cdpath, args)
	}
}

var admissionDirectoryBuiltins = []string{"cd", "pushd", "popd"}

// observeVariables carries assignments and declarations into following shell commands.
func (d *admissionScriptDirectory) observeVariables(seg hiss.ShellSimpleCommand, inv admissionInvocation, env admissionShellEnv) {
	previous := d.env
	d.updateVariables(inv, env)
	if !inv.conditional && (seg.Before == "" || seg.Before == ";") {
		return
	}
	if previous.path != d.env.path {
		d.env.pathKnown = false
	}
	d.env.cdpath = previous.cdpath || d.env.cdpath
}

// updateVariables applies assignments and declarations that affect following commands.
func (d *admissionScriptDirectory) updateVariables(inv admissionInvocation, env admissionShellEnv) {
	words := inv.source[inv.prelude:]
	if len(words) == 0 {
		d.env = env
		return
	}
	switch words[0].Value {
	case "export", "readonly", "declare", "typeset", "local":
		for _, word := range words[1:] {
			d.env.assign(word)
		}
	case "unset":
		for _, word := range words[1:] {
			switch word.Value {
			case "PATH":
				d.env.pathKnown = false
			case "CDPATH":
				d.env.cdpath = false
			}
		}
	}
}

// observeOperator marks lists and scopes whose effect on the directory cannot be established.
func (d *admissionScriptDirectory) observeOperator(operator string) {
	switch operator {
	case "", "&&", "|", "|&":
	case ";":
		d.complex = d.complex || d.conditional
		d.andHasCommand = false
	default:
		d.complex = true
	}
}

// effective refuses a directory change whose result cannot be established.
func (d *admissionScriptDirectory) effective() (string, error) {
	if d.change == "" || (d.err == nil && !d.complex) {
		return d.current, nil
	}
	if d.err != nil {
		return "", fmt.Errorf("%s directory change: %w", d.change, d.err)
	}
	return "", fmt.Errorf("%s directory change: shell control flow is ambiguous", d.change)
}

// followAdmissionDirectory follows one static directory operand.
func followAdmissionDirectory(ctx context.Context, base string, cdpath bool, words []hiss.ShellCodeWord) (string, error) {
	args := words[1:]
	if len(args) == 2 && args[0].Value == "--" && words[0].Value == "cd" {
		args = args[1:]
	}
	if len(args) != 1 || words[0].Value == "popd" || !admissionLiteral(args[0].Text) || strings.HasPrefix(args[0].Value, "-") || strings.HasPrefix(args[0].Value, "+") {
		return "", errors.New("expected one literal directory operand")
	}
	operand := args[0].Value
	if cdpath && !filepath.IsAbs(operand) {
		return "", errors.New("relative operand with CDPATH set")
	}
	return resolveAdmissionDirectory(ctx, base, operand, true)
}

// resolveAdmissionDirectory verifies the directory under the filesystem I/O deadline.
func resolveAdmissionDirectory(ctx context.Context, base, operand string, logical bool) (string, error) {
	return awaitAdmissionIO(ctx, admissionScriptIOSlot, func() (string, error) {
		return admissionDirectoryPath(base, operand, logical)
	})
}

// admissionDirectoryPath verifies that shell logical and physical directory lookup agree.
func admissionDirectoryPath(base, operand string, logical bool) (string, error) {
	raw, err := admissionAbsolutePath(base, operand)
	if err != nil {
		return "", err
	}
	physical, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return "", err
	}
	// Stat a child component so an unsearchable or non-directory path fails.
	if _, err := os.Stat(physical + string(filepath.Separator) + "."); err != nil {
		return "", err
	}
	if !logical {
		return physical, nil
	}
	name := filepath.Clean(joinRepoDir(base, operand))
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", err
	}
	if resolved != physical {
		return "", errors.New("logical and physical paths differ")
	}
	return name, nil
}

// admissionLiteral identifies shell words whose values need no shell expansion.
func admissionLiteral(raw string) bool {
	return !strings.HasPrefix(raw, "~") && admissionDirectoryOperand.MatchString(raw)
}

// admissionInvocation retains decoded argv and the wrapper prefix of a simple command.
type admissionInvocation struct {
	pushJudgement
	source              []hiss.ShellCodeWord
	words               []string
	wrappers            []admissionWrapper
	index, prelude      int
	quoted, conditional bool
}

// admissionWrapper stores the arguments belonging to one wrapper, excluding the child argv.
type admissionWrapper struct {
	name    string
	args    []hiss.ShellCodeWord
	envArgs []admissionEnvArg
}

// admissionCommand decodes argv and identifies the step started by its wrapper chain.
func (c *admissionCheck) admissionCommand(seg hiss.ShellSimpleCommand) (admissionInvocation, error) {
	if len(seg.Words) > admissionMaxWords {
		return admissionInvocation{}, fmt.Errorf("over %d words in a simple command", admissionMaxWords)
	}
	inv := admissionInvocation{source: seg.Words, words: make([]string, len(seg.Words))}
	for i, word := range seg.Words {
		inv.words[i] = word.Code
	}
	inv.prelude = skipPrelude(inv.words)
	inv.conditional = admissionConditional(inv.words[:inv.prelude])
	for i, word := range seg.Words {
		inv.words[i] = word.Value
	}
	inv.index = inv.prelude
	inv.pushLabel = assignedAdmissionLabel(inv.words[:inv.prelude])
	for depth := 0; inv.index < len(inv.words) && depth < admissionMaxWrappers; depth++ {
		stop, err := c.advanceInvocation(&inv)
		if stop || err != nil {
			return inv, err
		}
	}
	if inv.index < len(inv.words) {
		return inv, errors.New("too many command wrappers")
	}
	return inv, nil
}

// admissionConditional reports whether any prelude word is a control-flow keyword.
func admissionConditional(words []string) bool {
	for _, word := range words {
		if slices.Contains(admissionPrelude, word) {
			return true
		}
	}
	return false
}

// advanceInvocation follows one wrapper or stops at a matched command.
func (c *admissionCheck) advanceInvocation(inv *admissionInvocation) (stop bool, err error) {
	i := inv.index
	name := commandName(inv.words[i])
	inv.quoted = inv.quoted || inv.source[i].Text != inv.source[i].Code
	if privilegeInvocationPattern.MatchString(strings.Join(append([]string{name}, inv.words[i+1:]...), " ")) {
		return true, fmt.Errorf("%s; privilege escalation prohibited: %s", evasionMessage, name)
	}
	if next, admitted := admitStep(name, inv.words, i); admitted {
		inv.admitted = true
		if next < 0 {
			next = len(inv.words)
		}
		inv.index = next
		return false, nil
	}
	if shape, ok := c.shape(name, inv.words[i+1:]); ok {
		inv.name, inv.shape, inv.args = name, shape, inv.words[i+1:]
		return true, nil
	}
	spec, wrapper := admissionWrappers[name]
	if !wrapper {
		return true, nil
	}
	return false, inv.followWrapper(name, spec)
}

// followWrapper records wrapper options and locates the child command.
func (inv *admissionInvocation) followWrapper(name string, spec wrapperSpec) error {
	i := inv.index
	if name == "env" {
		args, length, err := admissionEnvPrefix(inv.source[i+1:])
		inv.wrappers = append(inv.wrappers, admissionWrapper{name: name, envArgs: args})
		inv.index += 1 + length
		return err
	}
	if name == "systemd-run" {
		spec = admissionSystemdWrapper(spec)
	}
	next := min(commandAfter(inv.words, i, spec), len(inv.words))
	if name == "command" && slices.ContainsFunc(inv.words[i+1:next], admissionCommandQuery) {
		inv.index = len(inv.words)
		return nil
	}
	if name == "systemd-run" {
		inv.sawSystemdRun = true
		inv.scopeMissing = missingScopeArgs(inv.words[i+1 : next])
	}
	inv.wrappers = append(inv.wrappers, admissionWrapper{name: name, args: inv.source[i+1 : next]})
	inv.index = next
	return nil
}

// admissionCommandQuery reports whether command looks up a tool without running it.
func admissionCommandQuery(word string) bool {
	return strings.HasPrefix(word, "-") && strings.ContainsAny(word, "vV")
}

// arguments returns the terminal command word and its arguments.
func (inv admissionInvocation) arguments() []hiss.ShellCodeWord {
	return inv.source[inv.index:]
}

// shellBuiltin reports whether the command may change the invoking shell's directory.
func (inv admissionInvocation) shellBuiltin() bool {
	for _, w := range inv.wrappers {
		if w.name != "builtin" && w.name != "command" {
			return false
		}
	}
	return true
}

// judgeInvocation matches the command against heavy-step shapes and checks its admission.
func (c *admissionCheck) judgeInvocation(ctx context.Context, inv *admissionInvocation, workDir string, directory *admissionScriptDirectory) (Verdict, bool) {
	inv.workDir = workDir
	if inv.shape == "" {
		return Verdict{Outcome: Allow}, false
	}
	if directory != nil && gitPushPattern.MatchString(inv.shape) {
		effective, err := directory.effective()
		if err != nil {
			return admissionScanRefusal(err), true
		}
		inv.workDir = effective
	}
	reason := c.judgeStep(ctx, &inv.pushJudgement)
	if reason != "" {
		return Verdict{Outcome: Deny, Reason: reason, Notice: inv.notice}, true
	}
	return Verdict{Outcome: Allow, Notice: inv.notice}, true
}

// admissionScriptTarget describes a literal script operand and how its caller searches for it.
type admissionScriptTarget struct {
	name      string
	search    admissionScriptSearch
	parseOnly bool
}

type admissionScriptSearch uint8

const (
	admissionScriptExact admissionScriptSearch = iota
	admissionScriptOnPATH
	admissionScriptLocalFirst
)

// admissionScriptPath identifies a shell file operand or a direct invocation with a .sh suffix.
func admissionScriptPath(words []hiss.ShellCodeWord) (admissionScriptTarget, error) {
	if len(words) == 0 {
		return admissionScriptTarget{}, nil
	}
	name := commandName(words[0].Value)
	switch name {
	case "bash", "sh", "dash", "zsh":
		return admissionShellTarget(name, words[1:])
	default:
		if strings.HasSuffix(words[0].Value, ".sh") {
			return admissionTarget(words[0], admissionScriptOnPATH)
		}
	}
	return admissionScriptTarget{}, nil
}

// admissionTarget rejects a script operand whose filename cannot be determined literally.
func admissionTarget(word hiss.ShellCodeWord, search admissionScriptSearch) (admissionScriptTarget, error) {
	if word.Value == "" || !admissionLiteral(word.Text) {
		return admissionScriptTarget{}, fmt.Errorf("script operand %q is not literal", word.Text)
	}
	if strings.ContainsRune(word.Value, '/') || strings.ContainsRune(word.Value, filepath.Separator) || filepath.IsAbs(word.Value) {
		search = admissionScriptExact
	}
	return admissionScriptTarget{name: word.Value, search: search}, nil
}

// admissionShellFlags collects invocation options that change the shell's input source.
type admissionShellFlags struct {
	code, stdin, pathScript, noExec, interactive bool
}

// admissionShellTarget separates invocation options from a shell's script filename.
func admissionShellTarget(shell string, words []hiss.ShellCodeWord) (admissionScriptTarget, error) {
	flags := admissionShellFlags{pathScript: shell == "bash" || shell == "sh"}
	i, err := flags.parse(shell, words)
	if err != nil {
		return admissionScriptTarget{}, err
	}
	if flags.code || flags.stdin || i == len(words) {
		return admissionScriptTarget{}, nil
	}
	search := admissionScriptExact
	if flags.pathScript {
		search = admissionScriptLocalFirst
	}
	target, err := admissionTarget(words[i], search)
	target.parseOnly = shell == "bash" && flags.noExec && !flags.interactive
	return target, err
}

// parse consumes a shell's invocation options without consuming script arguments.
func (f *admissionShellFlags) parse(shell string, words []hiss.ShellCodeWord) (int, error) {
	i := 0
	for i < len(words) && i < admissionMaxWords {
		word := words[i]
		option, end := admissionShellOptionWord(shell, word)
		if end || !option {
			if end {
				i++
			}
			return i, nil
		}
		used, end, err := f.option(shell, word.Value, words[i+1:])
		i += 1 + used
		if err != nil {
			return i, fmt.Errorf("cannot parse %s invocation option %q: %w", shell, word.Text, err)
		}
		if end {
			return i, nil
		}
	}
	return i, nil
}

// admissionShellOptionWord classifies a literal option or option terminator.
func admissionShellOptionWord(shell string, word hiss.ShellCodeWord) (option, end bool) {
	if !admissionLiteral(word.Text) {
		return false, false
	}
	if word.Value == "--" || word.Value == "-" {
		return true, true
	}
	if shell == "zsh" && (word.Value == "+" || word.Value == "+-") {
		return true, true
	}
	return len(word.Value) >= 2 && strings.ContainsRune("-+", rune(word.Value[0])), false
}

// option reads a shell's long option or short option cluster.
func (f *admissionShellFlags) option(shell, word string, rest []hiss.ShellCodeWord) (int, bool, error) {
	if strings.HasPrefix(word, "--") || strings.HasPrefix(word, "+-") {
		used, err := f.longOption(shell, word, rest)
		return used, false, err
	}
	return f.shortOptions(shell, word, rest)
}

var admissionBashLong = []string{
	"--debug", "--debugger", "--dump-po-strings", "--dump-strings", "--help", "--login", "--noediting",
	"--noprofile", "--norc", "--posix", "--pretty-print", "--restricted", "--verbose", "--version",
}
var admissionZshOptionName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// longOption handles long-option spellings and consumes any required value.
func (f *admissionShellFlags) longOption(shell, word string, rest []hiss.ShellCodeWord) (int, error) {
	if shell == "zsh" {
		if word == "--emulate" {
			return admissionShellRequiredArgument(rest)
		}
		if admissionZshOptionName.MatchString(word[2:]) {
			f.namedOption(word[2:], word[0] == '-')
			return 0, nil
		}
	}
	if admissionBashOptions(shell) {
		switch {
		case word == "--init-file", word == "--rcfile":
			return admissionShellRequiredArgument(rest)
		case slices.Contains(admissionBashLong, word):
			return 0, nil
		}
	}
	return 0, errors.New("unknown long option")
}

// admissionBashOptions recognises Bash and the Bash-compatible sh invocation options.
func admissionBashOptions(shell string) bool {
	return shell == "bash" || shell == "sh"
}

// admissionShellRequiredArgument requires a separate literal option argument.
func admissionShellRequiredArgument(rest []hiss.ShellCodeWord) (int, error) {
	if len(rest) == 0 || !admissionLiteral(rest[0].Text) {
		return 0, errors.New("expected a literal option argument")
	}
	return 1, nil
}

var admissionShellShort = map[string]string{
	"bash": "abefhkmnptuvxBCEHPTilrsD",
	"sh":   "abefhkmnptuvxBCEHPTilrsDImqV",
	"dash": "aCefnuvxIilmqVEbps",
	"zsh":  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
}

// shortOptions handles toggles, file-operand terminators and options that consume a name.
func (f *admissionShellFlags) shortOptions(shell, word string, rest []hiss.ShellCodeWord) (int, bool, error) {
	on, end := word[0] == '-', false
	if len(word) > admissionMaxWords {
		return 0, false, errors.New("option cluster exceeds the inspection bound")
	}
	for i := 1; i < len(word); i++ {
		ch := word[i]
		if ch == 'o' || (ch == 'O' && admissionBashOptions(shell)) {
			used, err := f.optionArgument(shell, word[i:], rest, on)
			return used, end, err
		}
		if admissionZshEndsOptions(shell, word, i) {
			end = true
			continue
		}
		if err := f.setShortOption(shell, ch, on); err != nil {
			return 0, false, err
		}
	}
	return 0, end, nil
}

// admissionZshEndsOptions identifies zsh's option terminators within a short cluster.
func admissionZshEndsOptions(shell, word string, i int) bool {
	return shell == "zsh" && (word[i] == 'b' || (word[i] == '-' && i == len(word)-1))
}

// setShortOption records a short option affecting executable input and rejects unknown spellings.
func (f *admissionShellFlags) setShortOption(shell string, ch byte, on bool) error {
	switch {
	case ch == 'c':
		f.code = true
	case ch == 's':
		f.stdin = on
	case ch == 'n':
		f.noExec = on
	case ch == 'i':
		f.interactive = on
	case !strings.ContainsRune(admissionShellShort[shell], rune(ch)):
		return errors.New("unknown short option")
	}
	return nil
}

// optionArgument reads an attached zsh option name or a separate literal argument.
func (f *admissionShellFlags) optionArgument(shell, word string, rest []hiss.ShellCodeWord, on bool) (int, error) {
	option, attached := word[0], word[1:]
	switch {
	case shell == "zsh" && admissionZshOptionName.MatchString(attached):
		f.namedOption(attached, on)
		return 0, nil
	case attached != "":
		return 0, errors.New("unexpected attached option argument")
	case len(rest) == 0:
		return 0, nil // -o by itself prints the option settings.
	case !admissionLiteral(rest[0].Text):
		return 0, errors.New("expected a literal option argument")
	}
	if shell == "bash" && option == 'o' && rest[0].Value == "noexec" {
		f.noExec = on
	}
	f.namedOption(rest[0].Value, on)
	return 1, nil
}

// namedOption applies the option names that affect script and input selection.
func (f *admissionShellFlags) namedOption(name string, on bool) {
	name = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(name, "-", ""), "_", ""))
	if rest, negated := strings.CutPrefix(name, "no"); negated {
		name, on = rest, !on
	}
	switch name {
	case "stdin":
		f.stdin = on
	case "pathscript":
		f.pathScript = on
	}
}

// admissionScriptScan stores a worktree root and parsed scripts for a single command check.
type admissionScriptScan struct {
	start, root string
	read        func(context.Context, string, string) ([]byte, error)
	cache       map[string][]hiss.ShellSimpleCommand
}

// judgeScript resolves and checks a script in its child directory without recursing into its body.
func (c *admissionCheck) judgeScript(ctx context.Context, scan *admissionScriptScan, base string, env admissionShellEnv, wrappers []admissionWrapper, target admissionScriptTarget) Verdict {
	child, err := admissionWrapperContext(ctx, base, env, wrappers)
	if err != nil {
		return admissionScanRefusal(err)
	}
	script, segments, err := scan.load(ctx, child, target)
	if err != nil {
		return admissionScanRefusal(fmt.Errorf("script %s unreadable: %w", target.name, err))
	}
	if target.parseOnly {
		return Verdict{Outcome: Allow}
	}
	directories := admissionScriptDirectories{parent: admissionScriptDirectory{current: child.dir, env: child.env}}
	var notice string
	for _, seg := range segments {
		verdict := c.judgeScriptSegment(ctx, seg, directories.forSegment(seg))
		notice = appendLaneNotice(notice, verdict.Notice)
		if verdict.Outcome == Deny {
			reason := fmt.Sprintf("script %s:%d: %s", script, seg.Line, strings.TrimPrefix(verdict.Reason, refusal("HISS", "")))
			return Verdict{Outcome: Deny, Reason: refusal("HISS", reason), Notice: notice}
		}
	}
	return Verdict{Outcome: Allow, Notice: notice}
}

// judgeScriptSegment checks executable text and heavy commands without following nested scripts.
func (c *admissionCheck) judgeScriptSegment(ctx context.Context, seg hiss.ShellSimpleCommand, directory *admissionScriptDirectory) Verdict {
	inv, err := c.admissionCommand(seg)
	if err != nil {
		return admissionScanRefusal(err)
	}
	if err := admissionExecutableText(seg, inv); err != nil {
		return admissionScanRefusal(err)
	}
	directory.observe(ctx, seg, inv)
	if err := ctx.Err(); err != nil {
		return admissionScanRefusal(err)
	}
	verdict, _ := c.judgeInvocation(ctx, &inv, directory.current, directory)
	return verdict
}

// admissionExecutableText requires admission for executable text hidden from a simple-command scan.
func admissionExecutableText(seg hiss.ShellSimpleCommand, inv admissionInvocation) error {
	words := inv.arguments()
	if inv.admitted || len(words) == 0 {
		return nil
	}
	if inv.quoted || (words[0].Value == "eval" && len(words) > 1) {
		return errors.New("executable shell text requires praetorctl admit")
	}
	fromPipe := strings.HasPrefix(seg.Before, "|") && seg.Before != "||"
	return admissionInterpreterText(words, seg.Input || fromPipe)
}

// admissionInterpreterText rejects command-string or redirected-stdin shell execution.
func admissionInterpreterText(words []hiss.ShellCodeWord, redirected bool) error {
	shell := commandName(words[0].Value)
	switch shell {
	case "bash", "sh", "dash", "zsh":
	case "ash", "ksh", "mksh":
		shell = "sh"
	default:
		return nil
	}
	flags := admissionShellFlags{}
	i, err := flags.parse(shell, words[1:])
	if err != nil {
		return err
	}
	stdin := flags.stdin || i == len(words)-1
	if flags.code || stdin && redirected {
		return errors.New("executable shell text requires praetorctl admit")
	}
	return nil
}

// admissionChild describes directory and environment local to a wrapped invocation.
type admissionChild struct {
	dir string
	env admissionShellEnv
}

// admissionWrapperContext follows each wrapper's literal working-directory operand in order.
func admissionWrapperContext(ctx context.Context, base string, env admissionShellEnv, wrappers []admissionWrapper) (admissionChild, error) {
	child := admissionChild{dir: base, env: env}
	for _, wrapper := range wrappers {
		if err := child.applyWrapper(ctx, wrapper); err != nil {
			return admissionChild{}, fmt.Errorf("%s script invocation: %w", wrapper.name, err)
		}
	}
	return child, nil
}

// applyWrapper applies the last directory option, relative to the wrapper's incoming directory.
func (c *admissionChild) applyWrapper(ctx context.Context, w admissionWrapper) error {
	var directory string
	var err error
	switch w.name {
	case "env":
		directory, err = c.env.applyEnvArgs(w.envArgs)
	case "systemd-run":
		directory, err = c.systemdDirectory(w)
	case "command":
		c.env.pathKnown = c.env.pathKnown && !slices.ContainsFunc(w.args, func(word hiss.ShellCodeWord) bool { return word.Value == "-p" })
	}
	if err != nil || directory == "" {
		return err
	}
	c.dir, err = resolveAdmissionDirectory(ctx, c.dir, directory, false)
	return err
}

// systemdDirectory reads the service's working-directory and environment options.
func (c *admissionChild) systemdDirectory(w admissionWrapper) (string, error) {
	scoped := slices.ContainsFunc(w.args, func(word hiss.ShellCodeWord) bool { return word.Value == "--scope" })
	c.env.pathKnown = c.env.pathKnown && scoped
	spec := admissionSystemdWrapper(admissionWrappers[w.name])
	var directory string
	for i := 0; i < len(w.args) && i < admissionMaxWords; i++ {
		option, arg, next := admissionWrapperOption(w.args, spec.values, i)
		i = next
		dir, err := c.systemdArgument(option, arg)
		if err != nil {
			return "", err
		}
		if dir != "" {
			directory = dir
		}
	}
	if scoped && directory == "" {
		return directory, nil
	}
	if !filepath.IsAbs(directory) || strings.ContainsRune(directory, '%') {
		return "", errors.New("expected a literal absolute systemd working-directory operand")
	}
	return directory, nil
}

// admissionSystemdWrapper adds options needed when resolving the child's filesystem.
func admissionSystemdWrapper(spec wrapperSpec) wrapperSpec {
	spec.values = append(slices.Clone(spec.values), "--root-directory", "--root-image")
	return spec
}

// admissionWrapperOption decodes a long or short option with an attached or separate operand.
func admissionWrapperOption(args []hiss.ShellCodeWord, values []string, i int) (string, hiss.ShellCodeWord, int) {
	word := args[i]
	if name, _, ok := strings.Cut(word.Value, "="); ok && strings.HasPrefix(name, "--") {
		return name, admissionWordSuffix(word, len(name)+1), i
	}
	if len(word.Value) > 2 && slices.Contains(values, word.Value[:2]) {
		return word.Value[:2], admissionWordSuffix(word, 2), i
	}
	if slices.Contains(values, word.Value) {
		if i+1 < len(args) {
			return word.Value, args[i+1], i + 1
		}
		return word.Value, hiss.ShellCodeWord{}, i
	}
	return word.Value, word, i
}

// admissionWordSuffix extracts an attached operand whose option prefix is written literally.
func admissionWordSuffix(word hiss.ShellCodeWord, from int) hiss.ShellCodeWord {
	if from > len(word.Value) {
		return hiss.ShellCodeWord{}
	}
	if len(word.Text) < from || word.Text[:from] != word.Value[:from] {
		if admissionLiteral(word.Text) {
			return hiss.ShellCodeWord{Value: word.Value[from:], Text: word.Text}
		}
		return hiss.ShellCodeWord{}
	}
	return hiss.ShellCodeWord{Value: word.Value[from:], Text: word.Text[from:]}
}

// systemdArgument updates the environment and locates child working-directory options.
func (c *admissionChild) systemdArgument(option string, arg hiss.ShellCodeWord) (string, error) {
	switch option {
	case "-d", "--same-dir":
		return c.dir, nil
	case "--working-directory":
		return admissionWrapperDirectory(arg)
	case "-p", "--property":
		return admissionSystemdDirectoryProperty(arg)
	case "--root-directory", "--root-image", "-H", "--host", "-M", "--machine", "-R", "--same-root-dir":
		return "", errors.New("cannot resolve a script through a changed root")
	case "-E", "--setenv":
		c.env.assign(arg)
	}
	return "", nil
}

// admissionSystemdDirectoryProperty handles systemd properties that affect script lookup.
func admissionSystemdDirectoryProperty(arg hiss.ShellCodeWord) (string, error) {
	switch name, _, _ := strings.Cut(arg.Value, "="); name {
	case "WorkingDirectory":
		return admissionWrapperDirectory(admissionWordSuffix(arg, len(name)+1))
	case "RootDirectory", "RootImage":
		return "", errors.New("cannot resolve a script through a changed root")
	default:
		return "", nil
	}
}

// admissionEnvArg records an env option with its source operand.
type admissionEnvArg struct {
	option string
	arg    hiss.ShellCodeWord
}

// admissionEnvPrefix parses env options and assignments up to its child argv.
func admissionEnvPrefix(words []hiss.ShellCodeWord) ([]admissionEnvArg, int, error) {
	var args []admissionEnvArg
	i := 0
	for i < len(words) && i < admissionMaxWords {
		if words[i].Value == "--" {
			i++
			break
		}
		if !strings.HasPrefix(words[i].Value, "-") {
			break
		}
		opts, next, err := admissionEnvOption(words, i)
		if err != nil {
			return nil, i, err
		}
		args = append(args, opts...)
		i = next
	}
	args, i = admissionEnvAssignments(words, args, i)
	return args, i, nil
}

// admissionEnvAssignments collects the literal argument span for env's assignments.
func admissionEnvAssignments(words []hiss.ShellCodeWord, args []admissionEnvArg, i int) ([]admissionEnvArg, int) {
	for i < len(words) && i < admissionMaxWords && strings.Contains(words[i].Value, "=") {
		args = append(args, admissionEnvArg{arg: words[i]})
		i++
	}
	return args, i
}

// admissionEnvOption normalizes GNU env's short clusters and long options.
func admissionEnvOption(words []hiss.ShellCodeWord, i int) ([]admissionEnvArg, int, error) {
	word := words[i]
	if !admissionLiteral(word.Text) && !strings.HasPrefix(word.Text, "-") {
		return nil, i, errors.New("env option spelling cannot be determined")
	}
	if strings.HasPrefix(word.Value, "--") {
		return admissionEnvLongOption(words, i)
	}
	if word.Value == "-" {
		return []admissionEnvArg{{option: "-i"}}, i + 1, nil
	}
	return admissionEnvShortOptions(words, i)
}

// admissionEnvLongOption extracts the value of an env long option when it takes one.
func admissionEnvLongOption(words []hiss.ShellCodeWord, i int) ([]admissionEnvArg, int, error) {
	word := words[i]
	name, _, attached := strings.Cut(word.Value, "=")
	switch name {
	case "--split-string", "--env0-from":
		return nil, i, errors.New("env arguments or environment cannot be determined")
	case "--chdir", "--unset", "--argv0":
		return admissionEnvValueOption(words, i, name, len(name)+1, attached)
	case "--ignore-environment", "--null", "--debug", "--default-signal", "--ignore-signal", "--block-signal",
		"--list-signal-handling", "--help", "--version":
		return []admissionEnvArg{{option: name}}, i + 1, nil
	default:
		return nil, i, fmt.Errorf("cannot parse env invocation option %q", name)
	}
}

// admissionEnvShortOptions consumes a cluster of env flags and an optional final value.
func admissionEnvShortOptions(words []hiss.ShellCodeWord, i int) ([]admissionEnvArg, int, error) {
	word := words[i].Value
	if len(word) > admissionMaxWords {
		return nil, i, errors.New("env option cluster exceeds the inspection bound")
	}
	var args []admissionEnvArg
	for j := 1; j < len(word); j++ {
		name := "-" + word[j:j+1]
		switch word[j] {
		case 'i', 'v', '0':
			args = append(args, admissionEnvArg{option: name})
		case 'C', 'u', 'a':
			option, next, err := admissionEnvValueOption(words, i, name, j+1, j+1 < len(word))
			return append(args, option...), next, err
		default:
			return nil, i, fmt.Errorf("cannot parse env invocation option %q", name)
		}
	}
	return args, i + 1, nil
}

// admissionEnvValueOption consumes an attached or separate operand for one env option.
func admissionEnvValueOption(words []hiss.ShellCodeWord, i int, name string, prefix int, attached bool) ([]admissionEnvArg, int, error) {
	if attached {
		return []admissionEnvArg{{option: name, arg: admissionWordSuffix(words[i], prefix)}}, i + 1, nil
	}
	if i+1 >= len(words) {
		return nil, i, fmt.Errorf("%s requires an operand", name)
	}
	return []admissionEnvArg{{option: name, arg: words[i+1]}}, i + 2, nil
}

// applyEnvArgs applies env's changes, keeping its last working-directory option.
func (e *admissionShellEnv) applyEnvArgs(args []admissionEnvArg) (string, error) {
	var directory string
	for _, option := range args {
		dir, err := e.argument(option.option, option.arg)
		if err != nil {
			return "", err
		}
		if dir != "" {
			directory = dir
		}
	}
	return directory, nil
}

// argument decodes env directory options and lookup-variable changes.
func (e *admissionShellEnv) argument(option string, arg hiss.ShellCodeWord) (string, error) {
	switch option {
	case "-C", "--chdir":
		return admissionWrapperDirectory(arg)
	case "-", "-i", "--ignore-environment":
		*e = admissionShellEnv{}
	case "-u", "--unset":
		switch arg.Value {
		case "PATH":
			e.pathKnown = false
		case "CDPATH":
			e.cdpath = false
		}
	case "":
		e.assign(arg)
	}
	return "", nil
}

// admissionWrapperDirectory refuses directory operands that need shell expansion.
func admissionWrapperDirectory(arg hiss.ShellCodeWord) (string, error) {
	if arg.Value == "" || !admissionLiteral(arg.Text) {
		return "", errors.New("expected a literal working-directory operand")
	}
	return arg.Value, nil
}

// load resolves the target and caches the parsed file by its resolved path.
func (s *admissionScriptScan) load(ctx context.Context, child admissionChild, target admissionScriptTarget) (string, []hiss.ShellSimpleCommand, error) {
	if s.root == "" {
		root, err := admissionScriptRoot(ctx, s.start)
		if err != nil || root == "" {
			return "", nil, err
		}
		s.root = root
	}
	file, err := awaitAdmissionIO(ctx, admissionScriptIOSlot, func() (admissionScriptFile, error) {
		return resolveAdmissionScript(s.root, child, target)
	})
	if err != nil || file.relative == "" {
		return "", nil, err
	}
	segments, err := s.parse(ctx, file)
	return file.relative, segments, err
}

// parse reads a resolved file once while preserving the original confined opening path.
func (s *admissionScriptScan) parse(ctx context.Context, file admissionScriptFile) ([]hiss.ShellSimpleCommand, error) {
	if segments, ok := s.cache[file.relative]; ok {
		return segments, nil
	}
	body, err := awaitAdmissionIO(ctx, admissionScriptIOSlot, func() ([]byte, error) {
		return s.read(ctx, s.root, file.openPath)
	})
	if err != nil {
		return nil, err
	}
	segments, err := admissionSegments(string(body))
	if err != nil {
		return nil, err
	}
	if s.cache == nil {
		s.cache = make(map[string][]hiss.ShellSimpleCommand)
	}
	s.cache[file.relative] = segments
	return segments, nil
}

// admissionScriptRoot resolves the physical worktree used to confine script reads.
func admissionScriptRoot(ctx context.Context, start string) (string, error) {
	return awaitAdmissionIO(ctx, admissionScriptIOSlot, func() (string, error) {
		root, err := repositoryRoot(ctx, start)
		if err != nil || root == "" {
			return root, err
		}
		return filepath.EvalSymlinks(root)
	})
}

// admissionScriptFile holds a cache key and the original path relative to the pinned root.
type admissionScriptFile struct {
	relative, openPath string
}

// resolveAdmissionScript locates a script and checks its worktree boundary.
func resolveAdmissionScript(root string, child admissionChild, target admissionScriptTarget) (admissionScriptFile, error) {
	raw, err := admissionScriptAbsolutePath(child, target)
	if err != nil {
		return admissionScriptFile{}, err
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return admissionScriptFile{}, err
	}
	rel, inside := relativeToRoot(root, resolved)
	if !inside {
		if _, wasInside := relativeToRoot(root, raw); wasInside {
			return admissionScriptFile{}, errors.New("script path leaves the worktree")
		}
		_, err := os.Stat(raw)
		return admissionScriptFile{}, err
	}
	rootPrefix := strings.TrimSuffix(filepath.ToSlash(root), "/") + "/"
	rawRel, ok := strings.CutPrefix(filepath.ToSlash(raw), rootPrefix)
	if !ok || rawRel == "" {
		return admissionScriptFile{}, errors.New("script path cannot be opened from the worktree root")
	}
	return admissionScriptFile{relative: filepath.ToSlash(rel), openPath: filepath.FromSlash(rawRel)}, nil
}

// admissionScriptAbsolutePath chooses explicit, interpreter-local or executable PATH lookup.
func admissionScriptAbsolutePath(child admissionChild, target admissionScriptTarget) (string, error) {
	switch target.search {
	case admissionScriptExact:
		return admissionAbsolutePath(child.dir, target.name)
	case admissionScriptLocalFirst:
		local, err := admissionAbsolutePath(child.dir, target.name)
		if err != nil {
			return "", err
		}
		if _, err := os.Stat(local); !errors.Is(err, os.ErrNotExist) {
			return local, err
		}
	}
	return admissionSearchPath(child, target.name, target.search == admissionScriptOnPATH)
}

// admissionSearchPath resolves a script against literal PATH entries in shell search order.
func admissionSearchPath(child admissionChild, name string, executable bool) (string, error) {
	if !child.env.pathKnown {
		return "", errors.New("PATH cannot be determined")
	}
	paths := filepath.SplitList(child.env.path)
	if len(paths) == 0 {
		paths = []string{""}
	}
	for i := 0; i < len(paths) && i < admissionMaxWords; i++ {
		target := name
		if paths[i] != "" {
			target = paths[i] + string(filepath.Separator) + name
		}
		candidate, err := admissionAbsolutePath(child.dir, target)
		if err != nil {
			return "", err
		}
		found, err := admissionPathCandidate(candidate, executable)
		if err != nil || found {
			return candidate, err
		}
	}
	return "", fmt.Errorf("%s not found in PATH", name)
}

// admissionPathCandidate skips entries the shell cannot execute or that do not exist.
func admissionPathCandidate(candidate string, executable bool) (bool, error) {
	if executable {
		_, err := exec.LookPath(candidate)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return false, nil
		}
		return err == nil, err
	}
	info, err := os.Stat(candidate)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return false, nil
	}
	return err == nil && info.Mode().IsRegular(), err
}

// admissionAbsolutePath attaches the physical base without cleaning the target's raw components.
func admissionAbsolutePath(base, target string) (string, error) {
	if filepath.IsAbs(target) {
		return target, nil
	}
	dir, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	return dir + string(filepath.Separator) + target, nil
}

// readAdmissionScriptIn opens one readable regular file below the pinned worktree root.
func readAdmissionScriptIn(ctx context.Context, root, rel string) (_ []byte, err error) {
	dir, err := contextopt.OpenDirectory(ctx, root)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	info, err := dir.Stat(rel)
	if err != nil {
		return nil, err
	}
	if util.ModeIsProtection() && info.Mode().Perm()&0o444 == 0 {
		return nil, os.ErrPermission
	}
	body, err := util.ReadLimitedIn(dir, rel, admissionMaxScriptBytes)
	return body, errors.Join(err, ctx.Err())
}

// admitStep reports whether the command at i is `praetorctl admit` and, when it is, the index of
// the step it admits: everything after admit's `--` (docs/guides/admission.md), so the step's job
// count is judged without a second copy of admit's flag list; -1 when admit names no step.
func admitStep(name string, words []string, i int) (int, bool) {
	if (name != "praetorctl" && name != "standardsctl") || i+1 >= len(words) || words[i+1] != "admit" {
		return 0, false
	}
	separator := slices.Index(words[i+2:], "--")
	if separator < 0 {
		return -1, true
	}
	return i + 2 + separator + 1, true
}

// judgeStep evaluates a matched heavy step against the job cap and its admitted forms.
func (c *admissionCheck) judgeStep(ctx context.Context, step *pushJudgement) string {
	if reason := c.jobCapRefusal(step.shape, step.args); reason != "" {
		return reason
	}
	if gitPushPattern.MatchString(step.shape) {
		return c.judgePush(ctx, step)
	}
	if step.admitted {
		return ""
	}
	label := stepLabel(step.name, step.shape, step.args)
	if c.scopeForm && step.sawSystemdRun {
		return c.judgeScope(step.shape, label, step.scopeMissing)
	}
	return admissionRefusal(step.shape, label)
}

// assignedAdmissionLabel reads only the prelude already identified by skipPrelude. The last
// assignment wins, as in the shell; invalid and empty labels do not admit a push.
func assignedAdmissionLabel(prelude []string) string {
	label := ""
	for i := 0; i < len(prelude) && i < admissionMaxWords; i++ {
		if value, ok := strings.CutPrefix(prelude[i], admissionLabelEnv+"="); ok {
			label = value
		}
	}
	if !labelWord.MatchString(label) {
		return ""
	}
	return label
}

// judgePush checks host admission for the push (via praetorctl admit, PRAETOR_ADMIT=<label>, or
// an admitted systemd-run scope) and then verifies that the destination branch on the remote
// forge is not headed by a MERGED or CLOSED pull request without an OPEN one.
func (c *admissionCheck) judgePush(ctx context.Context, step *pushJudgement) string {
	if reason := c.judgePushAdmission(step); reason != "" {
		return reason
	}
	return c.judgePushHead(ctx, step)
}

// judgePushAdmission verifies whether the push command has valid host admission.
func (c *admissionCheck) judgePushAdmission(step *pushJudgement) string {
	if step.admitted {
		return ""
	}
	if step.pushLabel != "" {
		return c.judgePushHost(step.shape, step.pushLabel)
	}
	if c.scopeForm && step.sawSystemdRun {
		return c.judgeScope(step.shape, "git-push", step.scopeMissing)
	}
	return admissionRefusal(step.shape, "git-push")
}

// judgePushHost admits the assignment form against live memory, swap and load readings. Unlike
// praetorctl admit it refuses immediately under pressure so the client can retry later.
func (c *admissionCheck) judgePushHost(shape, label string) string {
	stats, err := c.readHost()
	if err != nil {
		return refusal("HISS", fmt.Sprintf("heavy step isolated push host reading failed for %s (%s): %v; "+
			"retry when host readings are available (docs/guides/admission.md)", shape, label, err))
	}
	verdict := admission.Judge(stats, admission.HostCappedPolicy(stats))
	if !verdict.Admit {
		return refusal("HISS", fmt.Sprintf("heavy step isolated push refused for %s (%s): %s (readings: %s); "+
			"wait for headroom and retry (docs/guides/admission.md)", shape, label, verdict.Reason, admission.ReadingsText(stats)))
	}
	return ""
}

// judgePushHead evaluates whether git push target branches are headed by terminal pull requests.
func (c *admissionCheck) judgePushHead(ctx context.Context, step *pushJudgement) string {
	ctx, cancel := context.WithTimeout(ctx, pushTargetTimeout)
	defer cancel()
	baseDir := step.workDir
	if baseDir == "" {
		baseDir = c.workDir
	}
	targets, notice, skip, err := resolvePushTargets(ctx, baseDir, step.args)
	step.notice = appendLaneNotice(step.notice, notice)
	if err != nil {
		return refusal("HISS", fmt.Sprintf("git push target resolution failed for %s: %v; "+
			"verify repository, remote and branch before pushing (docs/guides/admission.md)", step.shape, err))
	}
	if skip {
		return ""
	}
	reader := c.readPullRequests
	if reader == nil {
		reader = defaultPullRequestHeadReader
	}
	for i := 0; i < len(targets) && i < admissionMaxWords; i++ {
		if reason := checkPushTargetHead(ctx, step.shape, targets[i], reader); reason != "" {
			return reason
		}
	}
	return ""
}

// checkPushTargetHead checks a single push target for blocking terminal pull requests.
func checkPushTargetHead(ctx context.Context, shape string, target PushTarget, reader PullRequestHeadReader) string {
	pulls, err := reader(ctx, target)
	if err != nil {
		return refusal("HISS", fmt.Sprintf("git push forge pull request check failed for %s (%s/%s branch %s): %v; "+
			"retry when the forge is reachable (docs/guides/admission.md)",
			shape, target.Remote.Owner, target.Remote.Repo, target.Branch, err))
	}
	if pr, blocked := terminalHeadPullRequest(pulls, target.Branch); blocked {
		return refusal("HISS", fmt.Sprintf("git push to branch %s on %s/%s refused: pull request #%d is %s; "+
			"push to a new branch instead (docs/guides/admission.md)",
			target.Branch, target.Remote.Owner, target.Remote.Repo, pr.Number, pr.State))
	}
	return ""
}

// terminalHeadPullRequest finds the blocking terminal pull request (preferring MERGED over CLOSED)
// heading branch, or reports false when an OPEN pull request heads it or no pull request was found.
func terminalHeadPullRequest(pulls []forge.PullRequestHead, branch string) (forge.PullRequestHead, bool) {
	var closed, merged forge.PullRequestHead
	for i := 0; i < len(pulls) && i < forge.MaxHeadPullRequests; i++ {
		pr := pulls[i]
		if pr.HeadBranch != "" && pr.HeadBranch != branch {
			continue
		}
		if isOpen, done := recordTerminalPull(pr, branch, &merged, &closed); done {
			if isOpen {
				return forge.PullRequestHead{}, false
			}
		}
	}
	return selectTerminalPull(merged, closed)
}

// recordTerminalPull records the first MERGED or CLOSED pull request, or signals an OPEN pull request.
func recordTerminalPull(pr forge.PullRequestHead, branch string, merged, closed *forge.PullRequestHead) (open, ok bool) {
	switch strings.ToUpper(strings.TrimSpace(pr.State)) {
	case forge.PullRequestStateOpen:
		return true, true
	case forge.PullRequestStateMerged:
		if merged.Number == 0 {
			*merged = forge.PullRequestHead{Number: pr.Number, State: forge.PullRequestStateMerged, HeadBranch: branch}
		}
	case forge.PullRequestStateClosed:
		if closed.Number == 0 {
			*closed = forge.PullRequestHead{Number: pr.Number, State: forge.PullRequestStateClosed, HeadBranch: branch}
		}
	}
	return false, false
}

// selectTerminalPull returns the chosen terminal pull request, prioritizing MERGED over CLOSED.
func selectTerminalPull(merged, closed forge.PullRequestHead) (forge.PullRequestHead, bool) {
	if merged.Number > 0 {
		return merged, true
	}
	if closed.Number > 0 {
		return closed, true
	}
	return forge.PullRequestHead{}, false
}

// pushCommandSpec holds the parsed options and positional arguments of a git push invocation.
type pushCommandSpec struct {
	remote      string
	refspecs    []string
	allBranches bool
	tags        bool
	delete      bool
	skip        bool
}

// resolvePushTargets determines the repo directory, destination branches, forge details, and any
// non-blocking manifest notice for git push.
func resolvePushTargets(ctx context.Context, baseDir string, gitArgs []string) ([]PushTarget, string, bool, error) {
	repoDir, pushArgs, err := parseGitPushArgs(baseDir, gitArgs)
	if err != nil {
		return nil, "", false, err
	}
	spec, err := parsePushCommand(pushArgs)
	if err != nil || spec.skip {
		return nil, "", spec.skip, err
	}
	remoteName, branches, err := resolvePushBranches(ctx, repoDir, spec)
	if err != nil {
		return nil, "", false, err
	}
	if len(branches) == 0 {
		return nil, "", true, nil
	}
	remote, forgeKind, notice, err := resolvePushRemoteAndForge(ctx, repoDir, remoteName)
	if err != nil {
		return nil, notice, false, err
	}
	targets := make([]PushTarget, 0, len(branches))
	for i := 0; i < len(branches) && i < admissionMaxWords; i++ {
		targets = append(targets, PushTarget{
			RepoDir: repoDir,
			Remote:  remote,
			Forge:   forgeKind,
			Branch:  branches[i],
		})
	}
	return targets, notice, false, nil
}

// resolvePushBranches resolves the remote name and destination branch list for a parsed push command.
func resolvePushBranches(ctx context.Context, repoDir string, spec pushCommandSpec) (string, []string, error) {
	if spec.allBranches {
		branches, err := listAllLocalBranches(ctx, repoDir)
		return spec.remote, branches, err
	}
	if len(spec.refspecs) == 0 {
		remoteName, branch, err := resolveOmittedPushRefspec(ctx, repoDir, spec.remote)
		if err != nil {
			return "", nil, err
		}
		return remoteName, []string{branch}, nil
	}
	branches, err := resolveDestinationBranches(ctx, repoDir, spec.refspecs)
	return spec.remote, branches, err
}

// parseGitPushArgs separates the git directory flags from push subcommand arguments.
func parseGitPushArgs(baseDir string, gitArgs []string) (repoDir string, pushArgs []string, err error) {
	repoDir = baseDir
	if repoDir == "" {
		repoDir = "."
	}
	for i := 0; i < len(gitArgs) && i < admissionMaxWords; i++ {
		if gitArgs[i] == "push" {
			return repoDir, gitArgs[i+1:], nil
		}
		repoDir, i, err = stepGitOptionBeforePush(repoDir, gitArgs, i)
		if err != nil {
			return "", nil, err
		}
	}
	return "", nil, errors.New("missing push subcommand")
}

// stepGitOptionBeforePush consumes a global git flag (-C or -c) preceding the push subcommand.
func stepGitOptionBeforePush(repoDir string, gitArgs []string, i int) (string, int, error) {
	switch gitArgs[i] {
	case "-C":
		if i+1 >= len(gitArgs) {
			return "", i, errors.New("git -C requires a directory argument")
		}
		return joinRepoDir(repoDir, gitArgs[i+1]), i + 1, nil
	case "-c":
		if i+1 >= len(gitArgs) {
			return "", i, errors.New("git -c requires a configuration argument")
		}
		if err := validateGitPushConfigArg(gitArgs[i+1]); err != nil {
			return "", i, err
		}
		return repoDir, i + 1, nil
	default:
		return "", i, fmt.Errorf("unexpected git argument %q before push", gitArgs[i])
	}
}

// validateGitPushConfigArg refuses `git -c` configuration keys that can redirect or alter
// the push target (remote, remotes, url, branch, push, include, includeIf).
func validateGitPushConfigArg(raw string) error {
	key, _, _ := strings.Cut(strings.TrimSpace(raw), "=")
	key = strings.TrimSpace(key)
	if key == "" || strings.ContainsAny(raw, "'\"$") {
		return fmt.Errorf("git -c %s overrides the push target; configure the repository instead", raw)
	}
	section, _, _ := strings.Cut(strings.ToLower(key), ".")
	switch section {
	case "remote", "remotes", "url", "branch", "push", "include", "includeif":
		return fmt.Errorf("git -c %s overrides the push target; configure the repository instead", key)
	default:
		return nil
	}
}

// joinRepoDir resolves a relative repository path against baseDir.
func joinRepoDir(baseDir, next string) string {
	if filepath.IsAbs(next) || baseDir == "" || baseDir == "." {
		return next
	}
	return filepath.Join(baseDir, next)
}

// parsePushCommand extracts the destination remote, refspecs, or skip determination from git push arguments.
func parsePushCommand(pushArgs []string) (pushCommandSpec, error) {
	var (
		positionals []string
		spec        pushCommandSpec
		endOpts     bool
	)
	for i := 0; i < len(pushArgs) && i < admissionMaxWords; i++ {
		arg := pushArgs[i]
		if !endOpts && arg == "--" {
			endOpts = true
			continue
		}
		if endOpts || !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		nextI, err := parsePushOption(pushArgs, i, &spec)
		if err != nil {
			return pushCommandSpec{}, err
		}
		i = nextI
	}
	if err := finalizePushCommand(&spec, positionals); err != nil {
		return pushCommandSpec{}, err
	}
	return spec, nil
}

// parsePushOption parses an option at index i of pushArgs, updating spec and returning the new index.
func parsePushOption(pushArgs []string, i int, spec *pushCommandSpec) (int, error) {
	arg := pushArgs[i]
	if arg == "--mirror" {
		return i, errors.New("git push --mirror rewrites every branch on the remote; push branches one by one")
	}
	if arg == "--all" || arg == "--branches" {
		spec.allBranches = true
		return i, nil
	}
	if arg == "--tags" {
		spec.tags = true
		return i, nil
	}
	if isDeleteFlag(arg) {
		spec.delete = true
		spec.skip = true
		return i, nil
	}
	return parsePushValueOption(pushArgs, i, spec)
}

// parsePushValueOption parses push options that consume a value (--repo, -o, --push-option, etc.).
func parsePushValueOption(pushArgs []string, i int, spec *pushCommandSpec) (int, error) {
	arg := pushArgs[i]
	if val, ok := strings.CutPrefix(arg, "--repo="); ok {
		spec.remote = val
		return i, nil
	}
	if arg == "--repo" {
		if i+1 >= len(pushArgs) {
			return i, errors.New("git push --repo requires a repository argument")
		}
		spec.remote = pushArgs[i+1]
		return i + 1, nil
	}
	if pushFlagTakesValue(arg) {
		if i+1 >= len(pushArgs) {
			return i, fmt.Errorf("git push %s requires an argument", arg)
		}
		return i + 1, nil
	}
	return i, nil
}

// isDeleteFlag reports whether a command-line flag denotes a delete push.
func isDeleteFlag(arg string) bool {
	if arg == "-d" || arg == "--delete" {
		return true
	}
	if strings.HasPrefix(arg, "--") || strings.HasPrefix(arg, "-o") {
		return false
	}
	return strings.ContainsRune(arg[1:], 'd')
}

// pushFlagTakesValue reports whether a push flag consumes the following argument as its value.
func pushFlagTakesValue(arg string) bool {
	return arg == "-o" || arg == "--push-option" || arg == "--receive-pack" || arg == "--exec"
}

// finalizePushCommand derives the remote and refspecs from positional arguments and flags.
func finalizePushCommand(spec *pushCommandSpec, positionals []string) error {
	if spec.allBranches && (spec.delete || spec.tags) {
		return errors.New("git push --all cannot be combined with --delete or --tags")
	}
	if spec.skip {
		return nil
	}
	if spec.allBranches {
		return finalizeAllBranchesPush(spec, positionals)
	}
	if len(positionals) == 0 {
		if spec.tags {
			spec.skip = true
		}
		return nil
	}
	spec.remote = positionals[0]
	refspecs, droppedTag := dropTagRefspecs(positionals[1:])
	if len(refspecs) == 0 && (spec.tags || droppedTag) {
		spec.skip = true
		return nil
	}
	spec.refspecs = refspecs
	return nil
}

// dropTagRefspecs drops each "tag <name>" pair from args and reports whether any tag pair was dropped.
func dropTagRefspecs(args []string) ([]string, bool) {
	var (
		refspecs []string
		dropped  bool
	)
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if args[i] == "tag" && i+1 < len(args) {
			dropped = true
			i++
			continue
		}
		refspecs = append(refspecs, args[i])
	}
	return refspecs, dropped
}

// finalizeAllBranchesPush validates positional arguments for a `git push --all` invocation.
func finalizeAllBranchesPush(spec *pushCommandSpec, positionals []string) error {
	if len(positionals) > 1 {
		return errors.New("git push --all cannot be combined with explicit refspecs")
	}
	if len(positionals) == 1 {
		spec.remote = positionals[0]
	}
	if spec.remote == "" {
		spec.remote = "origin"
	}
	return nil
}

// resolveOmittedPushRefspec resolves an omitted push refspec (and omitted remote) the way git
// does, via `git rev-parse --symbolic-full-name @{push}` in repoDir.
func resolveOmittedPushRefspec(ctx context.Context, repoDir, explicitRemote string) (string, string, error) {
	if !util.DirExists(repoDir) {
		return "", "", fmt.Errorf("repository directory %q does not exist", repoDir)
	}
	out, err := util.RunGit(ctx, repoDir, "rev-parse", "--symbolic-full-name", "@{push}")
	if err != nil {
		return "", "", fmt.Errorf("resolve @{push} in %q: %w", repoDir, err)
	}
	return parseSymbolicPushRef(out, repoDir, explicitRemote)
}

// parseSymbolicPushRef extracts the destination remote and branch from a `refs/remotes/<remote>/<branch>` ref.
func parseSymbolicPushRef(out, repoDir, explicitRemote string) (string, string, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(out), "refs/remotes/")
	if !ok {
		return "", "", fmt.Errorf("unexpected @{push} ref %q in %q", out, repoDir)
	}
	if explicitRemote != "" && strings.HasPrefix(rest, explicitRemote+"/") {
		branch := strings.TrimPrefix(rest, explicitRemote+"/")
		if branch == "" {
			return "", "", fmt.Errorf("empty branch in @{push} ref %q in %q", out, repoDir)
		}
		return explicitRemote, branch, nil
	}
	pushRemote, pushBranch, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || pushRemote == "" || pushBranch == "" {
		return "", "", fmt.Errorf("unexpected @{push} ref %q in %q", out, repoDir)
	}
	if explicitRemote != "" {
		return explicitRemote, pushBranch, nil
	}
	return pushRemote, pushBranch, nil
}

// listAllLocalBranches lists local branches under refs/heads in repoDir via git for-each-ref,
// failing closed when none exist or when the count exceeds MaxPushAllBranches.
func listAllLocalBranches(ctx context.Context, repoDir string) ([]string, error) {
	if !util.DirExists(repoDir) {
		return nil, fmt.Errorf("repository directory %q does not exist", repoDir)
	}
	countArg := fmt.Sprintf("--count=%d", MaxPushAllBranches+1)
	out, err := util.RunGit(ctx, repoDir, "for-each-ref", countArg, "--format=%(refname)", "refs/heads")
	if err != nil {
		return nil, fmt.Errorf("list local branches for git push --all in %q: %w", repoDir, err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	branches := make([]string, 0, min(len(lines), MaxPushAllBranches+1))
	for i := 0; i < len(lines) && i <= MaxPushAllBranches; i++ {
		name := strings.TrimPrefix(strings.TrimSpace(lines[i]), "refs/heads/")
		if name != "" {
			branches = append(branches, name)
		}
	}
	if len(branches) == 0 {
		return nil, fmt.Errorf("git push --all found no local branches in %q", repoDir)
	}
	if len(branches) > MaxPushAllBranches {
		return nil, fmt.Errorf("git push --all has more than %d local branches in %q; push branches one by one",
			MaxPushAllBranches, repoDir)
	}
	return branches, nil
}

// resolveDestinationBranches resolves destination branch names for the given refspecs.
func resolveDestinationBranches(ctx context.Context, repoDir string, refspecs []string) ([]string, error) {
	branches := make([]string, 0, len(refspecs))
	for i := 0; i < len(refspecs) && i < admissionMaxWords; i++ {
		branch, skip, err := classifyRefspec(refspecs[i])
		if err != nil {
			return nil, err
		}
		if skip || isLocalTagOnly(ctx, repoDir, refspecs[i]) {
			continue
		}
		if branch == "HEAD" || branch == "@" {
			if branch, err = resolveCurrentBranch(ctx, repoDir); err != nil {
				return nil, err
			}
		}
		branches = append(branches, branch)
	}
	return branches, nil
}

// classifyRefspec inspects a git refspec to extract the target branch or skip indicator.
func classifyRefspec(refspec string) (branch string, skip bool, err error) {
	spec := strings.TrimPrefix(strings.TrimSpace(refspec), "+")
	if err := validatePushRefspec(spec, refspec); err != nil {
		return "", false, err
	}
	src, dst, hasColon := strings.Cut(spec, ":")
	if hasColon && src == "" {
		return "", true, nil
	}
	target := src
	if hasColon && dst != "" {
		target = dst
	}
	if strings.HasPrefix(src, "refs/tags/") || strings.HasPrefix(target, "refs/tags/") {
		return "", true, nil
	}
	return trimBranchRefPrefix(target, refspec)
}

// validatePushRefspec rejects empty, wildcard, pattern, or negative git push refspecs.
func validatePushRefspec(spec, raw string) error {
	if spec == "" || spec == ":" {
		return fmt.Errorf("empty git push refspec %q", raw)
	}
	if strings.ContainsAny(spec, "*?['\"$") || strings.HasPrefix(spec, "^") {
		return fmt.Errorf("wildcard git push refspec %q is not supported; push branches one by one", raw)
	}
	return nil
}

// trimBranchRefPrefix strips git ref prefixes (refs/heads/, refs/for/) from the target.
func trimBranchRefPrefix(target, refspec string) (string, bool, error) {
	switch {
	case strings.HasPrefix(target, "refs/heads/"):
		target = strings.TrimPrefix(target, "refs/heads/")
	case strings.HasPrefix(target, "refs/for/"):
		target = strings.TrimPrefix(target, "refs/for/")
	case strings.HasPrefix(target, "refs/"):
		return "", false, fmt.Errorf("unsupported destination ref %q", target)
	}
	if target == "" {
		return "", false, fmt.Errorf("empty destination branch in refspec %q", refspec)
	}
	return target, false, nil
}

// isLocalTagOnly reports whether an unqualified refspec's source refers to a local git tag
// without a matching local branch.
func isLocalTagOnly(ctx context.Context, repoDir, rawRefspec string) bool {
	if strings.Contains(rawRefspec, "refs/") || !util.DirExists(repoDir) {
		return false
	}
	spec := strings.TrimPrefix(strings.TrimSpace(rawRefspec), "+")
	src, _, _ := strings.Cut(spec, ":")
	if src == "" || src == "HEAD" || src == "@" {
		return false
	}
	if _, err := util.RunGit(ctx, repoDir, "show-ref", "--verify", "--quiet", "refs/tags/"+src); err != nil {
		return false
	}
	_, headErr := util.RunGit(ctx, repoDir, "show-ref", "--verify", "--quiet", "refs/heads/"+src)
	return headErr != nil
}

// resolveCurrentBranch reads the current checked-out branch in repoDir via symbolic-ref.
func resolveCurrentBranch(ctx context.Context, repoDir string) (string, error) {
	if !util.DirExists(repoDir) {
		return "", fmt.Errorf("repository directory %q does not exist", repoDir)
	}
	branch, err := util.RunGit(ctx, repoDir, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil {
		return "", fmt.Errorf("resolve current branch in %q: %w", repoDir, err)
	}
	if branch == "" || branch == "HEAD" {
		return "", fmt.Errorf("detached HEAD in %q", repoDir)
	}
	return branch, nil
}

// resolvePushRemoteAndForge identifies the remote network details, target forge kind, and any
// non-blocking manifest notice.
func resolvePushRemoteAndForge(ctx context.Context, repoDir, remoteName string) (util.GitRemote, config.Forge, string, error) {
	if !util.DirExists(repoDir) {
		return util.GitRemote{}, "", "", fmt.Errorf("repository directory %q does not exist", repoDir)
	}
	remote, err := util.ReadGitPushRemote(ctx, repoDir, remoteName)
	if err != nil {
		return util.GitRemote{}, "", "", err
	}
	forgeKind, notice, err := resolvePushForge(ctx, repoDir, remote)
	if err != nil {
		return util.GitRemote{}, "", notice, err
	}
	return remote, forgeKind, notice, nil
}

// resolvePushForge resolves the forge kind from manifest declaration or remote hostname,
// retaining usable declarations with a notice when unrelated manifest fields cannot be decoded.
// An unknown host without a usable declaration is refused rather than assigned a guessed forge.
func resolvePushForge(ctx context.Context, repoDir string, remote util.GitRemote) (config.Forge, string, error) {
	declared, err := declaredManifestForge(ctx, repoDir)
	var notice string
	if err != nil {
		notice = fmt.Sprintf("git push target resolution: %v; using repository.forge declaration %s", err, declared)
		if declared == "" {
			notice = fmt.Sprintf("git push target resolution: %v; falling back to remote host %s", err, remote.Host)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", notice, err
		}
	}
	if declared == "" && isForgejoHost(remote.Host) {
		return config.ForgeForgejo, notice, nil
	}
	forgeKind, forgeErr := config.RepositoryForge(declared, remote.Host)
	return forgeKind, notice, forgeErr
}

// declaredManifestForge reads the forge declared in .standards.yaml if present through the
// structural decoder and a forge-only projection so unrelated policy types cannot block it.
func declaredManifestForge(ctx context.Context, repoDir string) (config.Forge, error) {
	manifestPath := filepath.Clean(filepath.Join(repoDir, config.ManifestFileName))
	data, err := readPushManifest(ctx, manifestPath, contextopt.ReadSnapshot)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", manifestPath, err)
	}
	declared, err := decodePushManifestForge(data)
	if err != nil {
		return declared, fmt.Errorf("read %s: %w", manifestPath, err)
	}
	return declared, nil
}

// isForgejoHost checks whether a hostname indicates a Forgejo or Codeberg host.
func isForgejoHost(host string) bool {
	return host == "codeberg.org" || strings.HasPrefix(host, "forgejo.") || strings.Contains(host, ".forgejo.")
}

// judgeScope verifies a systemd-run scope wrapper and checks live host memory and swap readings
// through internal/admission (order engine-hook-build-scope-gate-20261027).
func (c *admissionCheck) judgeScope(shape, label string, missing []string) string {
	if len(missing) > 0 {
		return refusal("HISS", fmt.Sprintf("heavy step systemd-run scope incomplete for %s: missing %s; "+
			"run: systemd-run --user --scope -p MemoryHigh=8G --expand-environment=no <command>, "+
			"PRAETOR_ADMIT_EXECUTORS=<executor list> praetorctl admit --label %s -- <command>, or "+
			"praetorctl admit --local --label %s -- <command> (docs/guides/admission.md)",
			shape, strings.Join(missing, ", "), label, label))
	}
	stats, err := c.readHost()
	if err != nil {
		return refusal("HISS", fmt.Sprintf("heavy step systemd-run scope host reading failed for %s: %v (docs/guides/admission.md)", shape, err))
	}
	policy := admission.HostCappedPolicy(stats)
	policy.MaxLoad1 = 0
	verdict := admission.Judge(stats, policy)
	if !verdict.Admit {
		return refusal("HISS", fmt.Sprintf("heavy step systemd-run scope refused for %s: %s (readings: %s; docs/guides/admission.md)",
			shape, verdict.Reason, admission.ReadingsText(stats)))
	}
	return ""
}

// missingScopeArgs returns the required systemd-run scope arguments absent from args
// (order engine-hook-build-scope-gate-20261027).
func missingScopeArgs(args []string) []string {
	user, scope, memHigh, noExpand := false, false, false, false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		switch args[i] {
		case "--user":
			user = true
		case "--scope":
			scope = true
		case "--expand-environment=no":
			noExpand = true
		default:
			if hasMemoryHighArg(args[i], args, i) {
				memHigh = true
			}
		}
	}
	var missing []string
	if !user {
		missing = append(missing, "--user")
	}
	if !scope {
		missing = append(missing, "--scope")
	}
	if !memHigh {
		missing = append(missing, "MemoryHigh")
	}
	if !noExpand {
		missing = append(missing, "--expand-environment=no")
	}
	return missing
}

func hasMemoryHighArg(arg string, args []string, index int) bool {
	if hasMemoryHighValue(strings.TrimPrefix(arg, "-p")) || hasMemoryHighValue(strings.TrimPrefix(arg, "--property=")) {
		return true
	}
	return (arg == "-p" || arg == "--property") && index+1 < len(args) && hasMemoryHighValue(args[index+1])
}

func hasMemoryHighValue(prop string) bool {
	val, ok := strings.CutPrefix(prop, "MemoryHigh=")
	return ok && val != ""
}

// jobCapRefusal refuses a heavy step whose -j/--jobs flag exceeds floor(cores/divisor) or is
// unbounded (order engine-hook-build-scope-gate-20261027).
func (c *admissionCheck) jobCapRefusal(shape string, args []string) string {
	raw, bare, found := findJobsArg(args)
	if !found {
		return ""
	}
	cores := max(c.numCPU(), 1)
	limit := max(cores/c.divisor, 1)
	if bare {
		return refusal("HISS", fmt.Sprintf("heavy step job count unbounded for %s: bare %s on %d cores (limit %d, cores/%d); "+
			"pass -j%d or lower (docs/guides/admission.md)", shape, raw, cores, limit, c.divisor, limit))
	}
	jobs, err := strconv.Atoi(raw)
	if err != nil || jobs < 1 || jobs > limit {
		return refusal("HISS", fmt.Sprintf("heavy step job count above cap for %s: %s jobs on %d cores (limit %d, cores/%d); "+
			"pass -j%d or lower (docs/guides/admission.md)", shape, raw, cores, limit, c.divisor, limit))
	}
	return ""
}

func findJobsArg(args []string) (value string, bare bool, found bool) {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if args[i] == "--" {
			return "", false, false
		}
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		if value, bare, found := parseJobsToken(args[i], next); found {
			return value, bare, true
		}
	}
	return "", false, false
}

func parseJobsToken(arg, next string) (value string, bare bool, found bool) {
	if arg == "-j" || arg == "--jobs" {
		if allDigits(next) {
			return next, false, true
		}
		return arg, true, true
	}
	if rest, ok := strings.CutPrefix(arg, "--jobs="); ok {
		if rest == "" {
			return "--jobs", true, true
		}
		return rest, false, true
	}
	if strings.HasPrefix(arg, "-j") && allDigits(arg[2:]) {
		return arg[2:], false, true
	}
	return "", false, false
}

func allDigits(text string) bool {
	if text == "" || len(text) > 16 {
		return false
	}
	for i := 0; i < len(text) && i < 16; i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

// shape returns the matched part of the first shape the command matches.
func (c *admissionCheck) shape(name string, args []string) (string, bool) {
	text := strings.Join(append([]string{name}, args[:min(len(args), admissionShapeWords)]...), " ")
	for index := 0; index < len(c.shapes) && index < len(builtinHeavyShapes)+config.MaxAdmissionCommands; index++ {
		if match := c.shapes[index].FindString(text); match != "" {
			return strings.TrimSpace(match), true
		}
	}
	return "", false
}

// skipPrelude returns the index of the first word that is neither a variable assignment nor a
// shell keyword that may stand before a command name.
func skipPrelude(words []string) int {
	i := 0
	for i < len(words) && i < admissionMaxWords && (assignmentWord.MatchString(words[i]) || slices.Contains(admissionPrelude, words[i])) {
		i++
	}
	return i
}

// advanceOptionWord checks for options or terminator and advances the index if a value is consumed.
func advanceOptionWord(word string, j int, spec wrapperSpec) (newJ int, done bool, isOpt bool) {
	if word == "--" {
		return j, true, true
	}
	if strings.HasPrefix(word, "-") && len(word) > 1 {
		if slices.Contains(spec.values, word) {
			j++
		}
		return j, false, true
	}
	return j, false, false
}

// commandAfter returns the index of the command a wrapper at index i runs: past its options,
// the values they take, assignments and its positional words.
func commandAfter(words []string, i int, spec wrapperSpec) int {
	positional, optionsDone := spec.positional, false
	j := i + 1
	for ; j < len(words) && j < admissionMaxWords; j++ {
		word := words[j]
		if !optionsDone {
			var isOpt bool
			j, optionsDone, isOpt = advanceOptionWord(word, j, spec)
			if isOpt {
				continue
			}
		}
		switch {
		case assignmentWord.MatchString(word):
		case positional > 0:
			positional--
		default:
			return j
		}
	}
	return j
}

// commandName is the base name of a command word, without a Windows .exe suffix.
func commandName(word string) string {
	return strings.TrimSuffix(path.Base(strings.ReplaceAll(word, `\`, "/")), ".exe")
}

// stepLabel names the step for `praetorctl admit --label`: the command and the last word of a
// shape that spans more than one word (go-test, git-push), or else the command and its first
// plain argument (make-verify-all).
func stepLabel(name, shape string, args []string) string {
	if words := strings.Fields(shape); len(words) > 1 && labelWord.MatchString(words[len(words)-1]) {
		return name + "-" + words[len(words)-1]
	}
	for index := 0; index < len(args) && index < admissionShapeWords; index++ {
		if labelWord.MatchString(args[index]) {
			return name + "-" + args[index]
		}
		if !strings.HasPrefix(args[index], "-") {
			break
		}
	}
	return name
}

// admissionRefusal names the heavy step and the remote or local admitted forms of the command.
func admissionRefusal(shape, label string) string {
	isolated := ""
	if gitPushPattern.MatchString(shape) {
		isolated = "; in a worktree-isolated session where git under a launcher is refused, run: " +
			admissionLabelEnv + "=" + label + " git push ... (live host judgment; retry under pressure)"
	}
	return refusal("HISS", "heavy step needs host admission: "+shape+
		"; run: PRAETOR_ADMIT_EXECUTORS=<executor list> praetorctl admit --label "+label+" -- <command> "+
		"or praetorctl admit --local --label "+label+" -- <command>, in background; "+
		"admit waits for memory, swap and load headroom"+isolated+" (docs/guides/admission.md)")
}
