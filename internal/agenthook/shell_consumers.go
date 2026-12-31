// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// A here-document is data only when every program that can receive its text reads it as data. The
// lists below name those programs. Any other name, a shell, a wrapper or a word that the reader
// cannot tell, has the text read as commands. So has an interpreter: its program can start a shell,
// as os.system does. The Python guard holds the same lists
// (TestPythonGuardCarriesTheShellInputLists).

// shellDataPrograms read their input and their words as data.
var shellDataPrograms = strings.Fields("[ [[ : base64 break case cat cd chmod cmp column comm continue cp curl cut date dd diff done" +
	" echo egrep envsubst esac exit false fgrep fi file fmt fold for grep head hexdump install join" +
	" jq ln ls md5sum mkdir mv nl od paste pbcopy printf pwd return rev rg rm rmdir select set" +
	" sha1sum sha256sum sha512sum shift sleep sort stat tac tail tee test touch tr true uniq unset" +
	" wait wc wl-copy xclip xxd } declare export local readonly typeset" +
	" basename dirname mktemp readlink realpath")

// shellDataSubcommands are the subcommands behind which git and gh read a document as data: others run what they read.
var shellDataSubcommands = map[string][]string{
	"git": strings.Fields("add am apply blame branch cat-file check-attr check-ignore checkout clone commit" +
		" commit-tree config describe diff fetch grep hash-object init interpret-trailers log" +
		" ls-files merge mktag notes patch-id pull push remote reset restore rev-list rev-parse" +
		" shortlog show stash status stripspace switch symbolic-ref tag update-index update-ref" +
		" worktree"),
	"gh": strings.Fields("api auth cache gist issue label pr project release repo ruleset run search secret variable workflow"),
}

// shellRunningOptions are the options with which a program of the lists runs another program over what it reads.
var shellRunningOptions = map[string]*regexp.Regexp{
	"git":     regexp.MustCompile(`^(?:-[A-Za-z]*O|--op)`),
	"install": regexp.MustCompile(`^--strip-`),
	"rg":      regexp.MustCompile(`^--pre`),
	"sort":    regexp.MustCompile(`^--co`),
}

var (
	shellGlobalValueOptions = strings.Fields("-C -c --git-dir --work-tree --namespace --config-env --attr-source -R --repo --hostname")
	// shellOpeners and shellClosers open and close a construct. A document inside one, or piped into one, can reach any of its
	// commands, and every command then counts.
	shellOpeners = strings.Fields("{ case for if select until while")
	shellClosers = strings.Fields("} done esac fi")
	// shellRedirectors move text in ways the reader does not follow, wherever they stand.
	shellRedirectors = strings.Fields("alias coproc exec function hash")
	shellReaders     = []string{"grep"}
	shellAppenders   = []string{"parallel", "xargs"}
	// shellListed are the words whose presence has the commands listed although no here-document waits.
	shellListed = []string{"parallel", "xargs", "eval", "alias"}
	// shellPlainEditors never run their input as commands, beside shellDataPrograms.
	shellPlainEditors = strings.Fields("code emacs nano nvim vi vim")
	// shellMessageSubcommands keep the editor closed where a message or a message file is given.
	shellMessageSubcommands = []string{"commit", "merge", "notes", "tag"}
	// shellTextPrograms print or search the words they get: "git commit" behind one of them runs nothing.
	shellTextPrograms = strings.Fields("echo egrep fgrep grep printf rg")
	// shellScriptPrograms run the text behind -c as commands.
	shellScriptPrograms = strings.Fields("ash bash busybox dash fish flock ksh mksh runuser script sh su zsh")
	// shellInputWrappers are the wrappers of admissionWrappers that hand their input to the program they start.
	shellInputWrappers = strings.Fields("builtin chrt command env ionice nice nohup setsid stdbuf taskset time timeout")
)

var (
	// shellInterpreterPattern names programs whose own language is no shell text: it is read a second time, with > and < as signs
	// like others.
	shellInterpreterPattern = regexp.MustCompile(`^(?:(?:python|perl|ruby)[0-9.]*|node(?:js)?|bun|deno)$`)
	// shellStdinOption matches an option in front of the bare - that has an interpreter read its program from the input. Its
	// blanks are written out: \s of RE2 holds ASCII alone and \s of Python's re every Unicode blank.
	shellStdinOption = regexp.MustCompile(`^(?:--?[^ \t\n-][^ \t\n]*)$`)
	// shellEditorSet matches a word that sets the editor of git, without its quotes: a git setting, or a variable whose name ends in
	// EDITOR or VISUAL. shellEditorSetting is the name of such a setting where the next word is its value.
	shellEditorSet = regexp.MustCompile(`^(?:--config-env=)?` +
		`(?i:(?:[A-Za-z_][A-Za-z0-9_]*)?EDITOR|VISUAL|core\.editor|sequence\.editor)=((?s:.*))$`)
	shellEditorSetting = regexp.MustCompile(`^(?i:(?:core|sequence)\.editor)$`)
	// shellScriptName finds what can be the name of a file in the text of a script.
	shellScriptName = regexp.MustCompile(`[^ \t\n;&|()<>\x60=\x22\x27\\]+`)
	// shellMessageGiven matches the options that keep the editor of shellMessageSubcommands closed, shellEditorAsked the ones that
	// open it all the same.
	shellMessageGiven = regexp.MustCompile(`^(?:-[A-Za-z]*[mFC]|--(?:message|file|reuse-message|no-edit))`)
	shellEditorAsked  = regexp.MustCompile(`^(?:-[A-Za-z]*[ec]|--(?:ed|reed))`)
	// xargs -I and -i put the input where the mark stands and append nothing, unless -n, -L or -l take the place of that mode.
	// -n1 keeps it.
	shellXargsReplace = regexp.MustCompile(`^(?:-[0prtx]*[Ii]|--replace=?)(.*)`)
	shellXargsAppend  = regexp.MustCompile(`^(?:-[0prtx]*[Ll]|-n[^1]|-n1.|--max-l|--max-a[a-z]*=(?:[^1]|1.))`)
	shellScriptOption = regexp.MustCompile(`^(?:-[A-Za-z]*c[A-Za-z]*)$`)
	// shellXargsTakes matches an option of xargs that takes the next word, which is then no program.
	shellXargsTakes = regexp.MustCompile(`^(?:-[0prtox]*[adEILnPs]|--(?:arg-file|delimiter|max-args|max-procs|max-chars))$`)
	// shellSortOutput matches the option of sort that names its output in the next word, shellSortAttached the one that holds it.
	shellSortOutput   = regexp.MustCompile(`^(?:-[a-zA-Z]*o|--output)$`)
	shellSortAttached = regexp.MustCompile(`^(?:-[a-zA-Z]*o|--output=)(.+)$`)
	// shellTakesValue matches an option of git commit that takes the next word as its value.
	shellTakesValue = regexp.MustCompile(`^(?:-[A-Za-z]*[mFCct]|--(?:message|file|reuse-message|reedit-message|author|date))$`)
	// A document inside a substitution is data only where the substitution is one whole operand of such an option of git or gh.
	// $_ would hand that operand to the next command.
	shellMessageOption = regexp.MustCompile(`^(?:-[A-Za-z]*m|--(?:message|body|notes|title)=?)$`)
	shellFileOption    = regexp.MustCompile(`^(?:-[A-Za-z]*F)$`)
	shellLastArgument  = regexp.MustCompile(`\$\{?_(?:[^A-Za-z0-9_]|$)`)
	// shellDefines is what eval can define or redirect; a variable or substitution hides which.
	shellDefines = regexp.MustCompile(`\([ \t]*\)|\balias\b|\bfunction\b|\bexec\b|[$\x60]`)
	// shellEscaped matches the backslashes that the shell takes out behind a bare delimiter, before the receiver reads. A shell that
	// receives the text then reads a backslash in front of a dash as no character.
	shellEscaped = regexp.MustCompile(`\\([$\x60\\\n])`)
	// shellNoValue matches an option of git commit that takes no value: -- behind one ends the options.
	shellNoValue = regexp.MustCompile(`^(?:-[aeiopqsv]+|--(?:all|amend|edit|no-edit|quiet|signoff|verbose))$`)
	// Arithmetic and tests hold no command: their signs are no redirections or list operators.
	shellArithmeticSpan = regexp.MustCompile(`\$?\(\([A-Za-z0-9_+*/% \t=<>!?:$-]*\)\)`)
	shellConditionSpan  = regexp.MustCompile(`^\[\[[ \t][^\n\x60()\[\]]*[ \t]\]\]`)
	// shellRedefinesGit finds a text that gives git another meaning, so that its quoted words are more than data.
	shellRedefinesGit = regexp.MustCompile(`\bgit[ \t]*\([ \t]*\)|\b(alias|function)([ \t]+-[-A-Za-z]*)*[ \t]+git\b` +
		`|\balias[ \t][^\n;&|]*[ \t]git=|\bBASH_ALIASES\[git\]`)
	shellQuoteSigns = strings.NewReplacer(`"`, "", "'", "")
	// shellUnquoted takes quotes and escapes out of a word, as the shell does before a program gets it.
	shellUnquoted = strings.NewReplacer(`"`, "", "'", "", `\`, "")
)

// shellTokenPattern reads one sign or a piece of a word of a skeleton. Its groups are the token kinds below, in their order.
var shellTokenPattern = regexp.MustCompile(`(?P<blank>[ \t]+)|(?P<sub>\$\(|<\(|>\()|(?P<tick>\x60)|(?P<group>\()|(?P<close>\))` +
	`|(?P<redirect>&>>?|<<<|<<-?|>>|>\||<>|>&|<&|<|>)|(?P<list>&&|\|\||;;&?|;&|;|&|\n)` +
	`|(?P<pipe>\|&?)|(?P<word>[^ \t\n;&|()<>\x00\x60$]+|\$)|(?P<join>\x00+)`)

const (
	shellTokenBlank = iota + 1
	shellTokenSub
	shellTokenTick
	shellTokenGroup
	shellTokenClose
	shellTokenRedirect
	shellTokenList
	shellTokenPipe
	shellTokenWord
	shellTokenJoin // the mark of a joined line
)

// How an option of a wrapper goes on (shellOptionValue).
const (
	shellNextWord    = "next"
	shellSplitString = "split"
)

// shellScanned is told of each counted step of the reader and its size. The size is one for a word asked whether it stands in front
// of a command name ("front") and for a frame that closes ("close"). It is the bytes of the opening sign for a group or substitution
// in the command list ("list"), the names a copy is made from ("copy"), and the bytes of the text for the other steps: "script" is a
// word of eval or behind the -c of a shell, "commit" is the text of a command searched for a git
// call, "program" a word read for the name of its program. It does nothing: only the tests of the reader's work replace it.
var shellScanned = func(string, int) {}

// shellPrefixWord tells whether word stands in front of a command name: an assignment or a reserved word.
func shellPrefixWord(word string) bool {
	shellScanned("front", 1)
	// -p stands there behind time.
	return word == "{" || word == "time" || word == "-p" || assignmentWord.MatchString(word) || slices.Contains(admissionPrelude, word)
}

// shellCommandWord returns the word that names the program, behind assignments and reserved words, and its place.
func shellCommandWord(words []string) (string, int) {
	for i, word := range words {
		if !shellPrefixWord(word) {
			return word, i
		}
	}
	return "", len(words)
}

// shellProgramName is the base name of the program, empty for a name that a substitution builds.
func shellProgramName(words []string) string {
	word, _ := shellCommandWord(words)
	shellScanned("program", len(word))
	if strings.Contains(word, "$(") || strings.Contains(word, "`") {
		return ""
	}
	return word[strings.LastIndexByte(word, '/')+1:]
}

// shellBare is the name a word calls, without quotes, a leading backslash and folders.
func shellBare(word string) string {
	name := strings.TrimLeft(shellQuoteSigns.Replace(word), `\`)
	return name[strings.LastIndexByte(name, '/')+1:]
}

// shellWrapperValues are the options of a wrapper that take a value of their own. With -a, env names the program it starts.
func shellWrapperValues(name string) []string {
	values := admissionWrappers[name].values
	if name == "env" {
		return append(slices.Clone(values), "-a", "--argv0")
	}
	return values
}

// shellOptionValue says how an option of a wrapper goes on: its value is the next word, or env splits a string.
func shellOptionValue(name, arg string) string {
	if strings.HasPrefix(arg, "--") {
		return shellLongOptionValue(name, arg)
	}
	values := shellWrapperValues(name)
	for end := 2; end <= len(arg); end++ {
		letter := arg[end-1 : end]
		if name == "env" && letter == "S" {
			return shellSplitString
		}
		if slices.Contains(values, "-"+letter) {
			if end == len(arg) {
				return shellNextWord
			}
			return ""
		}
	}
	return ""
}

// shellLongOptionValue is shellOptionValue for a long option, which may be cut short.
func shellLongOptionValue(name, arg string) string {
	if name == "env" && strings.HasPrefix(arg, "--s") {
		return shellSplitString
	}
	if strings.Contains(arg, "=") || len(arg) < 3 {
		return ""
	}
	if slices.ContainsFunc(shellWrapperValues(name), func(value string) bool { return strings.HasPrefix(value, arg) }) {
		return shellNextWord
	}
	return ""
}

// shellBehindWrapper returns the words of the program that the wrapper called name starts, or none.
func shellBehindWrapper(name string, args []string) []string {
	skip, positional := false, admissionWrappers[name].positional
	for i, arg := range args {
		option := ""
		if strings.HasPrefix(arg, "-") {
			option = shellOptionValue(name, arg)
		}
		switch {
		case skip:
			skip = false
		case option == shellSplitString:
			return args[i:]
		case option != "":
			skip = true
		case strings.HasPrefix(arg, "-") || assignmentWord.MatchString(arg):
		case positional > 0:
			positional--
		default:
			return args[i:]
		}
	}
	return nil
}

// shellUnwrapped returns the words of the program that reads the input, behind nice, timeout and their like.
func shellUnwrapped(words []string) []string {
	for range words {
		name := shellProgramName(words)
		if !slices.Contains(shellInputWrappers, name) {
			break
		}
		_, at := shellCommandWord(words)
		rest := shellBehindWrapper(name, words[at+1:])
		if len(rest) == 0 {
			break
		}
		words = rest
	}
	return words
}

// shellSubcommand returns the first word of git or gh that is no option and no value of a global option.
func shellSubcommand(args []string) string {
	before := ""
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") && !slices.Contains(shellGlobalValueOptions, before) {
			return arg
		}
		before = arg
	}
	return ""
}

// shellRunsWhatItReads tells whether an option has a listed program run another program.
func shellRunsWhatItReads(name string, args []string) bool {
	options, runs := shellRunningOptions[name]
	return runs && slices.ContainsFunc(args, options.MatchString)
}

// shellReadsData tells whether the command takes a text as data and never runs it.
func shellReadsData(words []string) bool {
	words = shellUnwrapped(words)
	word, at := shellCommandWord(words)
	name := shellProgramName(words)
	if word == "" {
		return true
	}
	args := words[at+1:]
	if shellRunsWhatItReads(name, args) {
		return false
	}
	if subcommands, ok := shellDataSubcommands[name]; ok {
		alias := slices.ContainsFunc(args, func(arg string) bool { return strings.Contains(arg, "alias.") })
		return !alias && slices.Contains(subcommands, shellSubcommand(args))
	}
	return slices.Contains(shellDataPrograms, name)
}

// shellInterprets tells whether the command starts an interpreter that can read its input. Behind a program that this reader does
// not know, as in docker exec c python3 -u -, the name of one counts before a bare - with nothing but options between them, or behind
// run. So a host, a search word or an operand of that name counts for nothing: ssh node -- bash -s, ps -C node -o pid.
func shellInterprets(words []string) bool {
	if shellReadsData(words) || shellLooksUp(words) {
		return false
	}
	inner := shellUnwrapped(words)
	// From the end, so that every word is read once: signed says that options and a bare - follow.
	signed := false
	for at := len(inner) - 1; at >= 0; at-- {
		called := at == 0 || inner[at-1] == "run" || signed
		if called && shellInterpreterPattern.MatchString(shellBare(inner[at])) {
			return true
		}
		signed = inner[at] == "-" || signed && shellStdinOption.MatchString(inner[at])
	}
	return false
}

// shellLooksUp tells whether the command only asks where a program is, as command -v does.
func shellLooksUp(words []string) bool {
	return len(words) > 1 && words[0] == "command" && (words[1] == "-v" || words[1] == "-V")
}

// editorValues returns every value that a word, or two words of a command, set the editor of git to, without quotes.
func (l *commandList) editorValues() []string {
	var values []string
	for _, word := range l.texts {
		if found := shellEditorSet.FindStringSubmatch(shellUnquoted.Replace(word)); found != nil {
			values = append(values, found[1])
		}
	}
	for _, simple := range l.all {
		for i := 1; i < len(simple.words); i++ {
			if shellEditorSetting.MatchString(shellUnquoted.Replace(simple.words[i-1])) {
				values = append(values, shellUnquoted.Replace(simple.words[i]))
			}
		}
	}
	return values
}

// shellRunningEditors returns the programs that the values of an editor setting start, without the plain editors.
func shellRunningEditors(values []string) []string {
	var running []string
	for _, value := range values {
		for _, part := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune(";&|\n", r) }) {
			fields := strings.Fields(part)
			name := shellBare(shellProgramName(shellUnwrapped(fields)))
			if name != "" && !slices.Contains(shellPlainEditors, name) && !slices.Contains(shellDataPrograms, name) {
				running = append(running, name)
			}
		}
	}
	return running
}

// shellStartsEditor tells whether the command is a git call that can open an editor, which then gets its input.
func shellStartsEditor(words []string) bool {
	words = shellUnwrapped(words)
	if shellBare(shellProgramName(words)) != "git" {
		return false
	}
	name := shellSubcommand(words[1:])
	if name == "" {
		return false
	}
	rest := words[slices.Index(words[1:], name)+1:]
	message := slices.Contains(shellMessageSubcommands, name)
	quiet := message && slices.ContainsFunc(rest, shellMessageGiven.MatchString)
	return !quiet || slices.ContainsFunc(rest, shellEditorAsked.MatchString)
}

// shellNamed is a file as two of its names compare: without quotes and a leading ./ folder.
func shellNamed(word string) string {
	return strings.TrimPrefix(shellQuoteSigns.Replace(word), "./")
}

// redirected returns the targets that the redirections of the command write: >&2 copies a descriptor and writes no file.
func (s shellSimple) redirected() []string {
	var files []string
	for _, target := range s.into {
		if strings.Contains(target.sign, ">") && (target.sign != ">&" || !allDigits(target.word)) {
			files = append(files, target.word)
		}
	}
	return files
}

// written returns the files that the command writes: targets of >, the words of tee and the of= of dd.
func (s shellSimple) written() []string {
	words := shellUnwrapped(s.words)
	files := s.redirected()
	name := shellBare(shellProgramName(words))
	if name == "tee" {
		files = append(files, words[1:]...)
	}
	if len(words) > 0 {
		files = append(files, shellWrittenOperands(name, words[1:])...)
	}
	for _, word := range words {
		if output, found := strings.CutPrefix(shellNamed(word), "of="); found {
			files = append(files, output)
		}
	}
	var names []string
	for _, file := range files {
		if name := shellNamed(file); !strings.HasPrefix(file, "-") && name != "/dev/null" {
			names = append(names, name)
		}
	}
	return names
}

// shellWrittenOperands returns the files that a program writes by its operands: a copy, a sorted or a unique text.
func shellWrittenOperands(name string, args []string) []string {
	operands := slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return strings.HasPrefix(arg, "-") && arg != "-" })
	switch name {
	case "cp", "install", "ln", "mv":
		return append(operands[min(1, len(operands)):], shellInsideOperands(args, operands)...)
	case "uniq":
		return operands[min(1, len(operands)):]
	case "sort":
		var files []string
		for i, arg := range args {
			if shellSortOutput.MatchString(arg) && i+1 < len(args) {
				files = append(files, args[i+1])
			}
			// -oinfo ends in an o as well: both readings count.
			if found := shellSortAttached.FindStringSubmatch(arg); found != nil {
				files = append(files, found[1])
			}
		}
		return files
	}
	return nil
}

// shellInsideOperands returns the names that a copy gets inside a folder. Each operand can be the folder, as -t names it, so each
// name is one inside each other.
func shellInsideOperands(args, operands []string) []string {
	folders := slices.Clone(operands[:min(8, len(operands))])
	for _, arg := range args {
		if folder, found := strings.CutPrefix(arg, "--target-directory="); found {
			folders = append(folders, folder)
		} else if strings.HasPrefix(arg, "-t") && len(arg) > 2 {
			folders = append(folders, arg[2:])
		}
	}
	var inside []string
	for _, folder := range folders[:min(16, len(folders))] {
		for _, operand := range operands[:min(8, len(operands))] {
			inside = append(inside, strings.TrimRight(folder, "/")+"/"+shellBare(operand))
		}
	}
	return inside
}

// mentions returns the words and inputs of the command, cut at blanks, as file names compare.
func (s shellSimple) mentions() []string {
	words := slices.Clone(s.words)
	for _, target := range s.into {
		if target.sign == "<" {
			words = append(words, target.word)
		}
	}
	fields := strings.FieldsFunc(strings.Join(words, " "), func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
	var names []string
	for _, field := range fields {
		names = append(names, shellNamed(field))
		if _, value, found := strings.Cut(field, "="); found {
			names = append(names, shellNamed(value))
		}
	}
	return names
}

// shellQuoted matches a quoted word without a substitution, whose only expansions are plain names: one word whatever they hold.
const shellQuoted = `(?:'[^']*'|\x22(?:[^\x22$\x60\\]|\\[^\n]|\$[A-Za-z_]|\$\{[A-Za-z_][A-Za-z0-9_]*\})*\x22)`

// shellPlainCommit matches a text that is one git commit and nothing else, which needs no scan: each option in front of -- is on the list
// and holds what it takes, and what stands behind -- names paths. It alone may hold a glob there, or a here-string as the text of its
// message. A brace list is out: the letters of {Z..a} hold a backslash and a backquote, which the shell reads again.
var shellPlainCommit = regexp.MustCompile(`^git(?: +-C +(?:` + shellQuoted + `|[A-Za-z0-9_./][A-Za-z0-9_./-]*))? +commit(?: +(?:-[aioqsvS]+` +
	`|--(?:all|allow-empty|amend|dry-run|gpg-sign|include|no-edit|only|quiet|signoff|verbose)` +
	`|(?:-[aioqsv]*[mFC] +|--(?:message|file|reuse-message|author|date|trailer)(?:=| +))` +
	`(?:` + shellQuoted + `|[A-Za-z0-9_./:,@%+=-]+` +
	`|\x22\$\(cat <<< ?(?:'[^']*'|\x22[^\x22$\x60\\]*\x22)\)\x22)` +
	`|-[aioqsv]*m(?:'[^']+'|\x22[^\x22$\x60\\]+\x22)|[A-Za-z0-9_./][A-Za-z0-9_./:,@%+=-]*))*` +
	`(?: +--(?: +(?:[\[\]A-Za-z0-9_./:,@%+=*?-]|\$[A-Za-z_]|` + shellQuoted + `|\x22\$(?:@` +
	`|\{[A-Za-z_][A-Za-z0-9_]*\[@\]\})\x22)+)*)?[ \n]*$`)

// shellEndsOptions tells whether -- ends the options of git: behind a word that takes no value.
func shellEndsOptions(words []string) bool {
	for i := 1; i < len(words); i++ {
		before := words[i-1]
		if words[i] == "--" && (!strings.HasPrefix(before, "-") || strings.ContainsAny(before, "=\"'") || shellNoValue.MatchString(before)) {
			return true
		}
	}
	return false
}

// shellSpreads tells whether the option has xargs append arguments, which takes the place of the replace mode.
func shellSpreads(word, following string) bool {
	spread := word == "-n" || strings.HasPrefix(word, "--max-a") && !strings.Contains(word, "=")
	return shellXargsAppend.MatchString(word) || spread && following != "1"
}

// shellReplaceMark returns the mark that xargs -I replaces with its input, or nothing where the input is appended.
func shellReplaceMark(options []string) string {
	mark := ""
	for i, word := range options {
		following := ""
		if i+1 < len(options) {
			following = options[i+1]
		}
		if found := shellXargsReplace.FindStringSubmatch(word); found != nil {
			switch {
			case found[1] != "":
				mark = found[1]
			case strings.HasSuffix(word, "I"):
				mark = following
			default:
				mark = "{}"
			}
		}
		if shellSpreads(word, following) {
			return ""
		}
	}
	return mark
}

// shellReplacedInData tells whether mark stands in message and file operands alone, up to the end of the options.
func shellReplacedInData(mark string, operands []string) bool {
	attached := []string{"-m", "-F", "--message=", "--file="}
	for i := 1; i < len(operands); i++ {
		before, word := operands[i-1], operands[i]
		if word == "--" && shellEndsOptions(operands[i-1:i+1]) {
			break
		}
		data := slices.ContainsFunc(attached, func(option string) bool { return strings.HasPrefix(word, option) })
		if strings.Contains(word, mark) && !data && !shellTakesValue.MatchString(before) {
			return false
		}
	}
	return true
}

// shellGitPlace returns the places of git and of its commit or am among words.
func shellGitPlace(words []string) (int, int, bool) {
	start, skip := -1, false
	for i, word := range words {
		if start >= 0 {
			switch {
			case skip:
				skip = false
			case slices.Contains(shellGlobalValueOptions, word):
				skip = true
			case word == "commit" || word == "am":
				return start, i, true
			case !strings.HasPrefix(word, "-"):
				start = -1
			}
		}
		if shellBare(word) == "git" {
			start, skip = i, false
		}
	}
	return 0, 0, false
}

// shellScriptBehind tells whether a program that may be a shell gets a script, as in sh -ec.
func shellScriptBehind(words []string) bool {
	program := ""
	for _, word := range words {
		if shellScriptOption.MatchString(word) && !slices.Contains(shellDataPrograms, shellBare(program)) {
			return true
		}
		if !strings.HasPrefix(word, "-") {
			program = word
		}
	}
	return false
}

// shellRuns returns the program xargs starts where it is not git: the first word that is no option and no value of one.
func shellRuns(options []string) string {
	skip := false
	for _, word := range options {
		if !skip && !strings.HasPrefix(word, "-") {
			return word
		}
		skip = !skip && shellXargsTakes.MatchString(word)
	}
	return ""
}

// shellHandsOn tells whether xargs or parallel here can hand a commit arguments that the text lacks.
func shellHandsOn(words []string, commits func(string) bool) bool {
	if shellReadsData(words) {
		return false
	}
	at := slices.IndexFunc(words, func(word string) bool { return slices.Contains(shellAppenders, shellBare(word)) })
	if at < 0 {
		return false
	}
	behind := words[at+1:]
	start, end, found := shellGitPlace(behind)
	if !found {
		// A script of a shell can take the arguments too: sh -c '... "$@"'.
		return shellScriptBehind(behind) && commits(strings.Join(behind, " "))
	}
	if slices.Contains(shellTextPrograms, shellBare(shellRuns(behind[:start]))) {
		return false
	}
	if shellBare(words[at]) == "xargs" {
		if mark := shellReplaceMark(behind[:start]); mark != "" {
			return !shellReplacedInData(mark, behind[start:])
		}
	}
	return !shellEndsOptions(behind[end:])
}

// shellArithmeticWord stands an arithmetic value in as a piece of a word, an arithmetic command as one that does nothing.
func shellArithmeticWord(found string) string {
	if strings.HasPrefix(found, "$") {
		return strings.Repeat("_", len(found))
	}
	return ":" + strings.Repeat(" ", len(found)-1)
}

// shellTarget is a redirection sign with the word behind it. An assignment in front of a program counts as an input: it can
// name a script.
type shellTarget struct {
	sign, word string
}

// shellSimple is one simple command: its words from the program on, its pipeline and the command around it.
type shellSimple struct {
	words        []string
	into         []shellTarget
	parent, pipe int
	// keyword says that a reserved word can still follow: no assignment or redirection yet.
	nested, keyword bool
	// place is the substitution the command stands in; asked and sends hold whether git or gh takes messages here.
	place        *shellPlace
	asked, sends bool
}

// shellPlace is a substitution: where it starts and ends, and whether a message option takes it as an operand.
type shellPlace struct {
	first, last int
	message     bool
}

// shellFrame is what a group or substitution returns to when it closes.
type shellFrame struct {
	command, wordStart, wordEnd int
	redirect                    string
	kind                        int
	places                      []*shellPlace
}

// commandList splits the skeleton of a command into simple commands, pipelines and substitutions. The skeleton is the command with
// quoted text, comments and here-documents blanked and joined lines marked, so every sign left in it is a sign of the shell.
type commandList struct {
	command, skeleton string
	all               []shellSimple
	documents         map[int]int
	frames            []shellFrame
	// texts holds every word, with the assignments in front of the programs.
	texts []string
	// wordStart is -1 while no word is being read; tokens in front of skip belong to a test.
	current, wordStart, wordEnd, depth, skip int
	redirect                                 string
	// places are the substitutions of the word that is being read.
	places []*shellPlace
	// made and read hold for each command the files that it writes and the names that it mentions.
	made, read [][]string
	// redefines says that the words of eval or alias give git another meaning, recalls that the text reads $_.
	everywhere, joins, harmless, redefines, recalls bool
	// These hold pipelines: whether all of one reads data, whether a construct is in it, whether its text gets to an interpreter.
	reading, nesting, interpreting map[int]bool
}

// newCommandList reads every command of the skeleton and notes which pipelines read data alone.
func newCommandList(command string, skeleton []byte) *commandList {
	l := &commandList{command: command, all: []shellSimple{{parent: -1, keyword: true}}, documents: map[int]int{}, wordStart: -1,
		recalls: shellLastArgument.MatchString(command)}
	l.skeleton = shellArithmeticSpan.ReplaceAllStringFunc(string(skeleton), shellArithmeticWord)
	for _, token := range shellTokenPattern.FindAllStringSubmatchIndex(l.skeleton, -1) {
		if token[0] >= l.skip {
			l.take(shellTokenKind(token), l.skeleton[token[0]:token[1]], token[0])
		}
	}
	l.endWord()
	l.summarize()
	return l
}

// shellTokenKind returns the group of shellTokenPattern that matched.
func shellTokenKind(token []int) int {
	for kind := shellTokenBlank; kind < shellTokenJoin; kind++ {
		if token[2*kind] >= 0 {
			return kind
		}
	}
	return shellTokenJoin
}

// take reads one token of the skeleton; the mark of a joined line is no token at all.
func (l *commandList) take(kind int, sign string, start int) {
	switch kind {
	case shellTokenWord:
		l.piece(sign, start)
	case shellTokenBlank:
		l.endWord()
	case shellTokenTick:
		l.backquote(sign, start)
	case shellTokenSub, shellTokenGroup:
		l.open(kind, sign, start)
	case shellTokenClose:
		l.close(kind, start+len(sign))
	case shellTokenRedirect:
		l.redirection(sign, start)
	case shellTokenList, shellTokenPipe:
		l.separate(kind, sign)
	}
}

// piece reads one piece of a word. [[ at command position and the mark of an arithmetic command take no piece of the text.
func (l *commandList) piece(sign string, start int) {
	if sign == "[[" && l.testStarts(start) {
		return
	}
	if sign == ":" && l.wordStart < 0 && l.redirect == "" {
		l.keep(":")
		return
	}
	if l.wordStart < 0 {
		l.wordStart = start
	}
	l.wordEnd = start + len(sign)
}

// testStarts skips a [[ ]] test: the signs in it are no list operators, at command position.
func (l *commandList) testStarts(start int) bool {
	simple := l.all[l.current]
	if l.wordStart >= 0 || len(simple.words) > 0 || !simple.keyword {
		return false
	}
	test := shellConditionSpan.FindString(l.skeleton[start:])
	if test == "" {
		return false
	}
	l.skip = start + len(test)
	l.keep(":")
	return true
}

// backquote closes the substitution a backquote opened, or opens one.
func (l *commandList) backquote(sign string, start int) {
	if len(l.frames) > 0 && l.frames[len(l.frames)-1].kind == shellTokenTick {
		l.close(shellTokenTick, start+len(sign))
		return
	}
	l.open(shellTokenTick, sign, start)
}

// begin starts the next command, in a pipeline of its own when pipe is negative.
func (l *commandList) begin(parent, pipe int, place *shellPlace) {
	if pipe < 0 {
		pipe = len(l.all)
	}
	l.all = append(l.all, shellSimple{parent: parent, pipe: pipe, nested: l.depth > 0, keyword: true, place: place})
	l.current = len(l.all) - 1
}

// open enters a group or substitution; a substitution is a part of the word it stands in.
func (l *commandList) open(kind int, sign string, start int) {
	shellScanned("list", len(sign))
	var place *shellPlace
	if kind == shellTokenGroup {
		l.endWord()
		// Parentheses behind a word define a function, unless the word assigns an array.
		words := l.all[l.current].words
		l.everywhere = l.everywhere || len(words) > 0 && !strings.HasSuffix(words[len(words)-1], "=")
		l.depth++
		place = l.all[l.current].place
	} else {
		if l.wordStart < 0 {
			l.wordStart, l.wordEnd = start, start+len(sign)
		}
		place = &shellPlace{first: start}
		l.places = append(l.places, place)
	}
	l.all[l.current].nested = l.all[l.current].nested || kind == shellTokenGroup || sign == ">("
	l.frames = append(l.frames, shellFrame{l.current, l.wordStart, l.wordEnd, l.redirect, kind, l.places})
	l.wordStart, l.redirect, l.places = -1, "", nil
	l.begin(l.current, -1, place)
}

// close returns to the command around; a sign that closes nothing ends a case pattern.
func (l *commandList) close(kind, end int) {
	l.endWord()
	if len(l.frames) == 0 || (kind == shellTokenClose) == (l.frames[len(l.frames)-1].kind == shellTokenTick) {
		l.begin(l.all[l.current].parent, -1, l.all[l.current].place)
		return
	}
	frame := l.frames[len(l.frames)-1]
	l.frames = l.frames[:len(l.frames)-1]
	l.current, l.wordStart, l.wordEnd, l.redirect, l.places = frame.command, frame.wordStart, frame.wordEnd, frame.redirect, frame.places
	if frame.kind != shellTokenGroup {
		l.wordEnd, l.places[len(l.places)-1].last = end, end
		return
	}
	l.depth--
	if behind := l.all[l.current]; len(behind.words) > 0 {
		// Behind name () the body is a command of its own.
		l.begin(behind.parent, -1, behind.place)
	}
}

// redirection notes a redirection sign; the number in front of it names a descriptor, no word.
func (l *commandList) redirection(sign string, start int) {
	if l.wordStart >= 0 && allDigits(l.wordText()) {
		l.wordStart = -1
	}
	l.endWord()
	l.all[l.current].keyword = false
	if sign == "<<" || sign == "<<-" {
		l.documents[start] = l.current
	}
	l.redirect = sign
}

// endWord keeps a finished word; the target of a redirection is no word of the command.
func (l *commandList) endWord() {
	if l.wordStart < 0 {
		return
	}
	l.joins = false // a list operator has its right side now
	if l.redirect == "" {
		for _, place := range l.places {
			place.message = l.takesMessage(place)
		}
		l.keep(l.wordText())
	} else {
		l.all[l.current].into = append(l.all[l.current].into, shellTarget{l.redirect, l.wordText()})
	}
	l.wordStart, l.redirect, l.places = -1, "", nil
}

// wholeOperand returns what stands in front of a place that is a whole operand, and the options that take such an operand:
// a quoted $( ) or backquotes are a message, <( ) is a file. Without an option the place is no operand.
func (l *commandList) wholeOperand(place *shellPlace) (string, *regexp.Regexp) {
	switch rest := l.command[place.first:]; {
	case strings.HasPrefix(rest, "<") && place.last == l.wordEnd:
		return l.command[l.wordStart:place.first], shellFileOption
	case strings.HasPrefix(rest, "<"), strings.HasPrefix(rest, ">"):
		return "", nil
	}
	quote := place.first - 1
	if quote < l.wordStart || place.last != l.wordEnd-1 || l.command[quote] != '"' || l.command[place.last] != '"' {
		return "", nil
	}
	return l.command[l.wordStart:quote], shellMessageOption
}

// takesMessage tells whether a message option of git or gh takes this place as its whole operand. Only there is a document
// inside it data: anywhere else its text travels on, and the reader follows it nowhere.
func (l *commandList) takesMessage(place *shellPlace) bool {
	before, option := l.wholeOperand(place)
	if option == nil || l.recalls {
		return false
	}
	simple := &l.all[l.current]
	if before == "" && len(simple.words) > 0 {
		before = simple.words[len(simple.words)-1]
	}
	return option.MatchString(before) && simple.sendsMessages()
}

// sendsMessages tells once per command whether it is git or gh behind a subcommand that reads data: unwrapping reads all words.
func (s *shellSimple) sendsMessages() bool {
	if !s.asked {
		words := shellUnwrapped(s.words)
		name := strings.TrimLeft(shellProgramName(words), `\`)
		s.asked, s.sends = true, (name == "git" || name == "gh") && shellReadsData(words)
	}
	return s.sends
}

// wordText is the text of the word that is being read, joined lines put together.
func (l *commandList) wordText() string {
	return strings.ReplaceAll(l.command[l.wordStart:l.wordEnd], "\\\n", "")
}

// keep adds a word from the program on; reserved words in front of it open or close a construct.
func (l *commandList) keep(text string) {
	simple := &l.all[l.current]
	l.texts = append(l.texts, text)
	if len(simple.words) == 0 {
		opens := slices.Contains(shellOpeners, text)
		if opens || slices.Contains(shellClosers, text) {
			if opens {
				l.depth++
			} else {
				l.depth--
			}
			simple.nested = true
		}
		if shellPrefixWord(text) {
			simple.keyword = simple.keyword && !assignmentWord.MatchString(text)
			simple.into = append(simple.into, shellTarget{"<", text})
			return
		}
	}
	simple.words = append(simple.words, text)
}

// separate starts the next command; a line end behind |, && or || goes on with the list.
func (l *commandList) separate(kind int, sign string) {
	l.endWord()
	l.redirect = ""
	simple := l.all[l.current]
	if sign == "\n" && l.joins && len(simple.words) == 0 {
		return
	}
	l.joins = kind == shellTokenPipe || sign == "&&" || sign == "||"
	pipe := -1
	if kind == shellTokenPipe {
		pipe = simple.pipe
	}
	l.begin(simple.parent, pipe, simple.place)
}

// summarize notes for each pipeline whether all of it reads data, and whether a construct is in it.
func (l *commandList) summarize() {
	l.reading, l.nesting, l.interpreting, l.harmless = map[int]bool{}, map[int]bool{}, map[int]bool{}, true
	for i := range l.all {
		l.noteCommand(l.all[i])
	}
	l.noteEditors(shellRunningEditors(l.editorValues()))
	l.carryUp()
	l.noteRuns()
}

// noteCommand notes what one command does to its pipeline and to the meaning of other commands. The text gets as far as the
// first command of the pipeline that does not pass it on.
func (l *commandList) noteCommand(simple shellSimple) {
	before, seen := l.reading[simple.pipe]
	open, data := before || !seen, shellReadsData(simple.words)
	if open && shellInterprets(simple.words) {
		l.interpreting[simple.pipe] = true
	}
	l.reading[simple.pipe] = data && open
	l.harmless = l.harmless && data
	if simple.nested {
		l.nesting[simple.pipe] = true
	}
	l.noteNames(simple.words)
}

// noteEditors takes every pipeline in which an editor that can run its input reads what git is given out of the pipelines that
// read data. It runs behind the walk along the pipelines, so that an interpreter further on still counts.
func (l *commandList) noteEditors(editors []string) {
	if len(editors) == 0 {
		return
	}
	foreign := slices.ContainsFunc(editors, shellInterpreterPattern.MatchString)
	for _, simple := range l.all {
		if !shellStartsEditor(simple.words) {
			continue
		}
		l.reading[simple.pipe], l.harmless = false, false
		if foreign {
			l.interpreting[simple.pipe] = true
		}
	}
}

// carryUp has a command read what its substitutions read, as in cat <<E | echo "$(sh)". A child stands behind its parent in the
// list, so one walk from the end carries the answer up.
func (l *commandList) carryUp() {
	for i := len(l.all) - 1; i >= 0; i-- {
		parent, pipe := l.all[i].parent, l.all[i].pipe
		if parent < 0 {
			continue
		}
		if !l.reading[pipe] {
			l.reading[l.all[parent].pipe] = false
		}
		if l.interpreting[pipe] {
			l.interpreting[l.all[parent].pipe] = true
		}
	}
}

// noteRuns takes every pipeline that writes a file which a command can run out of the pipelines that read data.
func (l *commandList) noteRuns() {
	// Each file that can be run, and whether an interpreter can be what runs it.
	ran := map[string]bool{}
	// Once for each command, so that the work grows with the length of the text.
	l.made, l.read = make([][]string, len(l.all)), make([][]string, len(l.all))
	for i := range l.all {
		l.made[i], l.read[i] = l.all[i].written(), l.all[i].mentions()
	}
	for i := range l.all {
		l.noteRunnable(i, ran)
	}
	l.noteScriptTexts(ran)
	l.followCopies(ran)
	for i := range l.all {
		l.noteWriter(i, ran)
	}
}

// noteRunnable notes the files that a command can run: its program where that is a path and, where what it reads travels on,
// every word and input of it.
func (l *commandList) noteRunnable(index int, ran map[string]bool) {
	simple := l.all[index]
	first, _ := shellCommandWord(simple.words)
	firstName := shellNamed(first)
	var files []string
	if strings.Contains(first, "/") {
		files = append(files, firstName)
	}
	if l.passesOn(simple) && !l.pages(simple) {
		files = append(files, l.read[index]...)
	}
	foreign := slices.ContainsFunc(simple.words, func(word string) bool { return shellInterpreterPattern.MatchString(shellBare(word)) })
	for _, name := range files {
		// A file that is the program itself can name any interpreter in its first line.
		ran[name] = ran[name] || foreign || name == firstName
	}
}

// noteScriptTexts notes the written files that the words of eval, or the text behind the -c of a shell, name.
func (l *commandList) noteScriptTexts(ran map[string]bool) {
	written := map[string]bool{}
	for _, files := range l.made {
		for _, file := range files {
			written[file] = true
		}
	}
	if len(written) == 0 {
		return
	}
	for _, simple := range l.all {
		for _, word := range shellScriptWords(simple.words) {
			noteScriptNames(word, written, ran)
		}
	}
}

// noteScriptNames notes the written files that one word of a script names, by the name as it stands or without its folder.
func noteScriptNames(word string, written, ran map[string]bool) {
	shellScanned("script", len(word))
	for _, name := range shellScriptName.FindAllString(word, -1) {
		for _, file := range [...]string{shellNamed(name), shellBare(name)} {
			if written[file] {
				ran[file] = true
			}
		}
	}
}

// shellScriptWords returns the words that eval, or a shell behind -c, reads as commands, and none of another command.
func shellScriptWords(words []string) []string {
	words = shellUnwrapped(words)
	if shellBare(shellProgramName(words)) == "eval" {
		return words
	}
	if shellReadsData(words) {
		return nil
	}
	shell := false
	for i, word := range words {
		if shell && shellScriptOption.MatchString(word) {
			return words[i+1:]
		}
		shell = shell || slices.Contains(shellScriptPrograms, shellBare(word))
	}
	return nil
}

// followCopies adds what a copy of a file that runs was made from, over as many copies as there are. Each command is read once for
// a file that runs, and once more where an interpreter can be what runs it.
func (l *commandList) followCopies(ran map[string]bool) {
	makers := map[string][]int{}
	for i, files := range l.made {
		for _, file := range files {
			makers[file] = append(makers[file], i)
		}
	}
	names := slices.Collect(maps.Keys(ran))
	seen := map[int]bool{}
	for steps := 0; len(names) > 0 && steps <= 2*len(l.command); steps++ {
		name := names[len(names)-1]
		names = names[:len(names)-1]
		for _, index := range makers[name] {
			foreign, known := seen[index]
			if known && (foreign || !ran[name]) {
				continue
			}
			seen[index] = ran[name]
			names = append(names, noteSources(l.read[index], ran[name], ran)...)
		}
	}
}

// noteSources notes the names that a copy was made from and returns those that are new or new for an interpreter.
func noteSources(sources []string, foreign bool, ran map[string]bool) []string {
	var added []string
	shellScanned("copy", len(sources))
	for _, of := range sources {
		if by, known := ran[of]; !known || foreign && !by {
			ran[of] = foreign
			added = append(added, of)
		}
	}
	return added
}

// pages tells whether the command shows the files it names and runs nothing: less, unless a setting names a program for it.
func (l *commandList) pages(simple shellSimple) bool {
	return shellBare(shellProgramName(simple.words)) == "less" && !strings.Contains(l.command, "LESS")
}

// passesOn tells whether what the command reads can travel on to a program that runs it.
func (l *commandList) passesOn(simple shellSimple) bool {
	return l.leavesPlace(simple) || simple.nested && !l.harmless || !l.reading[simple.pipe]
}

// leavesPlace tells whether the text of the substitution around a command can become a command. A count holds none, and what echo and
// test show is none either; $_ would hand the last word of that command to the next one.
func (l *commandList) leavesPlace(simple shellSimple) bool {
	if simple.place == nil || simple.place.message || shellBare(shellProgramName(simple.words)) == "wc" {
		return false
	}
	if simple.parent < 0 {
		return true
	}
	around := l.all[simple.parent]
	shown := slices.Contains([]string{"echo", "test", "["}, shellBare(shellProgramName(around.words)))
	return !shown || around.place != nil || around.nested || len(l.made[simple.parent]) > 0 || !l.reading[around.pipe] || l.recalls
}

// noteWriter notes that the pipeline of a command that writes a file which can be run reads no data.
func (l *commandList) noteWriter(index int, ran map[string]bool) {
	simple := l.all[index]
	for _, name := range l.made[index] {
		foreign, runs := ran[name]
		if !runs {
			continue
		}
		l.reading[simple.pipe], l.harmless = false, false
		if foreign {
			l.interpreting[simple.pipe] = true
		}
	}
}

// noteNames notes what a command does to the meaning of other commands. The words of eval and alias are commands themselves and
// are read with the quotes off.
func (l *commandList) noteNames(words []string) {
	name := shellBare(shellProgramName(shellUnwrapped(words)))
	l.everywhere = l.everywhere || slices.Contains(shellRedirectors, name)
	if name != "eval" && name != "alias" {
		return
	}
	text := shellQuoteSigns.Replace(strings.Join(words, " "))
	l.redefines = l.redefines || shellRedefinesGit.MatchString(text)
	l.everywhere = l.everywhere || name == "eval" && shellDefines.MatchString(text)
}

// appends tells whether xargs or parallel in any command hands a commit unknown arguments.
func (l *commandList) appends(commits func(string) bool) bool {
	return slices.ContainsFunc(l.all, func(simple shellSimple) bool { return shellHandsOn(simple.words, commits) })
}

// readsData tells whether only programs that read data receive the document opened at opener.
func (l *commandList) readsData(opener int) bool {
	index, known := l.documents[opener]
	if !known || len(l.all[index].words) == 0 {
		return false
	}
	wide := false
	// A parent stands in front of its command in the list, so the walk ends.
	for steps := 0; index >= 0 && steps < len(l.all); steps++ {
		simple := l.all[index]
		wide = wide || l.everywhere || l.nesting[simple.pipe]
		if l.travels(simple, wide) {
			return false
		}
		index = simple.parent
	}
	return l.harmless || !wide
}

// readsForeign tells whether an interpreter can receive the document opened there.
func (l *commandList) readsForeign(opener int) bool {
	index, known := l.documents[opener]
	if !known {
		return len(l.interpreting) > 0
	}
	wide := false
	for steps := 0; index >= 0 && steps < len(l.all); steps++ {
		simple := l.all[index]
		if l.interpreting[simple.pipe] {
			return true
		}
		wide = wide || l.everywhere || l.nesting[simple.pipe] || simple.place != nil && !simple.place.message
		index = simple.parent
	}
	return wide && len(l.interpreting) > 0
}

// travels tells whether the text leaves the programs that read data at this command: its substitution is no message operand
// or, outside every construct, its pipeline holds a program that runs what it reads.
func (l *commandList) travels(simple shellSimple, wide bool) bool {
	return simple.place != nil && !simple.place.message || !wide && !l.reading[simple.pipe]
}
