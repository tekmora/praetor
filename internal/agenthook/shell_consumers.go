// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"regexp"
	"slices"
	"strings"
)

// A here-document is data only when every program that can receive its text reads it as data. The
// lists below name those programs. Any other name, a shell, a wrapper or a word that the reader
// cannot tell, has the text read as commands. The Python guard holds the same lists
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
	// shellListed are the words whose presence has the commands listed although no document waits.
	shellListed = []string{"parallel", "xargs", "eval", "alias"}
	// shellTextPrograms print or search the words they get: "git commit" behind one of them runs nothing.
	shellTextPrograms = strings.Fields("echo egrep fgrep grep printf rg")
	// shellInputWrappers are the wrappers of admissionWrappers that hand their input to the program they start.
	shellInputWrappers = strings.Fields("builtin chrt command env ionice nice nohup setsid stdbuf taskset time timeout")
)

var (
	// shellInterpreterPattern names programs whose own language is no shell text, so their document stays data.
	shellInterpreterPattern = regexp.MustCompile(`^(?:python[0-9.]*|node|perl|ruby)$`)
	// xargs -I and -i put the input where the mark stands and append nothing, unless -n, -L or -l take the place of that mode.
	// -n1 keeps it.
	shellXargsReplace = regexp.MustCompile(`^(?:-[0prtx]*[Ii]|--replace=?)(.*)`)
	shellXargsAppend  = regexp.MustCompile(`^(?:-[0prtx]*[Ll]|-n[^1]|-n1.|--max-l|--max-a[a-z]*=(?:[^1]|1.))`)
	shellScriptOption = regexp.MustCompile(`^(?:-[A-Za-z]*c[A-Za-z]*)$`)
	// shellXargsTakes matches an option of xargs that takes the next word, which is then no program.
	shellXargsTakes = regexp.MustCompile(`^(?:-[0prtox]*[adEILnPs]|--(?:arg-file|delimiter|max-args|max-procs|max-chars))$`)
	// shellTakesValue matches an option of git commit that takes the next word as its value.
	shellTakesValue = regexp.MustCompile(`^(?:-[A-Za-z]*[mFCct]|--(?:message|file|reuse-message|reedit-message|author|date))$`)
	// A document inside a substitution is data only where the substitution is one whole operand of such an option of git or gh.
	// $_ would hand that operand to the next command.
	shellMessageOption = regexp.MustCompile(`^(?:-[A-Za-z]*m|--(?:message|body|notes|title)=?)$`)
	// Two literal hyphens, separately or jointly quoted, with optional empty fragments.
	shellOptionEnd    = regexp.MustCompile(`^(?:(?:''|"")*(?:'--'|"--"|(?:\\?-|'-'|"-")(?:''|"")*(?:\\?-|'-'|"-"))(?:''|"")*)$`)
	shellFileOption   = regexp.MustCompile(`^(?:-[A-Za-z]*F|--(?:body-file|notes-file)=?)$`)
	shellLastArgument = regexp.MustCompile(`\$\{?_(?:[^A-Za-z0-9_]|$)`)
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
// in the command list ("list"), and the bytes of the text for the other steps: "commit" is the text of a command searched for a git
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

// shellPositionals finds the group and action, skipping flags and their global values.
func shellPositionals(name string, args []string) [2]string {
	var pair [2]string
	before, count := "", 0
	for _, arg := range args {
		if name == "gh" {
			arg = unquoteTarget(arg)
		}
		if !strings.HasPrefix(arg, "-") && !slices.Contains(shellGlobalValueOptions, before) {
			pair[count] = arg
			count++
			if count == len(pair) {
				break
			}
		}
		before = arg
	}
	return pair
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
		return !alias && slices.Contains(subcommands, shellPositionals(name, args)[0])
	}
	return slices.Contains(shellDataPrograms, name) || shellInterpreterPattern.MatchString(name)
}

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

// shellSimple is one simple command: its words from the program on, its pipeline and the command around it.
type shellSimple struct {
	words        []string
	parent, pipe int
	// keyword says that a reserved word can still follow: no assignment or redirection yet.
	nested, keyword bool
	// place is the substitution the command stands in; asked and sends hold whether git or gh takes messages here.
	place        *shellPlace
	asked, sends bool
	fileOption   string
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
	// wordStart is -1 while no word is being read; tokens in front of skip belong to a test.
	current, wordStart, wordEnd, depth, skip int
	redirect                                 string
	// places are the substitutions of the word that is being read.
	places []*shellPlace
	// redefines says that the words of eval or alias give git another meaning, recalls that the text reads $_.
	everywhere, joins, harmless, redefines, recalls bool
	reading, nesting                                map[int]bool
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
	attached := before != ""
	if !attached && len(simple.words) > 0 {
		before = simple.words[len(simple.words)-1]
	}
	if !option.MatchString(before) || !simple.sendsMessages() {
		return false
	}
	if option == shellFileOption && strings.HasPrefix(before, "--") {
		return strings.HasSuffix(before, "=") == attached && simple.fileOption == strings.TrimSuffix(before, "=")
	}
	return true
}

// shellLongFileOption names the message file option of an explicit receiver.
func shellLongFileOption(name string, words []string) string {
	_, at := shellCommandWord(words)
	args := words[at+1:]
	if name != "gh" || slices.ContainsFunc(args, shellOptionEnd.MatchString) {
		return ""
	}
	pair := shellPositionals(name, args)
	return shellMessageFileFlag(pair[0], pair[1])
}

// shellMessageFileFlag returns the long option offered by this GitHub CLI action.
func shellMessageFileFlag(group, action string) string {
	switch group {
	case "release":
		if action == "create" || action == "edit" {
			return "--notes-file"
		}
	case "pr":
		if action == "merge" || action == "review" {
			return "--body-file"
		}
		fallthrough
	case "issue":
		if slices.Contains([]string{"create", "edit", "comment"}, action) {
			return "--body-file"
		}
	}
	return ""
}

// sendsMessages tells once per command whether it is git or gh behind a subcommand that reads data: unwrapping reads all words.
func (s *shellSimple) sendsMessages() bool {
	if !s.asked {
		words := shellUnwrapped(s.words)
		name := strings.TrimLeft(shellProgramName(words), `\`)
		s.asked, s.sends = true, (name == "git" || name == "gh") && shellReadsData(words)
		if s.sends {
			s.fileOption = shellLongFileOption(name, words)
		}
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
			return
		}
	}
	if simple.sends && shellOptionEnd.MatchString(text) {
		simple.fileOption = ""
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
	l.reading, l.nesting, l.harmless = map[int]bool{}, map[int]bool{}, true
	for i := range l.all {
		simple := l.all[i]
		data := shellReadsData(simple.words)
		before, seen := l.reading[simple.pipe]
		l.reading[simple.pipe] = data && (before || !seen)
		if simple.nested {
			l.nesting[simple.pipe] = true
		}
		l.noteNames(simple.words)
		l.harmless = l.harmless && data
	}
	// A substitution of a command reads what the command reads, as in cat <<E | echo "$(sh)". A child stands behind its parent in
	// the list, so one walk from the end carries the answer up.
	for i := len(l.all) - 1; i >= 0; i-- {
		if parent := l.all[i].parent; parent >= 0 && !l.reading[l.all[i].pipe] {
			l.reading[l.all[parent].pipe] = false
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

// travels tells whether the text leaves the programs that read data at this command: its substitution is no message operand
// or, outside every construct, its pipeline holds a program that runs what it reads.
func (l *commandList) travels(simple shellSimple, wide bool) bool {
	return simple.place != nil && !simple.place.message || !wide && !l.reading[simple.pipe]
}
