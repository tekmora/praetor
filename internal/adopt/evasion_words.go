package adopt

// evasionWordsFile is the part of the interceptor (evasionHookFile) that says what the words of one
// command mean. The engine's own guard loads the same file, so both read words alike.
const evasionWordsFile = ".config/agent/hooks/shell_words.py"

// evasionWordsRefusal is what the interceptor prints for every command without its part.
const evasionWordsRefusal = "[BLOCKED BY HISS] shell_words.py beside this hook: missing, damaged or of another release; delete it, then: praetorctl adopt"

// priorEvasionWordsDigests are the digests of every evasionShellWords a Praetor release wrote, the
// current one included, as priorEvasionHookDigests holds those of the script. Adoption refreshes the two files one by one, and a repository
// may keep one of them, so a text takes a new number (REVISION) only when a script could misread another one: when a name of the part is gone, is
// new for the script or has another value. An earlier script still works beside it (__getattr__ of the part). Put the text it replaces under
// testdata/evasion-words (TestInterceptorPartNumber).
var priorEvasionWordsDigests = map[string]string{
	"69e626d71f8f0fd6f0b78eec40ca4f06123902e4115a7e56eae3d2b99bea2c49": "word lists read by split_words, which Ruff SIM905 accepts",
	"397739b23f9064e351278ded5bbf08bc59e4e9d8b9262b9f9152d9550be785a2": "the word reader split from the interceptor",
	"399b0ce6ca49887c9dc3fd79ea4767eb33a0724a8b13f346aff3bb33324a328d": "a text that the last argument runs again is judged",
}

// evasionWordsLoader is how the interceptor takes its part: by its path, so that no other file of that
// name counts, and by its number. It holds back an exception of any kind, which would end the process
// with an exit code that lets the call pass. It does not end the process itself: that is for main
// alone (HISS-07).
const evasionWordsLoader = `# The judgement of single words is a part of its own beside this script. Whatever goes wrong with
# it, no name of it is taken, and main refuses every command.
WORDS_LOADED = False
with suppress(BaseException):
    sys.dont_write_bytecode = True
    PLACE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shell_words.py")
    SPEC = spec_from_file_location("shell_words", PLACE)
    sys.modules["shell_words"] = module_from_spec(SPEC)
    SPEC.loader.exec_module(sys.modules["shell_words"])
    from shell_words import (
        ARITHMETIC,
        BODY,
        CLOSERS,
        CONDITION,
        DATA_PROGRAMS,
        DEFINES,
        ESCAPED,
        EXPANSIONS,
        FILE_OPTION,
        INTERPRETER,
        INVALID,
        LAST_ARGUMENT,
        LISTED,
        MESSAGE_OPTION,
        OPENERS,
        PLAIN_COMMIT,
        PLAIN_EDITORS,
        PREFIX_WORDS,
        PROGRAM,
        READERS,
        REDEFINES_GIT,
        REDIRECTORS,
        REVISION,
        SCRIPT_NAME,
        SHELL,
        SHELL_TOKEN,
        UNKNOWN_ARGUMENTS,
        arithmetic_word,
        bare,
        command_word,
        editor_values,
        hands_on,
        interprets,
        mentions,
        named,
        prefix_word,
        program,
        reads_data,
        recalled_texts,
        recalls_command,
        running_editors,
        script_words,
        starts_editor,
        unquoted,
        unread,
        unwrapped,
        written,
    )

    WORDS_LOADED = REVISION == "2"
`

// evasionShellWords is the text of evasionWordsFile.
const evasionShellWords = `# SPDX-License-Identifier: EUPL-1.2
"""What the words of one shell command say, for block_evasion.py beside this file (HISS).

Written by praetorctl adopt. The script refuses every command without this part.
"""

import re
import sys


def split_words(text):
    """The words of a list written as one text."""
    return text.split()


# A here-document is data only when every program that can receive its text reads it as data. The
# lists name those programs. Any other name, a shell, a wrapper or a word that the reader cannot
# tell, has the text read as commands. So has an interpreter: its program can start a shell, as
# os.system does.
DATA_PROGRAMS = frozenset(
    split_words(
        "[ [[ : base64 break case cat cd chmod cmp column comm continue cp curl cut date dd"
        " diff done echo egrep envsubst esac exit false fgrep fi file fmt fold for grep head"
        " hexdump install join jq ln ls md5sum mkdir mv nl od paste pbcopy printf pwd return"
        " rev rg rm rmdir select set sha1sum sha256sum sha512sum shift sleep sort stat tac tail"
        " tee test touch tr true uniq unset wait wc wl-copy xclip xxd } declare export local"
        " readonly typeset basename dirname mktemp readlink realpath"
    )
)
# git and gh read a document as data behind these subcommands alone: others run what they read.
DATA_SUBCOMMANDS = {
    "git": frozenset(
        split_words(
            "add am apply blame branch cat-file check-attr check-ignore checkout clone commit"
            " commit-tree config describe diff fetch grep hash-object init interpret-trailers"
            " log ls-files merge mktag notes patch-id pull push remote reset restore rev-list"
            " rev-parse shortlog show stash status stripspace switch symbolic-ref tag"
            " update-index update-ref worktree"
        )
    ),
    "gh": frozenset(
        split_words(
            "api auth cache gist issue label pr project release repo ruleset run search secret"
            " variable workflow"
        )
    ),
}
# Their program is no shell text: it is read a second time, with > and < as signs like others.
INTERPRETER = re.compile(r"(?:python|perl|ruby)[0-9.]*|node(?:js)?|bun|deno")
# An option in front of the bare - that has an interpreter read its program from the input.
STDIN_OPTION = re.compile(r"--?[^ \t\n-][^ \t\n]*")
GLOBAL_VALUE_OPTIONS = frozenset(
    split_words(
        "-C -c --git-dir --work-tree --namespace --config-env --attr-source -R --repo"
        " --hostname"
    )
)
# Options with which a program of the lists runs another program over what it reads.
RUNNING_OPTIONS = {
    "git": re.compile(r"-[A-Za-z]*O|--op"),
    "install": re.compile(r"--strip-"),
    "rg": re.compile(r"--pre"),
    "sort": re.compile(r"--co"),
}
# -p stands there behind time.
PREFIX_WORDS = frozenset(split_words("! -p { do elif else if then time until while"))
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# These open and close a construct. A document inside one, or piped into one, can reach any of
# its commands, and every command then counts.
OPENERS = frozenset(split_words("{ case for if select until while"))
CLOSERS = frozenset(split_words("} done esac fi"))
# These move text in ways the reader does not follow, wherever they stand.
REDIRECTORS = frozenset(split_words("alias coproc exec function hash"))
# A document inside a substitution is data only where the substitution is one whole operand of such
# an option of git or gh. $_ would hand that operand to the next command.
MESSAGE_OPTION = re.compile(r"-[A-Za-z]*m|--(?:message|body|notes|title)=?")
FILE_OPTION = re.compile(r"-[A-Za-z]*F")
LAST_ARGUMENT = re.compile(r"\$\{?_(?:[^A-Za-z0-9_]|$)")
# What eval can define or redirect; a variable or substitution hides which.
DEFINES = re.compile(r"\([ \t]*\)|\balias\b|\bfunction\b|\bexec\b|[$\x60]")
# Behind a bare delimiter the shell takes these backslashes out before the receiver reads; a shell
# that receives the text then reads a backslash in front of a dash as no character.
ESCAPED = re.compile(r"\\([$\x60\\\n])")
# The options of git commit that take no value: -- behind one ends the options.
NO_VALUE = re.compile(
    r"-[aeiopqsv]+|--(?:all|amend|edit|no-edit|quiet|signoff|verbose)"
)
# A text that is this one command and nothing else needs no scan: each option in front of -- is on
# the list and holds what it takes, and what stands behind -- names paths. It alone may hold a glob
# there, or a here-string as the text of its message. A brace list is out: the letters of {Z..a}
# hold a backslash and a backquote, which the shell reads again.
QUOTED = (
    r"(?:'[^']*'|\x22(?:[^\x22$\x60\\]|\\[^\n]|\$[A-Za-z_]"
    r"|\$\{[A-Za-z_][A-Za-z0-9_]*\})*\x22)"
)
PLAIN_COMMIT = re.compile(
    r"git(?: +-C +(?:"
    + QUOTED
    + r"|[A-Za-z0-9_./][A-Za-z0-9_./-]*))? +commit(?: +(?:-[aioqsvS]+"
    r"|--(?:all|allow-empty|amend|dry-run|gpg-sign|include|no-edit|only|quiet|signoff|verbose)"
    r"|(?:-[aioqsv]*[mFC] +|--(?:message|file|reuse-message|author|date|trailer)(?:=| +))"
    r"(?:" + QUOTED + r"|[A-Za-z0-9_./:,@%+=-]+"
    r"|\x22\$\(cat <<< ?(?:'[^']*'|\x22[^\x22$\x60\\]*\x22)\)\x22)"
    r"|-[aioqsv]*m(?:'[^']+'|\x22[^\x22$\x60\\]+\x22)|[A-Za-z0-9_./][A-Za-z0-9_./:,@%+=-]*))*"
    r"(?: +--(?: +(?:[\[\]A-Za-z0-9_./:,@%+=*?-]|\$[A-Za-z_]|" + QUOTED + r"|\x22\$(?:@"
    r"|\{[A-Za-z_][A-Za-z0-9_]*\[@\]\})\x22)+)*)?[ \n]*"
)
READERS = frozenset(("grep",))
APPENDERS = frozenset(("parallel", "xargs"))
# The words whose presence has the commands listed although no here-document waits.
LISTED = ("parallel", "xargs", "eval", "alias")
# Programs that print or search the words they get: "git commit" behind one of them runs nothing.
TEXT_PROGRAMS = frozenset(split_words("echo egrep fgrep grep printf rg"))
# xargs -I and -i put the input where the mark stands and append nothing, unless -n, -L or -l
# take the place of that mode. -n1 keeps it.
XARGS_REPLACE = re.compile(r"(?:-[0prtx]*[Ii]|--replace=?)(.*)")
XARGS_APPEND = re.compile(
    r"-[0prtx]*[Ll]|-n[^1]|-n1.|--max-l|--max-a[a-z]*=(?:[^1]|1.)"
)
SCRIPT_OPTION = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
# The options of xargs that take the next word, which is then no program.
XARGS_TAKES = re.compile(
    r"-[0prtox]*[adEILnPs]|--(?:arg-file|delimiter|max-args|max-procs|max-chars)"
)
# The options of git commit that take the next word as their value.
TAKES_VALUE = re.compile(
    r"-[A-Za-z]*[mFCct]|--(?:message|file|reuse-message|reedit-message|author|date)"
)
# Editors that never run their input as commands, beside DATA_PROGRAMS.
PLAIN_EDITORS = frozenset(split_words("code emacs nano nvim vi vim"))
# A word that sets the editor of git, without its quotes: a git setting, or a variable whose name
# ends in EDITOR or VISUAL. EDITOR_SETTING names such a setting where the next word is its value.
EDITOR_SET = re.compile(
    r"(?:--config-env=)?"
    r"(?i:(?:[A-Za-z_][A-Za-z0-9_]*)?EDITOR|VISUAL|core\.editor|sequence\.editor)=((?s:.*))"
)
EDITOR_SETTING = re.compile(r"(?i:(?:core|sequence)\.editor)")
# Programs that run the text behind -c, and what can be the name of a file in such a text.
SCRIPT_PROGRAMS = frozenset(
    split_words("ash bash busybox dash fish flock ksh mksh runuser script sh su zsh")
)
SCRIPT_NAME = re.compile(r"[^ \t\n;&|()<>\x60=\x22\x27\\]+")
# A message or a message file keeps the editor of commit, merge, notes and tag closed, unless
# an option asks for it.
MESSAGE_GIVEN = re.compile(r"-[A-Za-z]*[mFC]|--(?:message|file|reuse-message|no-edit)")
EDITOR_ASKED = re.compile(r"-[A-Za-z]*[ec]|--(?:ed|reed)")
INVALID = "invalid shell command: "
# Programs that hand their input to the program they start, each with the options that take a
# value of their own, and those with a positional word in front of that program.
WRAPPERS = {
    "env": split_words("-u --unset -C --chdir -a --argv0"),
    "ionice": split_words("-c --class -n --classdata -p --pid -P --pgid -u --uid"),
    "nice": ["-n", "--adjustment"],
    "stdbuf": ["-i", "-o", "-e"],
    "time": ["-f", "--format", "-o", "--output"],
    "timeout": ["-k", "--kill-after", "-s", "--signal"],
}
WRAPPERS.update(
    dict.fromkeys(split_words("builtin chrt command nohup setsid taskset"), ())
)
POSITIONAL_WRAPPERS = frozenset(("chrt", "taskset", "timeout"))
# Arithmetic and tests hold no command: their signs are no redirections or list operators.
ARITHMETIC = re.compile(r"\$?\(\([A-Za-z0-9_+*/% \t=<>!?:$-]*\)\)")
CONDITION = re.compile(r"\[\[[ \t][^\n\x60()\[\]]*[ \t]\]\]")
# A text that gives git another meaning makes its quoted words more than data. It is looked for in
# the skeleton: a message or a document that only names such a definition gives git no meaning.
REDEFINES_GIT = re.compile(
    r"\bgit[ \t]*\([ \t]*\)|\b(alias|function)([ \t]+-[-A-Za-z]*)*[ \t]+git\b"
    r"|\balias[ \t][^\n;&|]*[ \t]git=|\bBASH_ALIASES\[git\]"
)
# One sign or a piece of a word of a skeleton (agenthook's shellTokenPattern, same test).
SHELL_TOKEN = re.compile(
    r"(?P<blank>[ \t]+)|(?P<sub>\$\(|<\(|>\()|(?P<tick>\x60)|(?P<group>\()|(?P<close>\))"
    r"|(?P<redirect>&>>?|<<<|<<-?|>>|>\||<>|>&|<&|<|>)|(?P<list>&&|\|\||;;&?|;&|;|&|\n)"
    r"|(?P<pipe>\|&?)|(?P<word>[^ \t\n;&|()<>\x00\x60$]+|\$)|(?P<join>\x00+)"
)


def command_word(words):
    """The word that names the program, behind assignments and reserved words, and its place."""
    for index, word in enumerate(words):
        if word not in PREFIX_WORDS and not ASSIGNMENT.match(word):
            return word, index
    return "", len(words)


def program(words):
    """The base name of the program, empty for a name that a substitution builds."""
    word = command_word(words)[0]
    if "$(" in word or "\x60" in word:
        return ""
    return word.rsplit("/", 1)[-1]


def prefix_word(word):
    """Tell whether word stands in front of a command name."""
    return word in PREFIX_WORDS or ASSIGNMENT.match(word) is not None


def bare(word):
    """The name a word calls, without quotes, a leading backslash and folders."""
    return word.replace('"', "").replace("'", "").lstrip("\\").rsplit("/", 1)[-1]


def option_value(name, arg):
    """How an option of a wrapper goes on: its value is the next word, or env splits a string."""
    values = WRAPPERS[name]
    if arg.startswith("--"):
        if name == "env" and arg.startswith("--s"):
            return "split"
        whole = "=" in arg or len(arg) < 3
        return "" if whole or not any(v.startswith(arg) for v in values) else "next"
    for end, letter in enumerate(arg[1:], 2):
        if name == "env" and letter == "S":
            return "split"
        if "-" + letter in values:
            return "next" if end == len(arg) else ""
    return ""


def behind_wrapper(name, args):
    """The words of the program that the wrapper called name starts, or nothing."""
    skip, positional = False, int(name in POSITIONAL_WRAPPERS)
    for index, arg in enumerate(args):
        option = option_value(name, arg) if arg.startswith("-") else ""
        if skip:
            skip = False
        elif option == "split":
            return args[index:]
        elif option:
            skip = True
        elif arg.startswith("-") or ASSIGNMENT.match(arg):
            continue
        elif positional:
            positional -= 1
        else:
            return args[index:]
    return []


def unwrapped(words):
    """The words of the program that reads the input, behind nice, timeout and their like."""
    for _ in range(len(words)):
        name = program(words)
        after = command_word(words)[1] + 1
        rest = behind_wrapper(name, words[after:]) if name in WRAPPERS else []
        if not rest:
            break
        words = rest
    return words


def adjacent(words):
    """Pair each word after the first with its predecessor."""
    return ((words[i - 1], words[i]) for i in range(1, len(words)))


def subcommand(args):
    """The first word of git or gh that is no option and no value of a global option."""
    for before, arg in adjacent(["", *args]):
        if not arg.startswith("-") and before not in GLOBAL_VALUE_OPTIONS:
            return arg
    return ""


def reads_data(words):
    """Tell whether the command takes a text as data and never runs it."""
    words = unwrapped(words)
    word, at = command_word(words)
    name, args = program(words), words[at:][1:]
    if not word:
        return True
    options = RUNNING_OPTIONS.get(name)
    if options and any(options.match(arg) for arg in args):
        return False
    if name in DATA_SUBCOMMANDS:
        alias = any("alias." in arg for arg in args)
        return not alias and subcommand(args) in DATA_SUBCOMMANDS[name]
    return name in DATA_PROGRAMS


# Behind an unknown program the name counts before options that end in -, or behind run.
def interprets(words):
    """Tell whether the command starts an interpreter that can read its input."""
    if reads_data(words) or words[:2] in (["command", "-v"], ["command", "-V"]):
        return False
    words, signed = unwrapped(words), False
    # From the end, so that every word is read once: signed says that options and a - follow.
    for n in range(len(words) - 1, -1, -1):
        called = n == 0 or words[n - 1] == "run" or signed
        if called and INTERPRETER.fullmatch(bare(words[n])):
            return True
        signed = words[n] == "-" or (signed and bool(STDIN_OPTION.fullmatch(words[n])))
    return False


def starts_editor(words):
    """Tell whether the command is a git call that can open an editor, which gets its input."""
    words = unwrapped(words)
    name = subcommand(words[1:])
    if bare(program(words)) != "git" or not name:
        return False
    at = words.index(name, 1)
    message = name in ("commit", "merge", "notes", "tag")
    quiet = message and any(MESSAGE_GIVEN.match(a) for a in words[at:])
    return not quiet or any(EDITOR_ASKED.match(a) for a in words[at:])


def editor_values(texts, commands):
    """Every value that a word, or two words of a command, set the editor of git to."""
    found = [EDITOR_SET.fullmatch(unquoted(word)) for word in texts]
    values = [match[1] for match in found if match]
    for simple in commands:
        pairs = adjacent([unquoted(word) for word in simple.words])
        values += [value for before, value in pairs if EDITOR_SETTING.fullmatch(before)]
    return values


def running_editors(values):
    """Return every program that the values start, split at shell list operators."""
    running = []
    for value in values:
        for part in re.split(r"[;&|\n]", value):
            name = bare(program(unwrapped(part.split())))
            if name and name not in PLAIN_EDITORS and name not in DATA_PROGRAMS:
                running.append(name)
    return running


def unquoted(word):
    """A word without the quotes and escapes that the shell takes out of it."""
    return re.sub(r"[\x22\x27\\]", "", word)


def script_words(words):
    """The words that eval, or a shell behind -c, reads as commands, none of another command."""
    words = unwrapped(words)
    if bare(program(words)) == "eval":
        return words
    shell = reads_data(words)
    if shell:
        return []
    for index, word in enumerate(words, 1):
        if shell and SCRIPT_OPTION.fullmatch(word):
            return words[index:]
        shell = shell or bare(word) in SCRIPT_PROGRAMS
    return []


def named(word):
    """A file as two of its names compare: without quotes and a leading ./ folder."""
    return word.replace('"', "").replace("'", "").removeprefix("./")


def written(simple):
    """The files that the command writes: targets of >, the words of tee and the of= of dd."""
    words = unwrapped(simple.words)
    name = bare(program(words))
    # >&2 copies a descriptor and writes no file of that name.
    files = [w for s, w in simple.into if ">" in s and not (s == ">&" and w.isdigit())]
    files += words[1:] if name == "tee" else []
    files += [w[3:] for w in map(named, words) if w.startswith("of=")]
    files += written_operands(name, words[1:])
    return {named(f) for f in files if not f.startswith("-")} - {"/dev/null"}


def written_operands(name, args):
    """The files that a program writes by its operands: a copy, a sorted or a unique text."""
    operands = [arg for arg in args if not arg.startswith("-") or arg == "-"]
    if name in ("cp", "install", "ln", "mv"):
        # Each operand can be the folder, as -t names it: so each name is one inside each other.
        option = "--target-directory="
        attached = [arg.partition("=")[2] for arg in args if arg.startswith(option)]
        attached += [arg[2:] for arg in args if re.match("-t.", arg)]
        folders = [to.rstrip("/") for to in operands[:8] + attached[:8]]
        names = [bare(of) for of in operands[:8]]
        return operands[1:] + [f"{to}/{of}" for to in folders for of in names]
    if name == "uniq":
        return operands[1:]
    if name == "sort":
        found = [re.fullmatch("(?:-[a-zA-Z]*o|--output=)(.+)", arg) for arg in args]
        takes = re.compile("-[a-zA-Z]*o|--output")
        behind = [to for arg, to in adjacent(args) if takes.fullmatch(arg)]
        return behind + [match[1] for match in found if match]
    return []


def mentions(simple):
    """The words and inputs of a command, cut at blanks and at =, as file names compare."""
    words = simple.words + [word for sign, word in simple.into if sign == "<"]
    fields = re.findall(r"[^ \t\n]+", " ".join(words))
    return {named(field) for field in fields} | {
        named(field.split("=", 1)[1]) for field in fields if "=" in field
    }


def ends_options(words):
    """Tell whether -- ends the options of git: behind a word that takes no value."""
    for before, word in adjacent(words):
        if word == "--":
            value = before.startswith("-") and not any(c in before for c in "=\"'")
            if not value or NO_VALUE.fullmatch(before):
                return True
    return False


def replace_mark(options):
    """With xargs -I the input only replaces a mark; nothing when the input is appended."""
    mark = ""
    for word, following in adjacent([*options, ""]):
        found = XARGS_REPLACE.match(word)
        if found:
            mark = found[1] or (following if word.endswith("I") else "{}")
        spread = word == "-n" or word.startswith("--max-a") and "=" not in word
        if XARGS_APPEND.match(word) or spread and following != "1":
            return ""
    return mark


def replaced_in_data(mark, operands):
    """Tell whether mark stands in message and file operands alone, up to the end of options."""
    for before, word in adjacent(operands):
        if word == "--" and ends_options([before, word]):
            break
        data = word.startswith(("-m", "-F", "--message=", "--file="))
        if mark in word and not (data or TAKES_VALUE.fullmatch(before)):
            return False
    return True


def runs(options):
    """The program xargs starts, where it is not git: the first word that is no option or value."""
    skip = False
    for word in options:
        if skip or word.startswith("-"):
            skip = not skip and XARGS_TAKES.fullmatch(word) is not None
        else:
            return word
    return ""


def git_place(words):
    """The places of git and of its commit or am among words, or nothing."""
    start, skip = -1, False
    for index, word in enumerate(words):
        if start >= 0:
            if skip:
                skip = False
            elif word in GLOBAL_VALUE_OPTIONS:
                skip = True
            elif not word.startswith("-"):
                if word in ("commit", "am"):
                    return start, index
                start = -1
        if bare(word) == "git":
            start, skip = index, False
    return None


def script_behind(words):
    """Tell whether a program that may be a shell gets a script, as in sh -ec."""
    program_word = ""
    for word in words:
        if SCRIPT_OPTION.fullmatch(word) and bare(program_word) not in DATA_PROGRAMS:
            return True
        if not word.startswith("-"):
            program_word = word
    return False


def hands_on(words, commits):
    """Tell whether xargs or parallel here can hand a commit arguments that the text lacks."""
    if reads_data(words):
        return False
    at = next((i for i, word in enumerate(words) if bare(word) in APPENDERS), -1)
    if at < 0:
        return False
    behind = words[at:][1:]
    place = git_place(behind)
    if place is None:
        # A script of a shell can take the arguments too: sh -c '... "$@"'.
        return script_behind(behind) and commits(" ".join(behind))
    start, end = place
    options, operands = behind[:start], behind[start:]
    if bare(runs(options)) in TEXT_PROGRAMS:
        return False
    mark = replace_mark(options) if bare(words[at]) == "xargs" else ""
    if mark:
        return not replaced_in_data(mark, operands)
    return not ends_options(behind[end:])


def arithmetic_word(found):
    """An arithmetic value as a piece of a word, an arithmetic command as one that does nothing."""
    return "_" * len(found[0]) if found[0].startswith("$") else ":".ljust(len(found[0]))


# Commands, expandable documents, documents that run, programs of an interpreter such as python.
SHELL, EXPANSIONS, BODY, PROGRAM = range(4)
UNKNOWN_ARGUMENTS = (
    "argument list unknown at scan time: write arguments literally or quote expansion"
)
ANSI_ESCAPE = re.compile(
    rb"\\([0-7]{1,3}|x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|c[ -~]|[^\x00-\x1f])",
    re.DOTALL,
)
# Two signs for each escape: its letter and what it stands for. A strict zip needs Python 3.10.
ANSI_PAIRS = "a\ab\be\x1bf\fn\nr\rt\tv\vE\x1b\\\\''\"\"??"
ANSI_SIMPLE = {
    ANSI_PAIRS[at]: ANSI_PAIRS[at + 1] for at in range(0, len(ANSI_PAIRS), 2)
}
WORD_PART = re.compile(
    r"""(?s)\$'(?:[^'\\]|\\.)*'|'[^']*'|"(?:[^"\\]|\\.)*"|\\.|['"\\]"""
)


def recalls_command(command):
    """Tell whether a command text reads $_, also over a line break that the shell takes out."""
    return LAST_ARGUMENT.search(command.replace("\\\n", ""))


def ansi_value(match):
    """The bytes of one escape in $'...'; one that bash does not know stays as it is written."""
    code = match[1].decode("latin-1")
    if code in ANSI_SIMPLE:
        return ANSI_SIMPLE[code].encode()
    if len(code) == 1 and code not in "01234567":
        return match[0]
    if code[0] == "c":
        return bytes([127 if code[1] == "?" else ord(code[1]) & 31])
    if code[0] in "uU":
        value = int(code[1:], 16)
        known = value < 0xD800 or 0xDFFF < value <= 0x10FFFF
        return (chr(value) if known else "\ufffd").encode()
    value = int(code[1:], 16) if code[0] == "x" else int(code, 8)
    return bytes([value & 255])


def decoded_part(match):
    """Remove one layer of shell quoting and keep the quotes inside for the next reading."""
    part = match[0]
    if part.startswith("$'"):
        text = part[2:-1].encode("utf-8", "surrogatepass")
        text = ANSI_ESCAPE.sub(ansi_value, text).decode("utf-8", "replace")
        return text.partition("\0")[0]  # bash ends it at a NUL
    if len(part) == 1:
        return part
    if part.startswith('"'):
        return re.sub(r"\\([$\x60\x22\\])", r"\1", part[1:-1])
    return part[1:] if part.startswith("\\") else part[1:-1]


def script_text(word):
    """A word as the program gets it, without one layer of quotes."""
    return WORD_PART.sub(decoded_part, word)


def quoted_text(word):
    """What stands in a word from its first open quote on, as the program gets it, or nothing."""
    for part in WORD_PART.finditer(word):
        if not part[0].startswith("\\"):
            start = part.start()
            return script_text(word[start:])
    return ""


def recall_readers(commands, bodies):
    """The commands that read $_ in a word, in a redirection or in a here-document."""
    texts = [(commands.documents.get(opener, 0), text) for opener, text in bodies]
    for index, simple in enumerate(commands.all):
        texts += [(index, script_text(word)) for word in simple.words]
        texts += [(index, word) for _, word in simple.into]
    return {index for index, text in texts if LAST_ARGUMENT.search(text)}


def recalled_texts(commands, bodies):
    """Every quoted text and last word of a command beside one that reads $_, wherever that one
    stands: a loop or a function can run it later."""
    readers, found = recall_readers(commands, bodies), set()
    for index, simple in enumerate(commands.all):
        if simple.words and len(readers) > (index in readers):
            found.update(map(quoted_text, simple.words))
            found.add(script_text(simple.words[-1]))
    return found - {""}


def unread(seen, found, depth, limit):
    """The nested texts not queued yet; a document that a program runs is one level deeper."""
    nested = []
    for text, kind in found:
        if (text, kind) not in seen:
            seen.add((text, kind))
            nested.append((text, kind, depth + (kind >= BODY)))
            if depth + (kind >= BODY) > limit:
                raise ValueError(INVALID + f"document nesting bound exceeded: {limit}")
    return nested


def __getattr__(name):
    """Answer an edited script of the release before, which asks for PART, and say what to do."""
    if name != "PART" or REVISION != "2":
        raise AttributeError(name)
    sys.stderr.write(
        "Older block_evasion.py uses shell_words.py version 1. "
        "Save local edits, move block_evasion.py aside and run praetorctl adopt.\n"
    )
    return "1"


# The number of this text, at its end: block_evasion.py takes no other text and no cut one.
REVISION = "2"
`
