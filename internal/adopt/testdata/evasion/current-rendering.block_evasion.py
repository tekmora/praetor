#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Agent PreToolUse evasion interceptor (HISS), written by praetorctl adopt.

Wire this script as a PreToolUse hook of the agent harness's shell tool. The harness passes
the pending tool call as one JSON object on stdin with the shell command at
tool_input.command; a command may instead be passed as arguments. Exit code 2 blocks the
call and returns the reason to the agent. Input of any other shape is refused, not allowed.

The rules and their refusals are the engine's built-in command policy (internal/agenthook),
rendered at adoption; operator rules belong in hooks.command_policy.deny of .standards.yaml.

A git hook cannot observe --no-verify because git skips hooks entirely, so this script
is deliberately not part of lefthook.yml.
"""

import json
import os
import re
import subprocess
import sys

MAX_INPUT_BYTES = 1048576
MAX_SCAN_CHARS = 65536
MAX_SCAN_LINE_CHARS = 2048
MAX_REASON_BYTES = 4096
BLOCK_EXIT = 2

NO_INPUT_REFUSAL = (
    "[BLOCKED BY HISS] input: PreToolUse JSON " "on stdin or command arguments required"
)
INVALID_INPUT_REFUSAL = "[BLOCKED BY HISS] Invalid hook input: "
NARROWING_REFUSAL = "[BLOCKED BY HISS] hook exclusions: prohibited."
SCAN_BOUND_REFUSAL = (
    "[BLOCKED BY HISS] command exceeds scan bound: at most 65536 characters, 2048 per "
    "line; split command or write long content to file first"
)
HISS_REFUSAL = (
    "[BLOCKED BY HISS] verification evasion prohibited; commits, pushes and tool calls "
    "pass verification gates; pattern: "
)
DEV_01_REFUSAL = (
    "[BLOCKED BY DEV-01] adoption or needs target: workstation dev root; repositories "
    "live inside organization folders as leaf Git repositories; pattern: "
)

RULES = [
    (r"--no-v(e(r(i(f(y)?)?)?)?)?\b", HISS_REFUSAL),
    (
        r"\bgit([ \t]+-[Cc][ \t]+(\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^ \t\n\x22\x27][^"
        r" \t\n]*)|[ \t]+(--[A-Za-z][-A-Za-z]*|-[ABD-Zabd-z][-A-Za-z]*|-[Cc][A-Za-z]+)"
        r"(=[^ \t\n]+)?)*\s+(commit\b[^\n]*\s-[aeiopqsvz]*|am\b[^\n]*\s-[3cikmqsu]*)n",
        HISS_REFUSAL,
    ),
    (r"LEFTHOOK=[\x22\x27]?(0|false)\b", HISS_REFUSAL),
    (r"SKIP=.*git", HISS_REFUSAL),
    (r"(?i:core\.hookspath)(\s*=|\s+[\x22\x27]?[/~.$A-Za-z_\\])", HISS_REFUSAL),
    (
        r"\b(?i:rm|rmdir|unlink|mv|cp|ln|chmod|chown|chattr|truncate|shred|tee|del|"
        r"erase|rd|ri|remove-item|move|move-item|ren|rename|rename-item|copy|copy-item"
        r"|set-content|add-content|out-file|icacls|attrib)\b[^\n]*(?i:\.git[/\\]hooks)",
        HISS_REFUSAL,
    ),
    (
        r"(?m)^(?:(?:[^\Wsp]\w*|s(?:[^\We]\w*|e(?:[^\Wd]\w*|d\w+)?)?|p(?:[^\We]\w*|e(?"
        r":[^\Wr]\w*|r(?:[^\Wl]\w*|l\w+)?)?)?)?[^\w\n])*(sed|perl)\b[^\n]*\s(-[A-Za-z]"
        r"*i|--in-place)[^\n]*(?i:\.git[/\\]hooks)",
        HISS_REFUSAL,
    ),
    (
        r"(?m)^(?:(?:[^\Wf]\w*|f(?:[^\Wi]\w*|i(?:[^\Wn]\w*|n(?:[^\Wd]\w*|d\w+)?)?)?)?["
        r"^\w\n])*(find)\b[^\n]*(?i:\.git[/\\]hooks)[^\n]*\s-(delete|exec|execdir|ok)"
        r"\b",
        HISS_REFUSAL,
    ),
    (r">\s*[\x22\x27]?[^ \t\n\x22\x27]*(?i:\.git[/\\]hooks)", HISS_REFUSAL),
    (r"\blefthook\s+uninstall\b", HISS_REFUSAL),
    (
        r"(?m)^(?:(?:[^\Wg]\w*|g(?:[^\Wh]\w*|h\w+)?)?[^\w\n])*(gh)\b[^\n]*(?:\bpr\s+"
        r"merge\b[^\n]*(?:\s|[\x22\x27])--admin(?:\s|$|[;&|\x22\x27]|=true\b)|(?:\s|["
        r"\x22\x27])--admin(?:\s|$|[;&|\x22\x27]|=true\b)[^\n]*\bpr\s+merge\b|\bpr\s+-"
        r"-admin(?:\s|$|[;&|\x22\x27]|=true\b)[^\n]*\bmerge\b)",
        HISS_REFUSAL,
    ),
    (
        r"(?m)^(?:(?:[^\Wg]\w*|g(?:[^\Wh]\w*|h\w+)?)?[^\w\n])*(gh)\b[^\n]*\bapi\b[^\n]"
        r"*\bpulls/[0-9]+/merge/?(?:\?|\s|$|[;&|\x22\x27])",
        HISS_REFUSAL,
    ),
    (
        r"(?m)^(?:(?:[^\Wg]\w*|g(?:[^\Wh]\w*|h\w+)?)?[^\w\n])*(gh)\b[^\n]*\bapi\s+"
        r"graphql\b[^\n]*\bmergePullRequest\b",
        HISS_REFUSAL,
    ),
    (
        r"(?m)^(?:(?:[^\Wcw]\w*|c(?:[^\Wu]\w*|u(?:[^\Wr]\w*|r(?:[^\Wl]\w*|l\w+)?)?)?|w"
        r"(?:[^\Wg]\w*|g(?:[^\We]\w*|e(?:[^\Wt]\w*|t\w+)?)?)?)?[^\w\n])*(curl|wget)\b["
        r"^\n]*\bapi\.github\.com/[^\n]*\bpulls/[0-9]+/merge/?(?:\?|\s|$|[;&|\x22\x27]"
        r")",
        HISS_REFUSAL,
    ),
    (
        r"\A(?:[^\x22\x27\\]|\\(?s:.)|\x27[^\x27]*\x27|\x22(?:[^\x22\\]|\\(?s:.))*\x22"
        r")*(?:\A|[\n;&|(\x60]|\x22(?:[^\x22\\]|\\(?s:.))*(?:\$\(|\x60))[ \t]*(?:(?:[A"
        r"-Za-z_][A-Za-z0-9_]*=(?:(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|("
        r")\x60\x22\x27]+))?|\{|!|(?:if|then|else|elif|while|until|do|time|command|"
        r"builtin|exec|nohup|setsid)|env(?:[ \t]+(?:(?:-u|--unset|-C|--chdir|-S|--"
        r"split-string)[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x6"
        r"0\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:[0iv]+|--(?:ignore-"
        r"environment|null|debug)|-[a-z-]+=(?:(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27"
        r"|[^ \t\n;&|()\x60\x22\x27]+))?|[CuS][^ \t\n;&|()\x60\x22\x27]+)))*|xargs(?:["
        r" \t]+(?:-[0oprt]+|--(?:null|no-run-if-empty|verbose|interactive|exit)|--[a-z"
        r"-]+=(?:(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x60\x22\x27]+))"
        r"?|(?:-[adELnPs]|--(?:arg-file|delimiter|max-args|max-procs|max-chars|max-"
        r"lines|replace))[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-[adEeIiLlnPs][^ \t\n;&|()"
        r"\x60\x22\x27]+))*)[ \t]+)*(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:git(?:\.exe)?)("
        r"?:[ \t]+(?:(?:-[Cc]|--(?:git-dir|work-tree|namespace|super-prefix|config-env"
        r"|attr-source))[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x6"
        r"0\x22\x27]+)|--[A-Za-z][-A-Za-z0-9]*=(?:(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*"
        r"\x27|[^ \t\n;&|()\x60\x22\x27]+))?|--no-[-A-Za-z0-9]+|--(?:paginate|bare|"
        r"literal-pathspecs|glob-pathspecs|noglob-pathspecs|icase-pathspecs|exec-path|"
        r"html-path|man-path|info-path)|-[ABD-Zabd-z][-A-Za-z0-9]*|-[Cc][^ \t\n;&|()\x"
        r"60\x22\x27]+))*[ \t]+(?:(?:checkout|restore)(?:[ \t]+(?:[^- \t\n;&|()\x60\x2"
        r"2\x27][^ \t\n;&|()\x60\x22\x27]*|-(?:[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()"
        r"\x60\x22\x27]*|-[^ \t\n;&|()\x60\x22\x27]+)?|\x22(?:[^\x22\\]|\\(?s:.))*\x22"
        r"|\x27[^\x27]*\x27))*[ \t]+(?:[\x22\x27]?(?:--(?:ou(?:r(?:s)?)?|th(?:e(?:i(?:"
        r"r(?:s)?)?)?)?)|-[dfmpltqSW]*[23])[\x22\x27]?)|checkout-index(?:[ \t]+(?:[^- "
        r"\t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-(?:[^- \t\n;&|()\x60\x22\x"
        r"27][^ \t\n;&|()\x60\x22\x27]*|-[^ \t\n;&|()\x60\x22\x27]+)?|\x22(?:[^\x22\\]"
        r"|\\(?s:.))*\x22|\x27[^\x27]*\x27))*[ \t]+(?:[\x22\x27]?--sta(?:g(?:e)?)?=[23"
        r"][\x22\x27]?|--sta(?:g(?:e)?)?=[\x22\x27][23][\x22\x27]|[\x22\x27]?--sta(?:g"
        r"(?:e)?)?[\x22\x27]?[ \t]+[\x22\x27]?[23][\x22\x27]?)|merge(?:[ \t]+(?:[^- \t"
        r"\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-(?:[^- \t\n;&|()\x60\x22\x27"
        r"][^ \t\n;&|()\x60\x22\x27]*|-[^ \t\n;&|()\x60\x22\x27]+)?|\x22(?:[^\x22\\]|"
        r"\\(?s:.))*\x22|\x27[^\x27]*\x27))*[ \t]+(?:[\x22\x27]?--strategy=ours[\x22\x"
        r"27]?|--strategy=[\x22\x27]ours[\x22\x27]|[\x22\x27]?--strategy[\x22\x27]?[ "
        r"\t]+[\x22\x27]?ours[\x22\x27]?|[\x22\x27]?-[nevq]*s(?:ours)[\x22\x27]?|[\x22"
        r"\x27]?-[nevq]*s[\x22\x27]?[ \t]+[\x22\x27]?ours[\x22\x27]?))(?:[ \t\r\n;&|()"
        r"\x60]|$)",
        HISS_REFUSAL,
    ),
    (
        r"\A(?:[^\x22\x27\\]|\\(?s:.)|\x27[^\x27]*\x27|\x22(?:[^\x22\\]|\\(?s:.))*\x22"
        r")*(?:\A|[\n;&|(\x60]|\x22(?:[^\x22\\]|\\(?s:.))*(?:\$\(|\x60))[ \t]*(?:[A-Za"
        r"-z_][A-Za-z0-9_]*=(?:(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x"
        r"60\x22\x27]+))?[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:builtin)(?:[ \t]+(?"
        r":-(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t"
        r"\n;&|()\x60\x22\x27]*/)?(?:chrt)(?:[ \t]+(?:-(?:[^ \t\n;&|()\x60\x22\x27][^ "
        r"\t\n;&|()\x60\x22\x27]*)))*[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^"
        r" \t\n;&|()\x60\x22\x27]+)[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:command)("
        r"?:[ \t]+(?:-(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+"
        r"|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:env)(?:[ \t]+(?:(?:-u|--unset|-C|--chdir"
        r")[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^"
        r" \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x2d(?:\x63(?:\x68(?:\x64(?:\x69(?:\x7"
        r"2(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x2"
        r"2\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;"
        r"&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x64][^ \t\n;&|()\x60\x22\x27]*"
        r")?|[^ \t\n;&|()\x60\x22\x27\x68][^ \t\n;&|()\x60\x22\x27]*)?|\x75(?:\x6e(?:"
        r"\x73(?:\x65(?:\x74(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^"
        r" \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&"
        r"|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)"
        r"?|[^ \t\n;&|()\x60\x22\x27\x63\x75][^ \t\n;&|()\x60\x22\x27]*)?|\x43(?:[^ \t"
        r"\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x75(?:[^ \t\n;&|()\x60\x22"
        r"\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x2d\x43\x75][^ \t"
        r"\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:exec)(?:["
        r" \t]+(?:(?:-a)[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x"
        r"60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x61(?:[^ \t\n;&|()\x60\x"
        r"22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()"
        r"\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:flock)(?:[ \t]+("
        r"?:(?:-w|--timeout|-E|--conflict-exit-code)[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^"
        r"\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-"
        r"(?:\x2d(?:\x63(?:\x6f(?:\x6e(?:\x66(?:\x6c(?:\x69(?:\x63(?:\x74(?:\x2d(?:\x6"
        r"5(?:\x78(?:\x69(?:\x74(?:\x2d(?:\x63(?:\x6f(?:\x64(?:\x65(?:[^ \t\n;&|()\x60"
        r"\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|"
        r"()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x64][^ \t\n;&|()\x60\x22\x27]*)?"
        r"|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60"
        r"\x22\x27\x63][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x2d][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x2"
        r"7]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()"
        r"\x60\x22\x27\x78][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65]["
        r"^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x2d][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;"
        r"&|()\x60\x22\x27\x63][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x"
        r"69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6c][^ \t\n;&|()\x6"
        r"0\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x66][^ \t\n;&|()\x60\x22\x27]*)?|[^ "
        r"\t\n;&|()\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|\x74(?:\x69(?:\x6d(?:\x65(?:\x6f(?:\x7"
        r"5(?:\x74(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()"
        r"\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x75]["
        r"^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;"
        r"&|()\x60\x22\x27\x6d][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x"
        r"69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x63\x74][^ \t\n;&|("
        r")\x60\x22\x27]*)?|\x45(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*"
        r")|\x77(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x"
        r"60\x22\x27\x2d\x45\x77][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+(?:\x22[^\x22\n]*"
        r"\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x60\x22\x27]+)[ \t]+|(?:[^ \t\n;&|()\x6"
        r"0\x22\x27]*/)?(?:ionice)(?:[ \t]+(?:(?:-c|--class|-n|--classdata|-p|--pid|-P"
        r"|--pgid|-u|--uid)[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|("
        r")\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x2d(?:\x63(?:\x6c(?:"
        r"\x61(?:\x73(?:\x73(?:\x64(?:\x61(?:\x74(?:\x61(?:[^ \t\n;&|()\x60\x22\x27][^"
        r" \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22"
        r"\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&"
        r"|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6"
        r"4][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60"
        r"\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x6c][^ \t\n;&|()\x60\x22\x27]*)?|\x70(?:\x67(?:\x69(?:\x64(?:[^ \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x64][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x2"
        r"7]*)?|\x69(?:\x64(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ "
        r"\t\n;&|()\x60\x22\x27\x64][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x67\x69][^ \t\n;&|()\x60\x22\x27]*)?|\x75(?:\x69(?:\x64(?:[^ \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x64][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x2"
        r"7]*)?|[^ \t\n;&|()\x60\x22\x27\x63\x70\x75][^ \t\n;&|()\x60\x22\x27]*)?|\x50"
        r"(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x63(?:[^ \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x6e(?:[^ \t\n;&|()\x60\x22\x27][^ "
        r"\t\n;&|()\x60\x22\x27]*)|\x70(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x2"
        r"2\x27]*)|\x75(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n"
        r";&|()\x60\x22\x27\x2d\x50\x63\x6e\x70\x75][^ \t\n;&|()\x60\x22\x27]*)))*[ \t"
        r"]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:nice)(?:[ \t]+(?:(?:-n|--adjustment)[ "
        r"\t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t"
        r"\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x2d(?:\x61(?:\x64(?:\x6a(?:\x75(?:\x73(?"
        r":\x74(?:\x6d(?:\x65(?:\x6e(?:\x74(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x6"
        r"0\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6d][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|["
        r"^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x2"
        r"2\x27\x75][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6a][^ \t\n;"
        r"&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x64][^ \t\n;&|()\x60\x22\x27]*"
        r")?|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|\x6e(?:[^ \t\n;"
        r"&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x2d\x6"
        r"e][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:"
        r"nohup)(?:[ \t]+(?:-(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)))"
        r"*[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:setsid)(?:[ \t]+(?:-(?:[^ \t\n;&|"
        r"()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|()\x60\x22"
        r"\x27]*/)?(?:stdbuf)(?:[ \t]+(?:(?:-i|-o|-e)[ \t]+(?:\x22[^\x22\n]*\x22|\x27["
        r"^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|"
        r"-(?:\x65(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x69(?:[^ \t"
        r"\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x6f(?:[^ \t\n;&|()\x60\x22"
        r"\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x65\x69\x6f][^ \t"
        r"\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:systemd-"
        r"run)(?:[ \t]+(?:(?:-p|--property|-u|--unit|-E|--setenv|--slice|-M|--machine|"
        r"-H|--host|--uid|--gid|--nice|--working-directory|--description)[ \t]+(?:\x22"
        r"[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60"
        r"\x22\x27]*|-[0-9]+)|-(?:\x2d(?:\x64(?:\x65(?:\x73(?:\x63(?:\x72(?:\x69(?:\x7"
        r"0(?:\x74(?:\x69(?:\x6f(?:\x6e(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x2"
        r"2\x27]*)|[^ \t\n;&|()\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&"
        r"|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6"
        r"9][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60"
        r"\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x70][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x63][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x22\x27]*)?|["
        r"^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|\x67(?:\x69(?:\x64("
        r"?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22"
        r"\x27\x64][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&"
        r"|()\x60\x22\x27]*)?|\x68(?:\x6f(?:\x73(?:\x74(?:[^ \t\n;&|()\x60\x22\x27][^ "
        r"\t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x"
        r"27]*)?|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|("
        r")\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|\x6d(?:\x61(?:\x63(?:\x68(?:"
        r"\x69(?:\x6e(?:\x65(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^"
        r" \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&"
        r"|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x68][^ \t\n;&|()\x60\x22\x27]*)"
        r"?|[^ \t\n;&|()\x60\x22\x27\x63][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60"
        r"\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|\x6e(?:\x69(?:\x63(?:\x65(?:[^ \t"
        r"\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x65"
        r"][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x63][^ \t\n;&|()\x60"
        r"\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|\x70("
        r"?:\x72(?:\x6f(?:\x70(?:\x65(?:\x72(?:\x74(?:\x79(?:[^ \t\n;&|()\x60\x22\x27]"
        r"[^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x79][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;"
        r"&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x"
        r"65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x70][^ \t\n;&|()\x6"
        r"0\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ "
        r"\t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|\x73(?:\x65(?:\x74(?:"
        r"\x65(?:\x6e(?:\x76(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^"
        r" \t\n;&|()\x60\x22\x27\x76][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&"
        r"|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)"
        r"?|\x6c(?:\x69(?:\x63(?:\x65(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22"
        r"\x27]*)|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|"
        r"()\x60\x22\x27\x63][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69"
        r"][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65\x6c][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|\x75(?:\x69(?:\x64(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()"
        r"\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x64][^ \t\n;&|()\x60\x22\x27]*)?|\x"
        r"6e(?:\x69(?:\x74(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ "
        r"\t\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69\x6e][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|\x77(?:\x6f(?:\x72(?:\x6b(?:\x69(?:\x6e(?:\x67(?:\x2"
        r"d(?:\x64(?:\x69(?:\x72(?:\x65(?:\x63(?:\x74(?:\x6f(?:\x72(?:\x79(?:[^ \t\n;&"
        r"|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x79][^ "
        r"\t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22"
        r"\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&"
        r"|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6"
        r"3][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60"
        r"\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x64][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x2d][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x67][^ \t\n;&|()\x60\x22\x27]*)?|["
        r"^ \t\n;&|()\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x2"
        r"2\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6b][^ \t\n;"
        r"&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*"
        r")?|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x6"
        r"0\x22\x27\x64\x67\x68\x6d\x6e\x70\x73\x75\x77][^ \t\n;&|()\x60\x22\x27]*)?|"
        r"\x45(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x48(?:[^ \t\n;&"
        r"|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x4d(?:[^ \t\n;&|()\x60\x22\x27]"
        r"[^ \t\n;&|()\x60\x22\x27]*)|\x70(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60"
        r"\x22\x27]*)|\x75(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ "
        r"\t\n;&|()\x60\x22\x27\x2d\x45\x48\x4d\x70\x75][^ \t\n;&|()\x60\x22\x27]*)))*"
        r"[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:taskset)(?:[ \t]+(?:-(?:[^ \t\n;&|"
        r"()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+(?:\x22[^\x22\n]*\x22|\x2"
        r"7[^\x27\n]*\x27|[^ \t\n;&|()\x60\x22\x27]+)[ \t]+|(?:[^ \t\n;&|()\x60\x22\x2"
        r"7]*/)?(?:time)(?:[ \t]+(?:(?:-f|--format|-o|--output)[ \t]+(?:\x22[^\x22\n]*"
        r"\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*"
        r"|-[0-9]+)|-(?:\x2d(?:\x66(?:\x6f(?:\x72(?:\x6d(?:\x61(?:\x74(?:[^ \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x74][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x2"
        r"7]*)?|[^ \t\n;&|()\x60\x22\x27\x6d][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()"
        r"\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6f]["
        r"^ \t\n;&|()\x60\x22\x27]*)?|\x6f(?:\x75(?:\x74(?:\x70(?:\x75(?:\x74(?:[^ \t"
        r"\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x74"
        r"][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x75][^ \t\n;&|()\x60"
        r"\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x70][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x75][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x66\x6f][^ \t\n;"
        r"&|()\x60\x22\x27]*)?|\x66(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x2"
        r"7]*)|\x6f(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|("
        r")\x60\x22\x27\x2d\x66\x6f][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+|(?:[^ \t\n;&|"
        r"()\x60\x22\x27]*/)?(?:timeout)(?:[ \t]+(?:(?:-k|--kill-after|-s|--signal)[ "
        r"\t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t"
        r"\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x2d(?:\x6b(?:\x69(?:\x6c(?:\x6c(?:\x2d(?"
        r":\x61(?:\x66(?:\x74(?:\x65(?:\x72(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x6"
        r"0\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t"
        r"\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x66][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|["
        r"^ \t\n;&|()\x60\x22\x27\x2d][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x2"
        r"2\x27\x6c][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6c][^ \t\n;"
        r"&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*"
        r")?|\x73(?:\x69(?:\x67(?:\x6e(?:\x61(?:\x6c(?:[^ \t\n;&|()\x60\x22\x27][^ \t"
        r"\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x6c][^ \t\n;&|()\x60\x22\x27"
        r"]*)?|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()"
        r"\x60\x22\x27\x6e][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x67]["
        r"^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6b\x73][^ \t\n;&|()\x60\x22\x27]*)?|\x6b"
        r"(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x73(?:[^ \t\n;&|()"
        r"\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x2d\x6b\x7"
        r"3][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x"
        r"27|[^ \t\n;&|()\x60\x22\x27]+)[ \t]+|(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:"
        r"xargs)(?:[ \t]+(?:(?:-a|--arg-file|-d|--delimiter|-E|-e|-I|-i|-L|-l|-n|--max"
        r"-args|-P|--max-procs|-s|--max-chars)[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n"
        r"]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*|-[0-9]+)|-(?:\x2"
        r"d(?:\x61(?:\x72(?:\x67(?:\x2d(?:\x66(?:\x69(?:\x6c(?:\x65(?:[^ \t\n;&|()\x60"
        r"\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|"
        r"()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6c][^ \t\n;&|()\x60\x22\x27]*)?"
        r"|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60"
        r"\x22\x27\x66][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x2d][^ \t"
        r"\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x67][^ \t\n;&|()\x60\x22\x2"
        r"7]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|\x64(?:\x65("
        r"?:\x6c(?:\x69(?:\x6d(?:\x69(?:\x74(?:\x65(?:\x72(?:[^ \t\n;&|()\x60\x22\x27]"
        r"[^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;"
        r"&|()\x60\x22\x27\x74][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x"
        r"69][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6d][^ \t\n;&|()\x6"
        r"0\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x69][^ \t\n;&|()\x60\x22\x27]*)?|[^ "
        r"\t\n;&|()\x60\x22\x27\x6c][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22"
        r"\x27\x65][^ \t\n;&|()\x60\x22\x27]*)?|\x6d(?:\x61(?:\x78(?:\x2d(?:\x61(?:\x7"
        r"2(?:\x67(?:\x73(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t"
        r"\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x2"
        r"7\x67][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()"
        r"\x60\x22\x27]*)?|\x63(?:\x68(?:\x61(?:\x72(?:\x73(?:[^ \t\n;&|()\x60\x22\x27"
        r"][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x73][^ \t\n;&|()\x60\x"
        r"22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n"
        r";&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27"
        r"\x68][^ \t\n;&|()\x60\x22\x27]*)?|\x70(?:\x72(?:\x6f(?:\x63(?:\x73(?:[^ \t\n"
        r";&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x73]["
        r"^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x63][^ \t\n;&|()\x60\x2"
        r"2\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x6f][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;"
        r"&|()\x60\x22\x27\x72][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x"
        r"61\x63\x70][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x2d][^ \t\n"
        r";&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x60\x22\x27\x78][^ \t\n;&|()\x60\x22\x27]"
        r"*)?|[^ \t\n;&|()\x60\x22\x27\x61][^ \t\n;&|()\x60\x22\x27]*)?|[^ \t\n;&|()\x"
        r"60\x22\x27\x61\x64\x6d][^ \t\n;&|()\x60\x22\x27]*)?|\x45(?:[^ \t\n;&|()\x60"
        r"\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x49(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n"
        r";&|()\x60\x22\x27]*)|\x4c(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x2"
        r"7]*)|\x50(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x61(?:[^ "
        r"\t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x64(?:[^ \t\n;&|()\x60\x2"
        r"2\x27][^ \t\n;&|()\x60\x22\x27]*)|\x65(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|"
        r"()\x60\x22\x27]*)|\x69(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*"
        r")|\x6c(?:[^ \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x6e(?:[^ \t\n"
        r";&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)|\x73(?:[^ \t\n;&|()\x60\x22\x2"
        r"7][^ \t\n;&|()\x60\x22\x27]*)|[^ \t\n;&|()\x60\x22\x27\x2d\x45\x49\x4c\x50\x"
        r"61\x64\x65\x69\x6c\x6e\x73][^ \t\n;&|()\x60\x22\x27]*)))*[ \t]+)*(?:[^ \t\n;"
        r"&|()\x60\x22\x27]*/)?(?:(?:(?:sudo|doas|pkexec|run0)(?:[ \t\r\n;&|()\x60]|$)"
        r"|su(?:[ \t]+(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x60\x22\x2"
        r"7]+))*[ \t]+(?:-c[^ \t\n;&|()\x60]*|--command(?:=[^ \t\n;&|()\x60]*)?)(?:[ "
        r"\t\r\n;&|()\x60]|$)))",
        HISS_REFUSAL,
    ),
    (
        r"(?i)(standardsctl|praetorctl)\s+(adopt|conform|bootstrap|needs\s+(scan|"
        r"report|migrate|epic))\b.*\bdev[/\\]?(\s|$)",
        DEV_01_REFUSAL,
    ),
]

RULE_PREFILTERS = {
    RULES[15][0]: ("sudo", "doas", "pkexec", "run0", "su"),
}

CONFLICT_SIDE_PATTERN = RULES[14][0]


# The RULES judged without the words of read-only commands chained after a commit. Each
# pattern has a name of its own: wrapped inside the list, it would read as two items with
# the comma between them forgotten.
READ_ONLY_EXEMPT_1 = (
    r"\bgit([ \t]+-[Cc][ \t]+(\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^ \t\n\x22\x27][^ \t\n"
    r"]*)|[ \t]+(--[A-Za-z][-A-Za-z]*|-[ABD-Zabd-z][-A-Za-z]*|-[Cc][A-Za-z]+)(=[^ \t\n]"
    r"+)?)*\s+(commit\b[^\n]*\s-[aeiopqsvz]*|am\b[^\n]*\s-[3cikmqsu]*)n"
)
READ_ONLY_EXEMPT_2 = r"SKIP=.*git"
READ_ONLY_EXEMPT = [
    READ_ONLY_EXEMPT_1,
    READ_ONLY_EXEMPT_2,
]
READ_ONLY_WORDS = (
    r"((?:;|&&|\|\|?)[ \t]*(?:git[ \t]+(?:--no-pager[ \t]+)?(?:log|show|status|diff|rev"
    r"-parse)|head|tail|grep|wc))(?:[ \t]+[-A-Za-z0-9_./:=@,+~*?]+)*|((?:;|&&|\|\|?)[ "
    r"\t]*sed)[ \t]+-n\b(?:[ \t]+[-A-Za-z0-9_./:=@,+~*?]+)*"
)
READ_ONLY_VETO = (
    r"[^\t\x20-\x7e]|[\\\x60$(){}<>^!]|--%|%[;&|]|(?i:(?:\A|[^-A-Za-z0-9_])(?:export|"
    r"declare|typeset|set|setenv|alias|function|sal|nal|set-alias|new-alias|doskey|hash"
    r")(?:[^-A-Za-z0-9_]|$))"
)

LEFTHOOK_DISABLED = [
    ("0", "[BLOCKED BY HISS] LEFTHOOK=0 detected in environment. Evasion prohibited."),
    (
        "false",
        "[BLOCKED BY HISS] LEFTHOOK=false detected in environment. Evasion prohibited.",
    ),
]
LEFTHOOK_NARROWING = ("LEFTHOOK_EXCLUDE", "LEFTHOOK_SKIP")


class Blocked(Exception):
    pass


def read_payload(stream):
    """Read one bounded tool-call payload and return (command, cwd)."""
    raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("hook input exceeds " + str(MAX_INPUT_BYTES) + " bytes")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("hook input must be one JSON object")
    cwd = payload.get("cwd")
    if cwd is None:
        cwd = ""
    elif not isinstance(cwd, str):
        raise ValueError("cwd must be text")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input must be an object")
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("tool_input.command must be nonempty text")
    return command, cwd


def read_payload_command(stream):
    """Read one bounded tool-call payload and require a shell command."""
    return read_payload(stream)[0]


def pending_call():
    """Select the pending (command, cwd) from arguments or standard input."""
    if len(sys.argv) > 1:
        return " ".join(sys.argv[1:]), ""
    if sys.stdin.isatty():
        raise Blocked(NO_INPUT_REFUSAL)
    try:
        return read_payload(sys.stdin.buffer)
    except (ValueError, OSError, RecursionError) as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error


def pending_command():
    """Select the pending command from arguments or standard input."""
    return pending_call()[0]


def check_environment(environ):
    """Reject environment settings that bypass the configured checks."""
    value = environ.get("LEFTHOOK")
    for disabled, refusal in LEFTHOOK_DISABLED:
        if value == disabled:
            raise Blocked(refusal)
    for name in LEFTHOOK_NARROWING:
        if environ.get(name):
            raise Blocked(NARROWING_REFUSAL)


def without_read_only_words(command):
    """Remove read-only command words before judging exempt policy rules."""
    # The words of git log, head, sed -n and the other read-only commands READ_ONLY_WORDS
    # names, chained after ;, &&, || or |, belong to that command and are dropped, its name
    # kept. A command holding a construct READ_ONLY_VETO names keeps every word.
    if re.search(READ_ONLY_VETO, command):
        return command
    return re.sub(READ_ONLY_WORDS, r"\1\2", command)


def join_line_continuations(command):
    """Normalize shell line continuations before matching policy rules."""
    # A backslash followed by a newline (LF or CRLF) joins lines without regex backtracking.
    return re.sub(r"\\\r?\n", " ", command)


def commit_command(command, short_pattern):
    """Reuse the short-flag rule's Git option prefilter without its flag tail."""
    head, _, _ = short_pattern.partition(GIT_OPTION_RUN_JOIN)
    domain = head + GIT_OPTION_RUN_JOIN + r"commit\b|am\b)"
    return search(domain, join_line_continuations(command))


def command_segments(command, short_pattern):
    """Scan executable message bodies iteratively, with no recursive parser calls."""
    queue, parts = [(command, False)], []
    for index in range(len(command) + 1):
        if index >= len(queue):
            break
        spans, nested = scan_shell_input(queue[index], short_pattern)
        parts.extend(spans)
        queue.extend(nested)
        if len(queue) > len(command) + 1:
            raise ValueError(
                f"invalid shell command: executable span bound exceeded: {len(command) + 1}"
            )
    return parts


def scan_shell_input(source, short_pattern):
    """Choose command parsing or executable extraction from document data."""
    command, document = source
    if not document:
        return scan_command_spans(command, short_pattern)
    spans = CommandSpans(command, short_pattern)
    for _ in range(len(command)):
        if spans.position >= len(command):
            break
        spans.document_step()
    if spans.stack:
        raise ValueError("invalid shell command: unbalanced shell stack")
    if spans.documents:
        raise ValueError("invalid shell command: unterminated here-document")
    spans.nested.extend((execution, False) for execution in spans.word_executions)
    return [], spans.nested


def scan_command_spans(command, short_pattern):
    """Mask data operands while collecting executable message substitutions."""
    if not commit_command(command, short_pattern):
        return [(command, bool(re.search(READ_ONLY_VETO, command)))], []
    spans = CommandSpans(command, short_pattern)
    for _ in range(len(command)):
        if spans.position >= len(command):
            break
        spans.step()
    spans.split(len(command), len(command))
    if spans.stack:
        raise ValueError("invalid shell command: unbalanced shell stack")
    if spans.documents:
        raise ValueError("invalid shell command: unterminated here-document")
    if spans.whole:
        return [("".join(spans.judged), True)], spans.nested
    return spans.parts, spans.nested


class CommandSpans:
    """Walk raw shell spans with bounded frames and here-document body lines."""

    nesting_limit = 16
    here_line_limit = 256
    state_start = READ_ONLY_VETO.index("(?i:")
    state_pattern = READ_ONLY_VETO[state_start:]
    here_pattern = r"^<<(-?)[ \t]*(\"[^\"]*\"|'[^']*'|[-A-Za-z0-9_]+)"
    redirect_pattern = r"^&?[<>](?:[<>|]|&[0-9-]*)?"
    data_option_pattern = re.compile(
        r"^(--(?:message|file|reuse-message|reedit-message|author|date)(=|$)|-[mFCc])"
    )
    array_expansion_pattern = re.compile(
        r"\$(?:@|\{(?:@|!?[A-Za-z_][A-Za-z0-9_]*\[@\]|![A-Za-z_][A-Za-z0-9_]*@\}))"
    )
    literal_pattern = re.compile(r'[^"\\$\x60\n]+')

    def __init__(self, command, short_pattern):
        """Initialize raw offsets, data masking and the shell-state veto."""
        self.command, self.judged = command, list(command)
        self.short_pattern, self.uncertain = short_pattern, False
        self.parts, self.stack, self.documents = [], [], []
        self.position = self.start = self.here_lines = 0
        self.whole = bool(re.search(self.state_pattern, command))
        self.whole |= bool(re.search(r"--%|%[;&|]", command))
        self.word_start = self.execution_start = -1
        self.execution_depth = 0
        self.next_data = self.redirect_data = self.word_expansion = False
        self.word_splitting = False
        self.arguments_uncertain = False
        self.command_word_seen = False
        self.git_command = ""
        self.word_executions, self.nested = [], []

    def top(self):
        """Return the innermost quote or substitution terminator."""
        return self.stack[-1] if self.stack else ""

    def push(self, closer):
        """Bound simultaneously open lexical frames; fail closed at the limit."""
        if len(self.stack) == self.nesting_limit:
            raise ValueError("invalid shell command: nesting bound exceeded: 16")
        self.stack.append(closer)
        return True

    def quoted_step(self):
        """Handle escapes and constructs also active inside double quotes."""
        ch = self.command[self.position]
        if ch == "\\":
            self.uncertain = True
            self.position += 2
            if self.position > len(self.command):
                raise ValueError("invalid shell command: trailing escape")
            return True, True
        if ch in ('"', "\x60"):
            if self.top() == ch:
                self.close_frame()
            elif ch == "\x60":
                return True, self.open_execution("\x60", 1)
            else:
                self.push(ch)
            self.position += 1
            return True, True
        if ch == "$":
            self.mark_expansion()
            if self.command.startswith("$(", self.position):
                return True, self.open_execution(")", 2)
        return False, True

    def step(self):
        """Advance a word or construct, retaining double-quoted punctuation."""
        if self.word_step():
            return True
        handled, ok = self.quoted_step()
        if handled:
            return ok
        if self.top() == '"':
            literal = self.literal_pattern.match(self.command, self.position)
            if literal:
                self.position = literal.end()
                return True
            self.uncertain |= self.command[self.position] == "\n"
            self.position += 1
            return True
        return self.structural_step()

    def structural_step(self):
        """Interpret punctuation only outside literal double-quoted text."""
        ch = self.command[self.position]
        if ch == "'":
            return self.single_quote()
        if ch in "()":
            return self.parenthesis(ch)
        if ch == "#":
            return self.comment()
        return self.boundary_step(ch)

    def boundary_step(self, ch):
        """Handle boundaries, redirections and ordinary unquoted characters."""
        if ch in "<>":
            return self.redirect_or_execution()
        if ch == "\n":
            return self.newline()
        if ch in ";&|":
            return self.separator()
        self.control_character(ch)
        self.position += 1
        return True

    def word_step(self):
        """Start outer words and complete them at ordinary blanks."""
        if self.stack:
            return False
        if self.command[self.position] in " \t":
            self.finish_word(self.position)
            self.position += 1
            return True
        if self.word_start < 0 and self.word_boundary():
            self.word_start = self.position
        return False

    def finish_word(self, end):
        """Exclude only a data operand; other expansions retain the full scan."""
        if self.word_start < 0:
            return
        start = self.word_start
        word = self.command[start:end]
        self.enter_git_command(word, end)
        data = self.next_data or self.redirect_data
        self.mask_word(word, end)
        self.command_word_seen |= not self.redirect_data
        self.nested.extend((execution, False) for execution in self.word_executions)
        if data:
            self.next_data = self.next_data and self.redirect_data
        self.word_start = self.execution_start = -1
        self.word_expansion = self.word_splitting = self.redirect_data = False
        self.word_executions = []

    def mask_word(self, word, end):
        """Exclude data; retain splitting after the command word, before subcommands."""
        offset = self.data_offset(word)
        if offset >= 0 and not self.word_splitting and not self.arguments_uncertain:
            self.mask(self.word_start + offset, end)
        else:
            self.uncertain |= self.word_expansion
        self.arguments_uncertain |= self.command_word_seen and self.word_splitting

    def enter_git_command(self, word, end):
        """Identify the Git subcommand before interpreting its operands."""
        if self.git_command or word not in ("commit", "am"):
            return
        start = self.start
        if commit_command(self.command[start:end], self.short_pattern):
            self.git_command = word

    def data_offset(self, word):
        """Identify a full data operand or an option's attached value."""
        if self.next_data or self.redirect_data:
            return 0
        if self.git_command != "commit":
            return -1
        option = self.data_option_pattern.match(word)
        if option is None:
            return -1
        self.next_data = option.end() == len(word) and not option[0].endswith("=")
        return option.end()

    def mask(self, start, end):
        """Remove data from short-option matching without changing offsets."""
        self.judged[start:end] = " " * (end - start)

    def mark_expansion(self):
        """Retain splitting for array expansions even inside double quotes."""
        self.word_expansion = True
        self.word_splitting |= not self.stack or (
            self.execution_start < 0
            and self.array_expansion_pattern.match(self.command, self.position)
            is not None
        )

    def redirect_or_execution(self):
        """Recognise process substitutions before ordinary redirections."""
        if self.command.startswith(("<(", ">("), self.position):
            self.word_splitting = True
            return self.open_execution(")", 2)
        return self.redirection()

    def open_execution(self, closer, width):
        """Record the outermost executable body within the current word."""
        self.mark_expansion()
        if self.execution_start < 0:
            self.execution_start = self.position + width
            self.execution_depth = len(self.stack) + 1
        self.position += width
        return self.push(closer)

    def close_frame(self):
        """Retain executable bodies for independent iterative command scans."""
        if len(self.stack) == self.execution_depth:
            start, end = self.execution_start, self.position
            self.word_executions.append(self.command[start:end])
            self.execution_start, self.execution_depth = -1, 0
        self.stack.pop()

    def parenthesis(self, ch):
        """Handle grouping independently from other structural characters."""
        if ch == "(":
            self.whole |= self.top() != ")"
            self.position += 1
            return self.push(")")
        if self.top() == ")":
            self.close_frame()
        else:
            self.whole = True
        self.position += 1
        return True

    def control_character(self, ch):
        """Keep unsupported syntax and positional globs conservative."""
        if self.stack:
            return
        glob = ch in "*?["
        self.word_expansion |= glob
        self.word_splitting |= glob
        if ch in "{}^!" or ord(ch) > 126 or ord(ch) < 32 and ch != "\t":
            self.whole = True

    def word_boundary(self):
        """Reject escaped blanks and operators as lexical word boundaries."""
        if self.position == 0:
            return True
        if self.command[self.position - 1] not in " \t\n;|&(<>":
            return False
        escapes = 0
        for index in range(self.position - 2, -1, -1):
            if self.command[index] != "\\":
                break
            escapes += 1
        return escapes % 2 == 0

    def comment(self):
        """Ignore word-starting comments, including quotes and backslashes."""
        if not self.word_boundary():
            self.position += 1
            return True
        end = self.command.find("\n", self.position)
        if end < 0:
            end = len(self.command)
        self.mask(self.position, end)
        self.uncertain |= bool(self.stack)
        self.position = end
        return True

    def document_data(self, document, start):
        """Exclude body text while keeping executable expansions available."""
        position = self.position
        body = self.command[start:position]
        self.mask(start, self.position)
        if document[4] and any(ch in body for ch in "$\x60"):
            self.word_expansion = True
            self.nested.append((body, True))

    def document_step(self):
        """Treat document text as data; parse only executable substitutions."""
        if self.stack:
            return self.step()
        ch = self.command[self.position]
        if ch == "\\":
            self.position += min(2, len(self.command) - self.position)
        elif self.command.startswith("$(", self.position):
            return self.open_execution(")", 2)
        elif ch == "\x60":
            return self.open_execution("\x60", 1)
        else:
            self.position += 1
        return True

    def separator(self):
        """Distinguish combined-output redirection from command boundaries."""
        if self.command.startswith("&>", self.position):
            return self.redirection()
        if not self.stack:
            self.split(self.position, self.position + 1)
        self.position += 1
        return True

    def single_quote(self):
        """Consume literal text; refuse an unmatched quote."""
        end = self.command.find("'", self.position + 1)
        if end < 0:
            raise ValueError("invalid shell command: unbalanced quote")
        end += 1
        start = self.position
        literal = self.command[start:end]
        self.uncertain |= "\n" in literal or "\r" in literal
        self.position = end
        return True

    def split(self, end, next_position):
        """Refuse splitting commit/am arguments before resetting command context."""
        self.finish_word(end)
        if self.git_command and self.arguments_uncertain and not self.stack:
            raise ValueError(
                "argument list unknown at scan time: write arguments literally or quote expansion"
            )
        start = self.start
        part = "".join(self.judged[start:end])
        self.whole |= self.uncertain and commit_command(part, self.short_pattern)
        self.parts.append(
            (part, bool(re.search(READ_ONLY_VETO, self.command[start:end])))
        )
        self.start = next_position
        self.uncertain = False
        self.next_data = self.redirect_data = False
        self.arguments_uncertain = False
        self.command_word_seen = False
        self.git_command = ""

    def redirection(self):
        """Keep descriptor duplication and document openers in their span."""
        if not self.stack:
            self.finish_word(self.position)
        position = self.position
        rest = self.command[position:]
        if rest.startswith("<<"):
            match = re.match(self.here_pattern, rest)
            if match is None:
                raise ValueError(
                    "invalid shell command: unsupported here-document delimiter"
                )
            if len(self.documents) == self.nesting_limit:
                raise ValueError(
                    "invalid shell command: pending here-document bound exceeded: 16"
                )
            delimiter = match[2].strip("\"'")
            self.documents.append(
                (
                    delimiter,
                    match[1] == "-",
                    len(self.parts),
                    len(self.stack),
                    delimiter == match[2],
                )
            )
            self.position += match.end()
            return True
        redirect = re.match(self.redirect_pattern, rest)[0]
        self.position += len(redirect)
        self.redirect_data = not self.stack and not any(
            ch in redirect for ch in "0123456789-"
        )
        return True

    def newline(self):
        """Consume bounded document bodies before ending an outer command."""
        depth = len(self.stack)
        has_document = any(doc[3] == depth for doc in self.documents)
        self.uncertain |= depth > 0 and not has_document
        self.position += 1
        if depth == 0:
            self.split(self.position - 1, self.position)
        remaining = []
        for document in self.documents:
            if document[3] != depth:
                remaining.append(document)
                continue
            body_start = self.position
            self.document_body(document[0], document[1])
            self.document_data(document, body_start)
        self.documents = remaining
        if depth == 0:
            self.start = self.position
        return True

    def document_body(self, delimiter, tabs):
        """Consume bounded body lines; refuse unterminated or over-bound input."""
        while self.here_lines < self.here_line_limit:
            if self.position >= len(self.command):
                break
            self.here_lines += 1
            position = self.position
            line, found, _ = self.command[position:].partition("\n")
            self.position += len(line) + bool(found)
            if tabs:
                line = line.lstrip("\t")
            if line == delimiter:
                return True
        if self.here_lines == self.here_line_limit:
            raise ValueError(
                "invalid shell command: here-document body-line bound exceeded: 256"
            )
        raise ValueError("invalid shell command: unterminated here-document")


def search_command(pattern, text, segments, short_pattern):
    """Search short commit/am flags after each span's read-only exemption."""
    if pattern != short_pattern:
        return search(pattern, text)
    for segment in segments:
        text, veto = segment
        if not veto:
            text = without_read_only_words(text)
        if "-" in text and search(
            pattern, join_line_continuations(text).replace("\n", " ")
        ):
            return True
    return False


CONFLICT_LIMIT = 256
CONFLICT_ATTR_BYTES = 65536
CONFLICT_PRELUDE = (
    "!",
    "if",
    "then",
    "else",
    "elif",
    "while",
    "until",
    "do",
    "time",
    "command",
    "builtin",
    "exec",
    "nohup",
    "setsid",
)
CONFLICT_ENV_BOOL = ("-i", "--ignore-environment", "-0", "--null", "-v", "--debug")
CONFLICT_GIT_BOOL = (
    "--no-pager",
    "-p",
    "--paginate",
    "-P",
    "--no-optional-locks",
    "--no-lazy-fetch",
    "--no-replace-objects",
    "--no-advice",
)
CONFLICT_GIT_VAL = (
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
)
CONFLICT_TAINTED_CFG = ("core.attributesfile", "core.worktree", "core.bare")
CONFLICT_SHARED_SAFE = (
    "-q",
    "--quiet",
    "--no-quiet",
    "--progress",
    "--no-progress",
    "--overlay",
    "--no-overlay",
    "--ignore-skip-worktree-bits",
    "--no-ignore-skip-worktree-bits",
)
CONFLICT_CHECKOUT_SAFE = (
    "-f",
    "--force",
    "--no-force",
    "--overwrite-ignore",
    "--no-overwrite-ignore",
    "--ignore-other-worktrees",
    "--no-ignore-other-worktrees",
)
CONFLICT_RESTORE_SAFE = (
    "-W",
    "--worktree",
    "--no-worktree",
    "--ignore-unmerged",
    "--no-ignore-unmerged",
)
CONFLICT_INDEX_SAFE = (
    "-u",
    "--index",
    "--no-index",
    "-q",
    "--quiet",
    "--no-quiet",
    "-f",
    "--force",
    "--no-force",
    "-n",
    "--no-create",
    "--create",
    "--temp",
    "--no-temp",
    "--ignore-skip-worktree-bits",
    "--no-ignore-skip-worktree-bits",
)


class ConflictTokens:
    """Split a shell command into static literal statements, failing closed."""

    def __init__(self, command):
        """Initialize lexical state for bounded conflict-side statement splitting."""
        self.command = command
        self.pos = 0
        self.quote = ""
        self.in_word = False
        self.word = []
        self.current = []
        self.statements = []

    def parse(self):
        """Return literal token lists per statement, or None on dynamic syntax."""
        if len(self.command) > MAX_SCAN_CHARS:
            return None
        for _ in range(len(self.command) + 1):
            if self.pos >= len(self.command):
                break
            if not self.step():
                return None
        if self.quote or not self.flush_statement():
            return None
        return self.statements

    def step(self):
        """Advance one byte or escape sequence under the active quote mode."""
        if self.quote == "'":
            return self.single_step()
        if self.quote == '"':
            return self.double_step()
        return self.unquoted_step()

    def single_step(self):
        """Consume literal single-quoted bytes while refusing embedded newlines."""
        ch = self.command[self.pos]
        if ch in "\r\n":
            return False
        self.pos += 1
        if ch == "'":
            self.quote = ""
            return True
        self.word.append(ch)
        return True

    def double_step(self):
        """Consume double-quoted bytes while refusing expansions and newlines."""
        ch = self.command[self.pos]
        if ch in "$\x60\r\n":
            return False
        if ch == '"':
            self.quote = ""
            self.pos += 1
            return True
        if ch == "\\":
            return self.double_escape()
        self.word.append(ch)
        self.pos += 1
        return True

    def consume_continuation(self):
        """Skip an unquoted or double-quoted backslash-newline continuation."""
        if self.command.startswith("\\\n", self.pos):
            self.pos += 2
            return True
        if self.command.startswith("\\\r\n", self.pos):
            self.pos += 3
            return True
        return False

    def double_escape(self):
        """Resolve one backslash sequence inside double quotes."""
        if self.consume_continuation():
            return True
        if self.pos + 1 >= len(self.command):
            return False
        nxt = self.command[self.pos + 1]
        if nxt in '"\\$\x60':
            self.word.append(nxt)
            self.pos += 2
            return True
        self.word.append("\\")
        self.pos += 1
        return True

    def unquoted_step(self):
        """Consume unquoted syntax, splitting statements and refusing expansions."""
        ch = self.command[self.pos]
        if ch in " \t":
            self.pos += 1
            return self.flush_word()
        if ch in ('"', "'"):
            self.in_word = True
            self.quote = ch
            self.pos += 1
            return True
        if ch == "\\":
            return self.unquoted_escape()
        if ch in ";\n":
            self.pos += 1
            return self.flush_statement()
        if ch in "&|":
            return self.operator_step()
        return self.comment_step() if ch == "#" else self.plain_step(ch)

    def unquoted_escape(self):
        """Consume an unquoted line continuation or two-character backslash escape."""
        if self.consume_continuation():
            return True
        if self.pos + 1 >= len(self.command):
            return False
        self.in_word = True
        self.word.append(self.command[self.pos + 1])
        self.pos += 2
        return True

    def plain_step(self, ch):
        """Append one ordinary byte while refusing dynamic shell metacharacters."""
        if ch in "$\x60()<>!{}\r":
            return False
        self.in_word = True
        self.word.append(ch)
        self.pos += 1
        return True

    def operator_step(self):
        """Split at &, &&, | and || while refusing combined redirections."""
        pos = self.pos
        end = pos + 2
        pair = self.command[pos:end]
        if pair in ("&>", "|&"):
            return False
        self.pos += 2 if pair in ("&&", "||") else 1
        return self.flush_statement()

    def comment_step(self):
        """Skip a word-starting comment to end of line or keep # inside a word."""
        if self.in_word:
            self.word.append("#")
            self.pos += 1
            return True
        end = self.command.find("\n", self.pos)
        self.pos = len(self.command) if end < 0 else end
        return True

    def flush_word(self):
        """Append the accumulated token to the current statement within bounds."""
        if not self.in_word:
            return True
        if len(self.current) >= CONFLICT_LIMIT:
            return False
        self.current.append("".join(self.word))
        self.word = []
        self.in_word = False
        return True

    def flush_statement(self):
        """Finish any pending token and record a non-empty statement."""
        if not self.flush_word():
            return False
        if not self.current:
            return True
        if len(self.statements) >= CONFLICT_LIMIT:
            return False
        self.statements.append(self.current)
        self.current = []
        return True


def allows_generated_conflict_side(command, cwd=""):
    """Allow conflict-side git commands only when every path is linguist-generated."""
    statements = ConflictTokens(command).parse()
    if not statements:
        return False
    current_dir = resolve_initial_conflict_dir(cwd)
    exempted = 0
    for statement in statements[:CONFLICT_LIMIT]:
        current_dir, matched, allowed = evaluate_conflict_statement(
            statement, current_dir
        )
        if matched and not allowed:
            return False
        if matched:
            exempted += 1
    return exempted > 0


def resolve_initial_conflict_dir(cwd):
    """Resolve the hook input cwd or fall back to the process working directory."""
    try:
        return os.path.abspath(cwd if cwd else os.getcwd())
    except OSError:
        return ""


def evaluate_conflict_statement(tokens, current_dir):
    """Judge one statement, returning (next_dir, matched_conflict, allowed)."""
    cmd, rest, stmt_dir, tainted = unwrap_conflict_prelude(tokens, current_dir)
    if not cmd:
        return current_dir, False, True
    if cmd == "cd":
        return resolve_conflict_cd(rest, stmt_dir), False, True
    if cmd in ("pushd", "popd"):
        return "", False, True
    if cmd == "xargs":
        has_git = any(is_conflict_git_program(tok) for tok in rest[:CONFLICT_LIMIT])
        return current_dir, has_git, False
    if not is_conflict_git_program(cmd):
        return current_dir, False, True
    return evaluate_git_conflict_call(rest, current_dir, stmt_dir, tainted)


def evaluate_git_conflict_call(args, current_dir, stmt_dir, tainted):
    """Evaluate one git command after prelude unwrapping."""
    sub, sub_args, git_dir, opt_tainted = parse_git_conflict_global(args, stmt_dir)
    triggered, operands, valid = parse_conflict_subcommand(sub, sub_args)
    if not triggered:
        return current_dir, False, True
    if not valid or tainted or opt_tainted or not git_dir:
        return current_dir, True, False
    return current_dir, True, all_operands_linguist_generated(git_dir, operands)


def is_conflict_git_program(token):
    """Report whether token names a git executable."""
    base = token.replace("\\", "/").rsplit("/", 1)[-1]
    return base in ("git", "git.exe")


def unwrap_conflict_prelude(tokens, base_dir):
    """Strip leading assignments, shell keywords and env wrappers."""
    directory = base_dir
    tainted = False
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        name = conflict_assignment_name(tok)
        if name:
            tainted |= name.startswith("GIT_")
            idx += 1
            continue
        if tok in CONFLICT_PRELUDE:
            idx += 1
            continue
        if tok == "env":
            idx, directory, env_bad = consume_conflict_env(tokens, idx + 1, directory)
            tainted |= env_bad
            continue
        nxt = idx + 1
        return tok, tokens[nxt:], directory, tainted
    return "", [], directory, tainted


def conflict_assignment_name(token):
    """Return the variable name when token is a shell NAME=VALUE assignment."""
    name, sep, _ = token.partition("=")
    if not sep or not name:
        return ""
    if not (name[0].isalpha() or name[0] == "_"):
        return ""
    for ch in name[1:CONFLICT_LIMIT]:
        if not (ch.isalnum() or ch == "_"):
            return ""
    return name


def consume_conflict_env(tokens, start, base_dir):
    """Consume env options and inline assignments up to the wrapped command."""
    directory = base_dir
    tainted = False
    idx = start
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        if tok == "--":
            return idx + 1, directory, tainted
        name = conflict_assignment_name(tok)
        if name:
            tainted |= name.startswith("GIT_")
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            return idx, directory, tainted
        idx, directory, bad = step_conflict_env_option(tokens, idx, directory)
        tainted |= bad
    return len(tokens), directory, tainted


def step_conflict_env_option(tokens, idx, directory):
    """Consume one env option and return (next_index, directory, tainted)."""
    tok = tokens[idx]
    if tok in CONFLICT_ENV_BOOL:
        return idx + 1, directory, False
    if tok.startswith("--unset=") or (tok.startswith("-u") and len(tok) > 2):
        return idx + 1, directory, False
    if tok.startswith("--chdir="):
        return idx + 1, join_conflict_dir(directory, tok[8:]), False
    if tok.startswith("-C") and len(tok) > 2:
        return idx + 1, join_conflict_dir(directory, tok[2:]), False
    return separate_conflict_env_option(tokens, idx, directory)


def separate_conflict_env_option(tokens, idx, directory):
    """Consume space-separated -C/--chdir and -u/--unset flags on env."""
    tok = tokens[idx]
    if tok in ("-C", "--chdir"):
        if idx + 1 >= len(tokens):
            return idx + 1, "", True
        return idx + 2, join_conflict_dir(directory, tokens[idx + 1]), False
    if tok in ("-u", "--unset"):
        if idx + 1 >= len(tokens):
            return idx + 1, directory, True
        return idx + 2, directory, False
    return idx + 1, directory, True


def resolve_conflict_cd(args, base_dir):
    """Resolve a static cd destination or return empty string when unresolved."""
    items = args[1:] if args and args[0] == "--" else args
    if len(items) != 1 or items[0] in ("", "-"):
        return ""
    return join_conflict_dir(base_dir, items[0])


def join_conflict_dir(base_dir, target):
    """Join target onto base_dir, refusing unresolved shell characters."""
    if not base_dir or not target or target.startswith("~"):
        return ""
    if any(ch in "$\x60*?[]{}\x00\r\n" for ch in target):
        return ""
    if os.path.isabs(target):
        return os.path.normpath(target)
    return os.path.normpath(os.path.join(base_dir, target))


def parse_git_conflict_global(tokens, base_dir):
    """Consume git global options, chaining -C paths and marking unsafe flags."""
    directory = base_dir
    tainted = False
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        if not tok.startswith("-") or tok == "-":
            nxt = idx + 1
            return tok, tokens[nxt:], directory, tainted
        if tok == "--":
            after = idx + 2
            sub = tokens[idx + 1] if idx + 1 < len(tokens) else ""
            return sub, tokens[after:], directory, True
        idx, directory, bad = step_git_conflict_global(tokens, idx, directory)
        tainted |= bad
    return "", [], directory, tainted


def step_git_conflict_global(tokens, idx, directory):
    """Process one git global option token and return (next_idx, dir, tainted)."""
    tok = tokens[idx]
    if tok in CONFLICT_GIT_BOOL:
        return idx + 1, directory, False
    if tok.startswith("-C"):
        return consume_git_global_dir(tokens, idx, directory)
    if tok.startswith("-c"):
        return consume_git_global_cfg(tokens, idx, directory)
    if tok in CONFLICT_GIT_VAL:
        return min(idx + 2, len(tokens)), directory, True
    return idx + 1, directory, True


def consume_git_global_dir(tokens, idx, directory):
    """Resolve git -C <dir> and -C<dir>, preserving directory on empty -C."""
    tok = tokens[idx]
    if len(tok) > 2:
        return idx + 1, join_conflict_dir(directory, tok[2:]), False
    if idx + 1 >= len(tokens):
        return idx + 1, "", True
    val = tokens[idx + 1]
    next_dir = join_conflict_dir(directory, val) if val else directory
    return idx + 2, next_dir, False


def consume_git_global_cfg(tokens, idx, directory):
    """Validate git -c <key=val> and -c<key=val> against attribute overrides."""
    tok = tokens[idx]
    if len(tok) > 2:
        return idx + 1, directory, is_tainted_git_config(tok[2:])
    if idx + 1 >= len(tokens):
        return idx + 1, directory, True
    return idx + 2, directory, is_tainted_git_config(tokens[idx + 1])


def is_tainted_git_config(pair):
    """Refuse git -c overrides that redirect attributes or working tree roots."""
    key, sep, _ = pair.partition("=")
    if not sep or not key:
        return True
    lower = key.strip().lower()
    return lower in CONFLICT_TAINTED_CFG or lower.startswith("attr.")


def parse_conflict_subcommand(sub, args):
    """Classify a git subcommand and extract path operands on conflict flags."""
    if sub == "merge":
        return parse_conflict_merge(args), [], False
    if sub in ("checkout", "restore"):
        return parse_conflict_checkout_restore(sub, args)
    if sub == "checkout-index":
        return parse_conflict_checkout_index(args)
    return False, [], True


def parse_conflict_merge(args):
    """Report whether git merge arguments select the ours merge strategy."""
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(args):
            break
        tok = args[idx]
        if tok == "--":
            return False
        if tok == "--strategy=ours" or is_short_strategy_flag(tok, "sours"):
            return True
        if tok == "--strategy" or is_short_strategy_flag(tok, "s"):
            if idx + 1 < len(args) and args[idx + 1] == "ours":
                return True
            idx += 2
            continue
        idx += 1
    return False


def is_short_strategy_flag(token, suffix):
    """Report whether token is a single-dash merge flag bundle ending in suffix."""
    if len(token) <= 1 or not token.startswith("-") or token.startswith("--"):
        return False
    if not token.endswith(suffix):
        return False
    end = len(token) - len(suffix)
    return all(ch in "nevq" for ch in token[1:end])


def parse_conflict_checkout_restore(sub, args):
    """Parse git checkout or restore for --ours/--theirs and path operands."""
    after_sep = False
    triggered = False
    valid = True
    operands = []
    for tok in args[:CONFLICT_LIMIT]:
        if not after_sep and tok == "--":
            after_sep = True
            continue
        if not after_sep and tok.startswith("-"):
            trig, ok = classify_checkout_restore_flag(sub, tok)
            triggered = triggered or trig
            valid = valid and ok
            continue
        operands.append(tok)
    return triggered, operands, valid


def classify_checkout_restore_flag(sub, flag):
    """Classify one checkout or restore option for side trigger and safety."""
    if len(flag) >= 4 and ("--ours".startswith(flag) or "--theirs".startswith(flag)):
        return True, True
    if flag in CONFLICT_SHARED_SAFE:
        return False, True
    extra = CONFLICT_CHECKOUT_SAFE if sub == "checkout" else CONFLICT_RESTORE_SAFE
    short_ok = "fq23" if sub == "checkout" else "qW23"
    if flag in extra:
        return False, True
    return classify_checkout_restore_short(flag, short_ok)


def classify_checkout_restore_short(flag, short_ok):
    """Classify a single-dash option bundle on git checkout or restore."""
    if len(flag) <= 1 or not flag.startswith("-") or flag.startswith("--"):
        return False, False
    body = flag[1:]
    has_side = "2" in body or "3" in body
    if all(ch in short_ok for ch in body):
        return has_side, True
    if has_side and all(ch in "dfmpltqSW23" for ch in body):
        return True, False
    return False, False


def parse_conflict_checkout_index(args):
    """Parse git checkout-index for --stage=2/3 and path operands."""
    after_sep = False
    triggered = False
    valid = True
    operands = []
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(args):
            break
        tok = args[idx]
        if not after_sep and tok == "--":
            after_sep = True
            idx += 1
            continue
        if not after_sep and tok.startswith("-"):
            idx, trig, ok = classify_checkout_index_flag(args, idx)
            triggered = triggered or trig
            valid = valid and ok
            continue
        operands.append(tok)
        idx += 1
    return triggered, operands, valid


def classify_checkout_index_flag(args, idx):
    """Inspect one git checkout-index option token."""
    tok = args[idx]
    if tok in CONFLICT_INDEX_SAFE:
        return idx + 1, False, True
    if len(tok) > 1 and tok.startswith("-") and not tok.startswith("--"):
        if all(ch in "uqfn" for ch in tok[1:]):
            return idx + 1, False, True
    return classify_checkout_index_stage(args, idx)


def classify_checkout_index_stage(args, idx):
    """Parse --stage=<n> and --stage <n> on git checkout-index."""
    tok = args[idx]
    opt, sep, val = tok.partition("=")
    if sep and len(opt) >= 5 and "--stage".startswith(opt):
        trig, ok = classify_stage_value(val)
        return idx + 1, trig, ok
    if not sep and len(tok) >= 5 and "--stage".startswith(tok):
        if idx + 1 >= len(args):
            return idx + 1, True, False
        trig, ok = classify_stage_value(args[idx + 1])
        return idx + 2, trig, ok
    return idx + 1, False, False


def classify_stage_value(value):
    """Classify a checkout-index --stage value for stage 2/3 trigger and validity."""
    if value in ("2", "3"):
        return True, True
    return False, value in ("1", "all")


def valid_conflict_operand(directory, operand):
    """Reject missing, dot, directory, glob, magic, backslash and dynamic paths."""
    if operand in ("", ".", "..") or operand.endswith(("/", "/.", "/..")):
        return False
    if operand[0] in (":", "~") or any(ch in "*?[]{}$\x60\\\x00\r\n" for ch in operand):
        return False
    return not os.path.isdir(os.path.join(directory, operand))


def all_operands_linguist_generated(directory, operands):
    """Verify every operand resolves to linguist-generated set or true in directory."""
    if not operands or len(operands) > CONFLICT_LIMIT or not os.path.isdir(directory):
        return False
    if not all(
        valid_conflict_operand(directory, op) for op in operands[:CONFLICT_LIMIT]
    ):
        return False
    stdout = run_conflict_check_attr(directory, operands)
    if not stdout:
        return False
    fields = stdout.decode("utf-8", errors="replace").split("\x00")
    if len(fields) != 3 * len(operands) + 1 or fields[-1] != "":
        return False
    for index, operand in enumerate(operands[:CONFLICT_LIMIT]):
        base = 3 * index
        if (
            fields[base] != operand
            or fields[base + 1] != "linguist-generated"
            or fields[base + 2] not in ("set", "true")
        ):
            return False
    return True


def run_conflict_check_attr(directory, operands):
    """Execute git check-attr -z linguist-generated with a bounded timeout."""
    try:
        result = subprocess.run(
            ["git", "check-attr", "-z", "linguist-generated", "--", *operands],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return b""
    if result.returncode != 0 or len(result.stdout) > CONFLICT_ATTR_BYTES:
        return b""
    return result.stdout


# The git rule with an option run (the short skip flag rule) is searched once per run (#1283).
# re retries a rule at every git it finds, and a git inside an option token (-git, --x=git,
# -C dir/git) starts at a boundary of the run an earlier git already walked: each retry walked
# the rest of that run again, quadratic in the line. A start at a walked boundary reaches the
# same end, and only a run's end can be followed by the rest of the rule (every option starts
# with a blank and a dash), so skipping it keeps re.search's answer. The adopter interceptor
# carries this code byte for byte (TestEmittedInterceptorSearchesLikeTheEngineGuard).
GIT_OPTION_RUN_HEAD = r"\bgit("
GIT_OPTION_RUN_JOIN = r")*\s+("


def search(pattern, text):
    """re.search(pattern, text) is not None, with the git option-run rule in linear time."""
    literals = RULE_PREFILTERS.get(pattern, ())
    if literals and not any(literal in text for literal in literals):
        return False
    head, join, tail = pattern.partition(GIT_OPTION_RUN_JOIN)
    if not join or not head.startswith(GIT_OPTION_RUN_HEAD):
        return re.search(pattern, text) is not None
    first = len(GIT_OPTION_RUN_HEAD)
    option = re.compile(head[first:])
    rest = re.compile(r"\s+(" + tail)
    walked = set()
    for found in re.finditer(r"\bgit", text):
        position = found.end()
        if position in walked:
            continue
        while position not in walked:
            walked.add(position)
            step = option.match(text, position)
            if step is None or step.end() == position:
                break
            position = step.end()
        if rest.match(text, position):
            return True
    return False


def check_command(command, cwd=""):
    """Reject oversized commands and commands matching the evasion policy."""
    raw_command = command
    command = join_line_continuations(command)
    # re backtracks, so a longer command or line could stall this script past the harness's
    # hook timeout. Such a command is refused, never truncated.
    if len(command) > MAX_SCAN_CHARS:
        raise Blocked(SCAN_BOUND_REFUSAL)
    if max(len(line) for line in command.split("\n")) > MAX_SCAN_LINE_CHARS:
        raise Blocked(SCAN_BOUND_REFUSAL)
    try:
        segments = command_segments(raw_command, READ_ONLY_EXEMPT_1)
    except ValueError as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error
    judged = without_read_only_words(command)
    for pattern, refusal in RULES:
        text = judged if pattern in READ_ONLY_EXEMPT else command
        if search_command(pattern, text, segments, READ_ONLY_EXEMPT_1):
            if pattern == CONFLICT_SIDE_PATTERN and allows_generated_conflict_side(
                raw_command, cwd
            ):
                continue
            reason = (refusal + pattern).encode()[:MAX_REASON_BYTES]
            raise Blocked(reason.decode(errors="ignore"))


def main():
    """Validate the pending tool call and exit with the harness refusal status."""
    try:
        check_environment(os.environ)
        command, cwd = pending_call()
        check_command(command, cwd)
    except Blocked as blocked:
        sys.stderr.write(str(blocked) + "\n")
        sys.exit(BLOCK_EXIT)
    sys.exit(0)


if __name__ == "__main__":
    main()
