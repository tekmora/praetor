// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"regexp"
	"strings"
	"unicode"
)

// engineForgeRepository mirrors the public identity in the engine's .standards.yaml.
// Installed adopters run outside the engine checkout, so carry both forge identities with them.
const (
	engineForgeRepository       = "tekmora/praetor"
	formerEngineForgeRepository = "cordanaLLM/praetor"
)

// engineUsesRepositoryPattern builds a case-insensitive POSIX ERE from the two slugs.
func engineUsesRepositoryPattern() string {
	repositories := [...]string{engineForgeRepository, formerEngineForgeRepository}
	var pattern strings.Builder
	pattern.WriteByte('(')
	for i, repository := range repositories {
		if i > 0 {
			pattern.WriteByte('|')
		}
		for _, char := range repository {
			upper, lower := unicode.ToUpper(char), unicode.ToLower(char)
			if upper == lower {
				pattern.WriteString(regexp.QuoteMeta(string(char)))
				continue
			}
			pattern.WriteByte('[')
			pattern.WriteRune(upper)
			pattern.WriteRune(lower)
			pattern.WriteByte(']')
		}
	}
	pattern.WriteByte(')')
	return pattern.String()
}

var engineLauncherScript = strings.ReplaceAll(engineLauncherTemplate, "@ENGINE_REPOSITORIES@", engineUsesRepositoryPattern())

// engineLauncherTemplate holds the text of the engine launcher (engineLauncherFile). It is a POSIX shell
// script because a hook must resolve its engine before any Praetor binary runs, and it runs under
// Git Bash on Windows. Its template is a Go constant: the DevContainer bootstrap
// refuses a go:embed directive that is not a registered asset family. The emitted fixture under
// testdata/emitted holds the same text, which scripts/test_emitted_hook_lint.py lints with
// shellcheck, and engine_launcher_test.go runs it against stub binaries.
//
// The text is laid out as shfmt -i 2 -ci writes it, so an adopter's formatter leaves it alone
// (#1282): shfmt aligns the trailing carriage-return guards of adjacent lines into one column, a
// bare comment line sets a statement over 100 columns apart so it does not widen its neighbours,
// and every statement stands on its own line, because shfmt splits a one-line if or subshell into
// lines that would carry no guard. After an edit, run shfmt -w -i 2 -ci over the emitted fixture
// and copy it back here; TestEngineLauncher_Positive_StableUnderShfmt fails until then.
const engineLauncherTemplate = `#!/bin/sh
# SPDX-License-Identifier: EUPL-1.2
# The one place a Praetor Git hook chooses which engine judges the repository (#906).
# Every governance job in lefthook.yml and the fallback pre-commit hook run
# "sh .config/lefthook/engine.sh <praetorctl arguments>" from the repository root.
#
# The engine is the one the repository pins, not the newest binary on PATH. The pin is the
# value of PRAETOR_REF declared in a workflow under .github/workflows ("PRAETOR_REF: <ref>" or
# "PRAETOR_REF=<ref>"), a PRAETOR_COMMIT declaration holding exactly 40 lowercase hexadecimal
# characters, or the uses ref of praetor-adopt / reusable workflows
# ("uses: tekmora/praetor/.github/actions/praetor-adopt@<ref>" or
# "uses: tekmora/praetor/.github/workflows/<workflow>@<ref>", also accepted under cordanaLLM),
# the same declaration a hosted Standards job uses to install the engine with
# "go install <module>/cmd/standardsctl@${PRAETOR_REF}".
# A PRAETOR_REF pin is a commit id of 7 to 40 hexadecimal digits or a release tag such as v1.2.3;
# a branch name moves, so it is no pin. A non-pin uses ref such as @main is treated as unpinned
# (running the engine on PATH). An invalid PRAETOR_COMMIT is noted and ignored.
#
# With a pin, the engine is installed once per pin into
#   ${XDG_CACHE_HOME:-$HOME/.cache}/praetor/engine/<pin>
# by "go install", bounded by PRAETOR_ENGINE_INSTALL_TIMEOUT seconds (default 300), and run
# from there. A pin that cannot be read, is declared twice with different values, or cannot be
# installed fails the hook with a message naming the pin, the cache path and the command that
# fixes it; the hook never falls back to the binary on PATH, which may be a different version.
#
# With no pin the hook runs the binary on PATH, praetorctl first and then the older name
# standardsctl, and says so on standard error.
#
# Every line below ends in a comment sign, blank ones included. praetorctl adopt writes this
# file into repositories whose checkout may give it CRLF line endings (core.autocrlf), and a
# shell reads the carriage return as part of the last word of a line. Behind a comment sign
# it is part of the comment.
set -eu                              #
module=github.com/cordanaLLM/praetor #
package=cmd/standardsctl             #
binary=standardsctl                  #
#
# refuse MESSAGE: the hook fails closed with one line.
refuse() {                     #
  echo "praetor hooks: $*" >&2 #
  exit 1                       #
}                              #
#
timeout=${PRAETOR_ENGINE_INSTALL_TIMEOUT:-300}                                                      #
case "$timeout" in                                                                                  #
  *[!0-9]* | 0 | 00*) refuse "PRAETOR_ENGINE_INSTALL_TIMEOUT='$timeout' must be an integer >= 1" ;; #
esac                                                                                                #
#
# pin_fault REF: succeeds, printing why, when REF is no commit id or release tag.
pin_fault() {                                                                                     #
  case "$1" in                                                                                    #
    *[!0-9a-fA-F]*) ;;                                                                            #
    ???????*) [ "${#1}" -le 40 ] && return 1 ;;                                                   #
  esac                                                                                            #
  case "$1" in                                                                                    #
    v[0-9]*.[0-9]*.[0-9]*)                                                                        #
      major=${1#v}                                                                                #
      major=${major%%.*}                                                                          #
      case "$major" in *[!0-9]*) ;; *)                                                            #
        rem=${1#v"$major".}                                                                       #
        minor=${rem%%.*}                                                                          #
        case "$minor" in *[!0-9]*) ;; *)                                                          #
          rem=${rem#"$minor".}                                                                    #
          patch_digits=${rem%%[!0-9]*}                                                            #
          if [ -n "$patch_digits" ]; then                                                         #
            suffix=${rem#"$patch_digits"}                                                         #
            case "$suffix" in                                                                     #
              "") return 1 ;;                                                                     #
              [-+]*)                                                                              #
                case "$suffix" in                                                                 #
                  *[!A-Za-z0-9._+-]*) ;;                                                          #
                  *) return 1 ;;                                                                  #
                esac                                                                              #
                ;;                                                                                #
            esac                                                                                  #
          fi                                                                                      #
          ;;                                                                                      #
        esac                                                                                      #
        ;;                                                                                        #
      esac                                                                                        #
      ;;                                                                                          #
  esac                                                                                            #
  echo "it is neither a commit id of 7 to 40 hexadecimal digits nor a release tag such as v1.2.3" #
}                                                                                                 #
#
# declared_pins: one "file<TAB>name<TAB>value" line per usable PRAETOR_REF or PRAETOR_COMMIT
# declaration under .github/workflows; invalid PRAETOR_COMMIT values are noted and omitted.
declared_pins() {                                                  #
  for file in .github/workflows/*.yml .github/workflows/*.yaml; do #
    [ -e "$file" ] || continue                                     #
    [ -r "$file" ] || refuse "workflow file $file is not readable" #
    #
    tr -d '\r' <"$file" | sed -n -e 's/^[[:space:]]*\(PRAETOR_REF\)[[:space:]]*[:=][[:space:]]*/\1=/p' -e 's/^[[:space:]]*\(PRAETOR_COMMIT\)[[:space:]]*[:=][[:space:]]*/\1=/p' | sed -e 's/[[:space:]]*#.*$//' -e "s/=[\"']/=/" -e "s/[\"'][[:space:]]*\$//" -e 's/[[:space:]]*$//' | while IFS= read -r declaration; do #
      #
      name=${declaration%%=*}                                                           #
      value=${declaration#*=}                                                           #
      if [ "$name" = PRAETOR_COMMIT ]; then                                             #
        case "$value" in                                                                #
          *[!0-9a-f]* | "") full=false ;;                                               #
          *) [ "${#value}" -eq 40 ] && full=true || full=false ;;                       #
        esac                                                                            #
        if [ "$full" = false ]; then                                                    #
          echo "praetor hooks: PRAETOR_COMMIT=$value in $file is not a full commit" >&2 #
          continue                                                                      #
        fi                                                                              #
      fi                                                                                #
      printf '%s\t%s\t%s\n' "$file" "$name" "$value"                                    #
    done                                                                                #
  done                                                                                  #
}                                                                                       #
#
# uses_pins: one "file<TAB>name<TAB>value" line per praetor-adopt or reusable-workflow uses ref
# under .github/workflows.
uses_pins() {                                                      #
  for file in .github/workflows/*.yml .github/workflows/*.yaml; do #
    [ -e "$file" ] || continue                                     #
    [ -r "$file" ] || refuse "workflow file $file is not readable" #
    #
    tr -d '\r' <"$file" | sed -n -e 's/^[[:space:]]*-[[:space:]]*uses:[[:space:]]*//p' -e 's/^[[:space:]]*uses:[[:space:]]*//p' | sed -e 's/[[:space:]]*#.*$//' -e "s/^[\"']//" -e "s/[\"'][[:space:]]*\$//" -e 's/[[:space:]]*$//' | sed -En -e 's#^@ENGINE_REPOSITORIES@/\.github/actions/praetor-adopt@(.+)$#\2#p' -e 's#^@ENGINE_REPOSITORIES@/\.github/workflows/[^@[:space:]]*@(.+)$#\2#p' | while read -r value; do #
      #
      if fault=$(pin_fault "$value"); then :; else printf '%s\tPRAETOR_REF\t%s\n' "$file" "$value"; fi #
      #
    done #
  done   #
}        #
#
# has_staged_flag ARGUMENT...: succeeds when merge-check was asked for --staged.
has_staged_flag() {                                               #
  [ "${1:-}" = "merge-check" ] || return 1                        #
  shift                                                           #
  staged_on=1                                                     #
  for arg in "$@"; do                                             #
    case "$arg" in                                                #
      --) break ;;                                                #
      --staged=false | -staged=false | --staged=0 | -staged=0)    #
        staged_on=1                                               #
        ;;                                                        #
      --staged | -staged | --staged=* | -staged=*) staged_on=0 ;; #
    esac                                                          #
  done                                                            #
  return "$staged_on"                                             #
}                                                                 #
#
# resolve_staged_dir ARGUMENT...: set staged_dir to merge-check's --dir operand, or ".".
resolve_staged_dir() {                 #
  staged_dir=.                         #
  shift                                #
  while [ "$#" -gt 0 ]; do             #
    case "$1" in                       #
      --) break ;;                     #
      --dir=* | -dir=*)                #
        staged_dir=${1#*=}             #
        ;;                             #
      --dir | -dir)                    #
        if [ "$#" -ge 2 ]; then        #
          shift                        #
          staged_dir=$1                #
        fi                             #
        ;;                             #
    esac                               #
    shift                              #
  done                                 #
  [ -n "$staged_dir" ] || staged_dir=. #
}                                      #
#
# no_merge_in_progress DIR: succeeds only when Git confirms DIR is a repository with no MERGE_HEAD.
no_merge_in_progress() {                                                            #
  command -v git >/dev/null 2>&1 || return 1                                        #
  git -C "$1" rev-parse -q --verify MERGE_HEAD >/dev/null 2>&1 && return 1          #
  merge_head=$(git -C "$1" rev-parse --git-path MERGE_HEAD 2>/dev/null) || return 1 #
  [ -n "$merge_head" ] || return 1                                                  #
  case "$merge_head" in                                                             #
    /* | [A-Za-z]:/* | [A-Za-z]:\\* | \\\\*) ;;                                     #
    *) merge_head=$1/$merge_head ;;                                                 #
  esac                                                                              #
  [ ! -e "$merge_head" ] && [ ! -L "$merge_head" ]                                  #
}                                                                                   #
#
# check_capabilities BINARY WHERE FIX ARGUMENT...: refuse merge continuations when BINARY predates --staged.
check_capabilities() {                                         #
  cap_bin=$1                                                   #
  cap_where=$2                                                 #
  cap_fix=$3                                                   #
  shift 3                                                      #
  has_staged_flag "$@" || return 0                             #
  help_status=0                                                #
  help_out=$("$cap_bin" merge-check -h 2>&1) || help_status=$? #
  case "$help_status:$help_out" in                             #
    0:*-staged* | 126:* | 127:*) return 0 ;;                   #
  esac                                                         #
  resolve_staged_dir "$@"                                      #
  no_merge_in_progress "$staged_dir" && exit 0                 #
  #
  refuse "the engine $cap_where does not support 'merge-check --staged'; $cap_fix" #
}                                                                                  #
#
# run_pinned REF NAME FILE ARGUMENT...: run the engine pinned to REF, declared as NAME in FILE,
# with the arguments, installing it first when it is not cached.
run_pinned() {                                                      #
  pin=$1                                                            #
  name=$2                                                           #
  source=$3                                                         #
  shift 3                                                           #
  cache=${XDG_CACHE_HOME:-${HOME:-}/.cache}/praetor/engine          #
  directory=$cache/$pin                                             #
  fix="GOBIN=$directory go install $module/$package@$pin"           #
  where="$name=$pin (declared in $source), engine cache $directory" #
  #
  case "$cache" in /.cache/*) refuse "cannot place the engine cache for $where: neither XDG_CACHE_HOME nor HOME is set; set one and run: $fix" ;; esac #
  #
  if [ ! -x "$directory/$binary" ] && [ ! -x "$directory/$binary.exe" ]; then #
    install_pinned "$directory" "$where" "$fix"                               #
  fi                                                                          #
  if [ "${1:-}" = "--print-path" ]; then                                      #
    if [ -x "$directory/$binary" ]; then                                      #
      printf '%s\n' "$directory/$binary"                                      #
      exit 0                                                                  #
    fi                                                                        #
    printf '%s\n' "$directory/$binary.exe"                                    #
    exit 0                                                                    #
  fi                                                                          #
  resolved=$directory/$binary.exe                                             #
  if [ -x "$directory/$binary" ]; then                                        #
    resolved=$directory/$binary                                               #
  fi                                                                          #
  #
  check_capabilities "$resolved" "pinned by $name=$pin (declared in $source)" "update the pin in $source to a Praetor revision that includes 'merge-check --staged'" "$@" #
  #
  exec "$resolved" "$@" #
}                       #
#
# watch_install PID: kill the installer PID once the timeout has passed. install_pinned runs it
# in a subshell of its own, whose sleep goes with it when the install ends first.
watch_install() {                                     #
  sleep "$timeout" &                                  #
  sleeper=$!                                          #
  trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM INT #
  wait "$sleeper" 2>/dev/null                         #
  kill "$1" 2>/dev/null                               #
}                                                     #
#
# install_pinned DIRECTORY WHERE FIX: go install the pinned engine into DIRECTORY, bounded by
# the timeout, through a scratch directory whose files are renamed into place so an interrupted
# install leaves no half-written engine under the pin.
install_pinned() { #
  #
  command -v go >/dev/null 2>&1 || refuse "the Go toolchain is not on PATH, so the engine pinned by $2 cannot be installed; install Go and run: $3" #
  #
  scratch=$1.tmp.$$                                                                                  #
  rm -rf "$scratch"                                                                                  #
  mkdir -p "$scratch" || refuse "cannot create $scratch for the engine pinned by $2; run: $3"        #
  echo "praetor hooks: installing the engine pinned by $2 (first use, at most $timeout seconds)" >&2 #
  # The installer writes to a log file, not to the hook's pipe: a compiler it started can outlive
  # the kill below, and one that holds the pipe would keep the hook waiting for it.
  log=$scratch.log #
  #
  env GOFLAGS= GOWORK=off GOBIN="$scratch" go install "$module/$package@$pin" >"$log" 2>&1 </dev/null & #
  #
  installer=$!                                              #
  (watch_install "$installer") >/dev/null 2>&1 </dev/null & #
  watchdog=$!                                               #
  status=0                                                  #
  wait "$installer" || status=$?                            #
  if kill "$watchdog" 2>/dev/null; then watchdog=''; fi     #
  if [ "$status" -ne 0 ]; then                              #
    cat "$log" >&2                                          #
    rm -rf "$scratch" "$log"                                #
    #
    refuse "installing the engine pinned by $2 failed (exit $status, timeout $timeout seconds); run: $3" #
    #
  fi                          #
  rm -f "$log"                #
  place_pinned "$1" "$2" "$3" #
}                             #
#
# place_pinned DIRECTORY WHERE FIX: move what install_pinned built into $scratch into DIRECTORY.
# Jobs that run in parallel, and worktrees that share the cache, each install on a cold cache.
# The target directory is never removed or replaced as a whole: each built file is renamed over
# the target one, which is atomic and swaps in an identical file when another job was first. A
# rename that fails because the engine is running (Windows) leaves that engine in place.
place_pinned() {                                                                   #
  mkdir -p "$1" || refuse "cannot create $1 for the engine pinned by $2; run: $3"  #
  for built in "$scratch"/*; do                                                    #
    if ! mv -f "$built" "$1/" 2>/dev/null && [ ! -e "$1/${built##*/}" ]; then      #
      refuse "cannot move the installed engine into $1 for the pin in $2; run: $3" #
    fi                                                                             #
  done                                                                             #
  rm -rf "$scratch"                                                                #
  if [ ! -x "$1/$binary" ] && [ ! -x "$1/$binary.exe" ]; then                      #
    refuse "the installed engine is not in $1 for the pin in $2; run: $3"          #
  fi                                                                               #
}                                                                                  #
#
pins=$(declared_pins)                                 #
[ -n "$pins" ] || pins=$(uses_pins)                   #
if [ -n "$pins" ]; then                               #
  values=$(printf '%s\n' "$pins" | cut -f3 | sort -u) #
  #
  [ "$(printf '%s\n' "$values" | wc -l)" -eq 1 ] || refuse "the repository declares several PRAETOR_REF values or PRAETOR_COMMIT values, so no engine is pinned: $(printf '%s\n' "$pins" | tr '\t\n' '= ')" #
  #
  pin=$values                                               #
  file=$(printf '%s\n' "$pins" | cut -f1 | head -n 1)       #
  name=$(printf '%s\n' "$pins" | cut -f2 | head -n 1)       #
  if fault=$(pin_fault "$pin"); then                        #
    refuse "$name='$pin' in $file is no usable pin: $fault" #
  fi                                                        #
  run_pinned "$pin" "$name" "$file" "$@"                    #
fi                                                          #
#
if path=$(command -v praetorctl 2>/dev/null || command -v standardsctl 2>/dev/null); then #
  if [ "${1:-}" = "--print-path" ]; then                                                  #
    printf '%s\n' "$path"                                                                 #
    exit 0                                                                                #
  fi                                                                                      #
  #
  echo "praetor hooks: no PRAETOR_REF pin or full PRAETOR_COMMIT pin under .github/workflows; running the engine on PATH: $path" >&2 #
  #
  check_capabilities "$path" "on PATH ($path)" "update $path to a Praetor revision that includes 'merge-check --staged'" "$@" #
  #
  exec "$path" "$@"                                                                               #
fi                                                                                                #
refuse "HISS governance hook cannot run because neither praetorctl nor standardsctl is installed" #
`
