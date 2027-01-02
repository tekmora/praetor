package cavemansource

import (
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// shellValues extracts script and writes each value as "text:<value>" or "skip:<reason>".
func shellValues(t *testing.T, script string) ([]string, error) {
	t.Helper()
	root := t.TempDir()
	writeSourceFile(t, root, "hooks/check.sh", script+"\n")
	result, err := ExtractInputs(t.Context(), root, []config.RegisterSourceInput{
		sourceInput("hooks/check.sh", config.SourceFormatShell, ""),
	})
	if err != nil {
		return nil, err
	}
	values := make([]string, len(result.Sources))
	for index, source := range result.Sources {
		values[index] = "text:" + source.Text
		if source.NotApplicable != "" {
			values[index] = "skip:" + source.NotApplicable
		}
	}
	return values, nil
}

// checkShellValues requires the listed values of each script, in order.
func checkShellValues(t *testing.T, cases map[string][]string) {
	t.Helper()
	for script, want := range cases {
		got, err := shellValues(t, script)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("script %q: got %q, want %q, err=%v", script, got, want, err)
		}
	}
}

// checkShellRefusals requires each script to fail with its message.
func checkShellRefusals(t *testing.T, cases map[string]string) {
	t.Helper()
	for script, want := range cases {
		got, err := shellValues(t, script)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("script %q: got %q, err=%v, want error with %q", script, got, err, want)
		}
	}
}

// TestShellPrintfDataSlots: a static format is the agent text and each quoted value a slot.
func TestShellPrintfDataSlots(t *testing.T) {
	checkShellValues(t, map[string][]string{
		`printf 'blocked: %s\n' "$cmd" >&2`:                        {"text:blocked: {value}\n"},
		`printf "user: %s id: %s\n" "${user}" "${id:-0}"`:          {"text:user: {value} id: {value}\n"},
		`printf 'host: %s ip: %s\n' "$host" "${ip:-?}"`:            {"text:host: {value} ip: {value}\n"},
		`printf 'n=%05d q=%q b=%b.\n' "$1" "$2" "$3"`:              {"text:n={value} q={value} b={value}.\n"},
		`printf 'run: %s\n' "$(date +%s)" >&2`:                     {"text:run: {value}\n"},
		"printf 'run: %s\\n' \"`date`\" >&2":                       {"text:run: {value}\n"},
		`printf 'path: %s\n' "$dir/file $((n + 1))"`:               {"text:path: {value}/file {value}\n"},
		`printf 'left: %s\n' "${#names[@]}" "${path##*/}"`:         {"text:left: {value}\nleft: {value}\n"},
		`printf 'mode: %s %s\n' 'static' "literal \$HOME"`:         {"text:mode: static literal $HOME\n"},
		"printf 'a: %s\\n' \\\n  \"$x\" >&2":                       {"text:a: {value}\n"},
		`printf '%.3s|%*d|%%\n' "$x" "$width" "$n"`:                {"text:{value}|{value}|%\n"},
		"msg=1\nprintf 'two\nlines: %s\n' \"$msg\"":                {"text:two\nlines: {value}\n"},
		`printf -- '- item %s\n' "$x"`:                             {"text:- item {value}\n"},
		`printf 'q=%q|\n'`:                                         {"text:q=''|\n"},
		`printf 'n: %d\n' '-3'`:                                    {"text:n: -3\n"},
		`printf 'n: %d of %i\n' '7' "$n"`:                          {"text:n: 7 of {value}\n"},
		`printf 'q: %b\n' "it\'s \?"`:                              {"text:q: it\\'s \\?\n"},
		`[[ $tag =~ ^((v)?[0-9]+)$ ]] || printf 'tag %s\n' "$tag"`: {"text:tag {value}\n"},
		`[[ -z "$x" ]] || printf 'Hint: %s\n' "$x" >&2`:            {"text:Hint: {value}\n"},
		`fail() { printf 'error: %s\n' "$1" >&2; exit 2; }`:        {"text:error: {value}\n"},
		`case "$1" in *) printf 'skip: %s\n' "$1" ;; esac`:         {"text:skip: {value}\n"},
		`LC_ALL=C printf 'sorted: %s\n' "$x" 2>/dev/null`:          {"text:sorted: {value}\n"},
		`printf 'list:%s\n' "$x" "${rest[@]}"`:                     {"text:list:{value}\nlist:{value}\n"},
		`printf 'pair %s=%s\n' "${pairs[@]}"`:                      {"text:pair {value}={value}\n"},
		`printf 'joined: %s %s.\n' "${parts[*]}" "$second"`:        {"text:joined: {value} {value}.\n"},
		`if true; then printf 'branch: %s\n' "$x"; fi`:             {"text:branch: {value}\n"},
		`printf 'b=%b|\n' '\0101\101'`:                             {"text:b=AA|\n"},
		`printf 'c=%c|%5s|\n' 'xy' 'z'`:                            {"text:c=x|z|\n"},
		`printf 'n=%d.\n'`:                                         {"text:n=0.\n"},
		`printf '%s %s.\n' 'only'`:                                 {"text:only .\n"},
		`printf 'done.\n' "$ignored"`:                              {"text:done.\n"},
		`printf '%s;\n' 'a' 'b' 'c'`:                               {"text:a;\nb;\nc;\n"},
	})
}

// TestShellPrintfPlainValues: each form of the closed list is a value.
func TestShellPrintfPlainValues(t *testing.T) {
	checkShellValues(t, map[string][]string{
		`printf 'v: %s\n' "$1"`:                  {"text:v: {value}\n"},
		`printf 'v: %s\n' "$?"`:                  {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x}"`:                {"text:v: {value}\n"},
		`printf 'v: %s\n' "${10}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${#}"`:                {"text:v: {value}\n"},
		`printf 'v: %s\n' "${!}"`:                {"text:v: {value}\n"},
		`printf 'v: %s\n' "${-}"`:                {"text:v: {value}\n"},
		`printf 'v: %s\n' "${#x}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${#x[@]}"`:            {"text:v: {value}\n"},
		`printf 'v: %s\n' "${#1}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${!x}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${!1}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${!#}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x[i + 1]:-}"`:       {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x[-1]}"`:            {"text:v: {value}\n"},
		`printf 'v: %s\n' "${m[$key]}"`:          {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x:-}"`:              {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x-0}"`:              {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x:+1}"`:             {"text:v: {value}\n"},
		`printf 'v: %s\n' "${0##*/}"`:            {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x%%[![:space:]]*}"`: {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x#*"$sep"}"`:        {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x%/*}"`:             {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x^^}"`:              {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x,}"`:               {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x:0:96}"`:           {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x: -3}"`:            {"text:v: {value}\n"},
		`printf 'v: %s\n' "${x@Q}"`:              {"text:v: {value}\n"},
	})
}

// TestShellPrintfEscapesAsBashReadsThem pins the escapes against bash 5.3 printf.
func TestShellPrintfEscapesAsBashReadsThem(t *testing.T) {
	checkShellValues(t, map[string][]string{
		`printf '\0123|\101|\1234|\41'`: {"text:\n3|A|S4|!"},
		`printf '\x41|\x4|\xc3\xa9|é'`:  {"text:A|\x04|é|é"},
		`printf '\?|\q|\"|\045s|\e'`:    {"text:?|\\q|\"|%s|\x1b"},
		`printf "tab\\there\n"`:         {"text:tab\there\n"},
	})
	checkShellRefusals(t, map[string]string{
		`printf 'a\c b'`:       "early termination",
		`printf '\xzz'`:        "invalid printf hexadecimal escape",
		`printf '\uD800'`:      "invalid printf hexadecimal escape",
		`printf 'tail\'`:       "trailing printf escape",
		`printf 'tail %'`:      "trailing printf percent",
		`printf '%b' 'a\cb'`:   "early termination",
		`printf '%(%F)T' "$x"`: "unsupported printf conversion",
		`printf '%.2s' 'abc'`:  "precision on a static printf argument",
	})
}

// TestShellOutputRefusals: what cannot be verified fails the file, by name.
func TestShellOutputRefusals(t *testing.T) {
	checkShellRefusals(t, map[string]string{
		`printf "$fmt" "$x" >&2`:                    "interpolated shell string is unsupported",
		"printf \"now `date`\\n\"":                  "interpolated shell string is unsupported",
		`printf "now $(date)\n"`:                    "interpolated shell string is unsupported",
		`printf $fmt "$x"`:                          "static quoted format required",
		`printf $'a\n'`:                             "static quoted format required",
		`printf 'a %s' $x`:                          "unquoted or computed arguments are unsupported",
		`printf 'a %s' "$dir"/file`:                 "concatenated shell words are unsupported",
		`printf 'a'"$x"`:                            "concatenated shell words are unsupported",
		`echo 'a''b'`:                               "concatenated shell words are unsupported",
		`printf '%s %s' "${all[@]}" "$x"`:           "list expansion before another printf argument",
		`printf '%d of %s.\n' "$1" "$@" "$x"`:       "list expansion before another printf argument",
		`echo "${#x} and" 'ok.'; echo 'two.'`:       "interpolated shell string is unsupported",
		`printf -x 'a'`:                             "static quoted format required",
		`echo "block: $reason" >&2`:                 "interpolated shell string is unsupported",
		`echo $reason`:                              "unquoted or computed arguments are unsupported",
		`echo >&2`:                                  "empty output",
		`xargs echo 'text'`:                         "command position unsupported",
		`command printf 'text'`:                     "command position unsupported",
		`/bin/echo 'text'`:                          "command position unsupported",
		`cat >&2 <<< 'blocked: stop.'`:              "here-string output unverified",
		`cat <<< "blocked: $x"`:                     "here-string output unverified",
		"printf 'open\nexit 0":                      "unterminated quote",
		"cat <<EOF\nnever closed":                   "heredoc output unverified: unterminated heredoc",
		"echo 'first.'\necho \"$x\"\nprintf \"$y\"": "line 2: echo output unverified",
	})
}

// TestShellPrintfRefusesTextInExpansions: an expansion outside the closed list can print text of the script. Bash 5.3 prints the words in
// each of these, or the name of the parameter.
func TestShellPrintfRefusesTextInExpansions(t *testing.T) {
	checkShellRefusals(t, map[string]string{
		`printf 'why: %s' "${why:-no reason was given}"`:         "parameter expansion carries text",
		`printf 'why: %s' "${why:-destructive-command-allowed}"`: "parameter expansion carries text",
		`printf 'why: %s' "${why:+text}"`:                        "parameter expansion carries text",
		`printf 'why: %s' "${why:-größe}"`:                       "parameter expansion carries text",
		`printf 'why: %s' "${why:-$1blocked}"`:                   "parameter expansion carries text",
		`printf 'why: %s' "${why:-$0_push_denied}"`:              "parameter expansion carries text",
		`printf 'why: %s' "${why:?$1rm_refused}"`:                "parameter expansion carries text",
		`printf 'why: %s' "${why:+$1on}"`:                        "parameter expansion carries text",
		`printf 'why: %s' "${why:-$other}"`:                      "parameter expansion carries text",
		`printf 'why: %s' "${why:-${other}}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${!#:+push denied}"`:                  "parameter expansion carries text",
		`printf 'why: %s' "${!#+text}"`:                          "parameter expansion carries text",
		`printf 'why: %s' "${!#/v/text}"`:                        "parameter expansion carries text",
		`printf 'why: %s' "${!-[no job started]}"`:               "parameter expansion carries text",
		`printf 'why: %s' "${!-#text}"`:                          "parameter expansion carries text",
		`printf 'why: %s' "${!-%text}"`:                          "parameter expansion carries text",
		`printf 'why: %s' "${!?text}"`:                           "parameter expansion carries text",
		`printf 'why: %s' "${#-text}"`:                           "parameter expansion carries text",
		`printf 'why: %s' "${#?text}"`:                           "parameter expansion carries text",
		`printf 'why: %s' "${push_denied@A}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${push_denied@K}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${!push_denied@}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${!push_denied*}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${s#${y:?push denied}}"`:              "parameter expansion carries text",
		`printf 'why: %s' "${s%$'push denied'}"`:                 "parameter expansion carries text",
		`printf 'why: %s' "${all[push denied]}"`:                 "parameter expansion carries text",
		`printf 'why: %s' "${?:+text}"`:                          "parameter expansion carries text",
		`printf 'why: %s' "${$:-text}"`:                          "parameter expansion carries text",
		`printf 'why: %s' "${push_denied:?}"`:                    "parameter expansion carries text",
		`printf 'why: %s' "${why/a/the reason}"`:                 "parameter expansion carries text",
	})
}

// TestShellPrintfRefusesRewrittenText: static text that printf writes in another form.
func TestShellPrintfRefusesRewrittenText(t *testing.T) {
	checkShellRefusals(t, map[string]string{
		`printf 'say: %q' "git push $x"`:        "static text in %q",
		`printf '%.3s' "blocked $x"`:            "precision on a static printf argument",
		`printf '%.1b' 'blocked'`:               "precision on a static printf argument",
		`printf 'c=%c' ''`:                      "printf %c without one plain character",
		`printf 'c=%c' 'é'`:                     "printf %c without one plain character",
		`printf 'c=%c' "$x blocked"`:            "printf %c without one plain character",
		`printf 'n: %f'`:                        "printf number without an argument",
		`printf 'n: %F'`:                        "printf number without an argument",
		`printf 'n: %+d'`:                       "printf number without an argument",
		`printf 'c=%c'`:                         "printf %c without one plain character",
		`printf 'say: %q\n' 'git push --force'`: "static text in %q",
		`printf 'size: %d\n' '0x1A'`:            "static printf number that printf writes in another form",
		`printf 'size: %05d\n' '7'`:             "static printf number that printf writes in another form",
		`printf 'size: %x\n' '26'`:              "static printf number that printf writes in another form",
	})
}

// shellPlanted is one output call; shellKept is its value where the script shows it.
const shellPlanted = "printf 'blocked: x\\n'"

var shellKept = []string{"text:blocked: x\n"}

// TestShellCapturedOutputIsSkipped plants each way output leaves the script's streams, each
// beside the same call whose output does not.
func TestShellCapturedOutputIsSkipped(t *testing.T) {
	const call = shellPlanted
	substituted, kept := []string{"skip:command-substitution"}, shellKept
	checkShellValues(t, map[string][]string{
		"x=$(" + call + ")":              substituted,
		`x="$(` + call + `)"`:            substituted,
		"x=`" + call + "`":               substituted,
		"x=$(\n  " + call + "\n)":        substituted,
		`x="${y:-$(` + call + `)}"`:      {"skip:parameter-expansion"},
		"x=$(" + call + " >&2)":          kept,
		"x=$( { " + call + "; } >&2 )":   kept,
		"x=$( ( " + call + " ) >&2 )":    kept,
		"done < <(" + call + ")":         {"skip:process-substitution"},
		"tee >(" + call + ") </dev/null": kept,
		call + " > \"$log\"":             {"skip:redirected-file"},
		call + " >>log 2>&1":             {"skip:redirected-file"},
		call + " >/dev/null":             {"skip:redirected-file"},
		call + " &>log":                  {"skip:redirected-file"},
		call + " >&-":                    {"skip:redirected-file"},
		"> log " + call:                  {"skip:redirected-file"},
		call + " >&2":                    kept,
		call + " 1>&2":                   kept,
		">&2 " + call:                    kept,
		call + " > /dev/stderr":          kept,
		call + " >/dev/stdout":           kept,
		call + " >&3":                    kept,
		call + ` >&"$fd"`:                kept,
		call + " 2>/dev/null":            kept,
		call + " >log >&2":               kept,
		call + " || true":                kept,
		"printf -v line 'a: %s' \"$x\"":  {"skip:variable"},
		`printf '%s' "$x" > >(cat)`:      {"skip:piped-data"},
		`echo "$x" > "$file"`:            {"skip:redirected-file"},
		`echo failed > "$marker"`:        {"skip:redirected-file"},
		`x=$(printf "$fmt" $args)`:       substituted,
		`command -v printf >/dev/null`:   {"skip:redirected-file"},
		`x=$(command echo "$y")`:         substituted,
		`printf '%s\n' "$dir"`:           {"text:{value}\n"},
	})
}

// TestShellPipedOutputFollowsThePipeline judges a piped call by where its pipeline ends and
// what reads it, each skip beside a pipe that shows the text.
func TestShellPipedOutputFollowsThePipeline(t *testing.T) {
	const call = shellPlanted
	substituted, kept := []string{"skip:command-substitution"}, shellKept
	checkShellValues(t, map[string][]string{
		call + " | grep -q x":                    {"skip:piped-consumer"},
		call + " |\n  grep -Eq x":                {"skip:piped-consumer"},
		call + " | sha256sum":                    {"skip:piped-consumer"},
		call + " | grep x":                       kept,
		call + " | cat >&2":                      kept,
		call + " | jq -Rs '{reason: .}'":         kept,
		call + " | { cat; }":                     kept,
		call + " | (cat)":                        kept,
		call + " | while read -r l; do :; done":  kept,
		call + " | sort > \"$file\"":             {"skip:piped-redirected"},
		call + " | tee log >/dev/null":           {"skip:piped-redirected"},
		call + " | tee /dev/stderr >/dev/null":   kept,
		"x=$(" + call + " | tr a b)":             substituted,
		"x=$(" + call + " | tee /dev/stderr)":    kept,
		`printf '%s\n' "$payload" | jq -r .path`: {"skip:piped-data"},
		`printf '%s\n' "$rows" | awk '/^old /'`:  {"skip:piped-data"},
		`echo "$cmd" | grep -q rm`:               {"skip:piped-consumer"},
		`echo $cmd | sed s/a/b/`:                 {"skip:piped-data"},
	})
}

// TestShellDataAndDeferredCodeIsListed: a name that is no call here is listed, not dropped.
func TestShellDataAndDeferredCodeIsListed(t *testing.T) {
	checkShellValues(t, map[string][]string{
		`case $tool in cat | echo | printf | wc) exit 0 ;; esac`: {"skip:pattern-or-array-word",
			"skip:pattern-or-array-word"},
		`tools=(echo cat)`:                                  {"skip:pattern-or-array-word"},
		`trap 'echo "stopped." >&2' EXIT`:                   {"skip:deferred-code"},
		`eval "printf '%s' \"$x\""`:                         {"skip:deferred-code"},
		`sudo bash -c 'echo ok'`:                            {"skip:deferred-code"},
		"trap 'rm -rf \"$work\"' EXIT\necho 'ok.'":          {"text:ok.\n"},
		"# echo 'comment'\nx='echo quoted'\necho 'ok.' # x": {"text:ok.\n"},
		"msg='\necho inside a string\n'\necho 'ok.'":        {"text:ok.\n"},
		"[ $# -gt 0 ] && echo 'args.'":                      {"text:args.\n"},
		"read -r a <<< \"$x\"\necho 'ok.'":                  {"text:ok.\n"},
		"wc -l <<< 'static text'\necho 'ok.'":               {"text:ok.\n"},
	})
}

// TestShellSelectorsKeepTheirNumbers pins that a skipped call moves no selector of the agent
// text behind it, and that heredocs and calls are numbered in script order.
func TestShellSelectorsKeepTheirNumbers(t *testing.T) {
	root := t.TempDir()
	writeSourceFile(t, root, "hooks/check.sh", "echo 'first.'\nx=$(echo \"$y\")\ncat >&2 <<EOF\nsecond.\nEOF\nprintf 'third.\\n'\n")
	result, err := ExtractInputs(t.Context(), root, []config.RegisterSourceInput{
		sourceInput("hooks/check.sh", config.SourceFormatShell, ""),
	})
	if err != nil || result.Applicable != 3 || result.NotApplicable != 1 {
		t.Fatalf("ExtractInputs() = %+v, %v", result, err)
	}
	var got []string
	for _, source := range result.Sources {
		got = append(got, source.Selector+" "+source.Text)
	}
	want := []string{"shell-output:000 first.\n", "shell-output:001 second.\n", "shell-output:002 third.\n",
		`shell-skipped:000 echo "$y"`}
	if !slices.Equal(got, want) {
		t.Fatalf("selectors: got %q, want %q", got, want)
	}
	lines := []int{result.Sources[0].Line, result.Sources[1].Line, result.Sources[2].Line, result.Sources[3].Line}
	if !slices.Equal(lines, []int{1, 4, 6, 2}) {
		t.Fatalf("lines: %v", lines)
	}
}
