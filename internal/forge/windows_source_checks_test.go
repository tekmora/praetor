package forge

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// nestedModulesLine is the Makefile line that names the modules below the root module.
var nestedModulesLine = regexp.MustCompile(`(?m)^NESTED_GO_MODULES := (.+)$`)

// windowsCheckGaps returns what the Makefile and the commands of a make dry run leave out of the Windows build, one line each.
func windowsCheckGaps(makefile, commands string, modules []string) []string {
	var gaps []string
	for _, want := range []string{
		`(?m)^windows-source-checks: export GOOS := windows$`,
		`(?m)^windows-source-checks: export CGO_ENABLED := 0$`,
		`(?m)^verify-all: windows-source-checks$`,
	} {
		if !regexp.MustCompile(want).MatchString(makefile) {
			gaps = append(gaps, "no Makefile line matches "+want)
		}
	}
	for _, want := range []string{
		`(?m)^"[^"]*/golangci-lint" run `,
		`(?m)^python3 -B \S*security_scope\.py -- "[^"]*/gosec" `,
		`(?m)^"[^"]*/gosec" .* -tags apicompatgate \./tools/apicompat/gate/$`,
	} {
		if !regexp.MustCompile(want).MatchString(commands) {
			gaps = append(gaps, "no command matches "+want)
		}
	}
	loop := regexp.MustCompile(`(?s)for module in ([^;]*); do.*?/golangci-lint" run.*?&&.*?/gosec" .*?\./\.\.\.\) \|\| exit 1`).FindStringSubmatch(commands)
	if loop == nil {
		return append(gaps, "no loop lints and scans the nested modules")
	}
	for _, module := range modules {
		if !strings.Contains(" "+loop[1]+" ", " "+module+" ") {
			gaps = append(gaps, "nested module "+module+" is left out")
		}
	}
	return gaps
}

// Positive: make windows-source-checks builds for Windows, lints and scans the root module, the tagged files and every nested module, and
// verify-all runs it. Negative: each of these lines taken out is a gap. Boundary: a checkout with CRLF ends, and a Windows host, whose
// tools end in .exe.
func TestWindowsSourceChecks(t *testing.T) {
	data, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	makefile := strings.ReplaceAll(string(data), "\r\n", "\n")
	line := nestedModulesLine.FindStringSubmatch(makefile)
	if line == nil {
		t.Fatal("the Makefile names no nested modules")
	}
	modules := strings.Fields(line[1])
	commands := strings.ReplaceAll(makeOutput(t, "-n", "windows-source-checks", "EXE_SUFFIX="), "\r\n", "\n")
	if gaps := windowsCheckGaps(makefile, commands, modules); len(gaps) > 0 {
		t.Errorf("make windows-source-checks: %q\n%s", gaps, commands)
	}
	if suffixed := makeOutput(t, "-n", "windows-source-checks", "EXE_SUFFIX=.exe"); !strings.Contains(suffixed, `/golangci-lint.exe" run `) {
		t.Errorf("a Windows host does not start the tool it built:\n%s", suffixed)
	}
	without := func(text, pattern string) string { return regexp.MustCompile(pattern).ReplaceAllString(text, "true") }
	for name, planted := range map[string][2]string{
		"host build":     {without(makefile, `(?m)^windows-source-checks: export GOOS.*$`), commands},
		"C compiler":     {without(makefile, `(?m)^windows-source-checks: export CGO.*$`), commands},
		"not in verify":  {without(makefile, `(?m)^verify-all: windows-source-checks$`), commands},
		"no root lint":   {makefile, without(commands, `(?m)^"[^"]*/golangci-lint" run.*$`)},
		"no root scan":   {makefile, without(commands, `(?m)^python3 -B \S*security_scope.*$`)},
		"no tagged scan": {makefile, without(commands, `(?m)^"[^"]*/gosec" .*apicompatgate.*$`)},
		"no loop":        {makefile, strings.Replace(commands, "for module in", "for other in", 1)},
		"no module":      {makefile, strings.Replace(commands, "for module in "+line[1], "for module in tools/other", 1)},
	} {
		if planted == [2]string{makefile, commands} || len(windowsCheckGaps(planted[0], planted[1], modules)) != 1 {
			t.Errorf("%s: gaps %q, want one", name, windowsCheckGaps(planted[0], planted[1], modules))
		}
	}
}
