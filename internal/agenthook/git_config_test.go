// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/caveman"
)

// incidentCommand stored gpg.format as the value of commit.gpgsign (order fleet-recurrence-prevention-20261031).
const incidentCommand = "git config commit.gpgsign gpg.format"

// assertConfigWriteRefused checks that command is refused as a config write that names key and value, with one read per key as the right form.
func assertConfigWriteRefused(t *testing.T, built *Policy, command, key, value string) {
	t.Helper()
	verdict := built.Command(command)
	if verdict.Outcome != Deny || !strings.HasPrefix(verdict.Reason, "[BLOCKED BY HISS] git config write refused: ") {
		t.Errorf("%.200q: %+v", command, verdict)
		return
	}
	for _, part := range []string{"value " + value + " ", "under key " + key + " by this call;", "git config --get " + key + ",", "git config --get " + value + ";"} {
		if !strings.Contains(verdict.Reason, part) {
			t.Errorf("%.200q: reason %q lacks %q", command, verdict.Reason, part)
		}
	}
	if report := caveman.CheckRuntime(verdict.Reason, caveman.Options{Kind: caveman.KindMessage}); !report.Passed() {
		t.Errorf("%q fails the caveman runtime check: %+v", verdict.Reason, report.Findings)
	}
}

// incidentSpellings are calls that store gpg.format as the value of commit.gpgsign, or are refused as one, however they are spelled.
var incidentSpellings = []string{
	"git config set commit.gpgsign gpg.format",
	"git config --global commit.gpgsign gpg.format",
	"git config --worktree commit.gpgsign gpg.format",
	"git config --show-origin commit.gpgsign gpg.format",
	"git config --add commit.gpgsign gpg.format",
	"git config --replace-all commit.gpgsign gpg.format",
	"git config --type=bool commit.gpgsign gpg.format",
	"git config --type bool commit.gpgsign gpg.format",
	"git config -t bool commit.gpgsign gpg.format",
	"git config -tbool commit.gpgsign gpg.format",
	"git config --ty bool commit.gpgsign gpg.format",
	"git config --typ=bool commit.gpgsign gpg.format",
	"git config --comm note commit.gpgsign gpg.format",
	"git config -z commit.gpgsign gpg.format",
	"git config set --comment note commit.gpgsign gpg.format",
	"git config set --type bool commit.gpgsign gpg.format",
	"git config set --all --value x commit.gpgsign gpg.format",
	"git config set --global commit.gpgsign gpg.format",
	"git config -- commit.gpgsign gpg.format",
	"git config --end-of-options commit.gpgsign gpg.format",
	// behind the first operand every word is an operand: git writes, whatever the word looks like
	"git config commit.gpgsign gpg.format --get",
	"git config commit.gpgsign gpg.format --get-all",
	"git config commit.gpgsign gpg.format --get-regexp",
	"git config commit.gpgsign gpg.format --list",
	"git config commit.gpgsign gpg.format --unset",
	"git config commit.gpgsign gpg.format --edit",
	"git config commit.gpgsign gpg.format --blob x",
	"git config commit.gpgsign gpg.format --file fixture.cfg",
	"git config commit.gpgsign gpg.format -f fixture.cfg",
	"git config commit.gpgsign gpg.format --fil=fixture.cfg",
	"git config --global commit.gpgsign gpg.format --get",
	"git -C /srv/repo config commit.gpgsign gpg.format --get",
	"git config --add commit.gpgsign gpg.format --get",
	"git config --replace-all commit.gpgsign gpg.format --list",
	"git config commit.gpgsign gpg.format user.email",
	// a -f file that Git reads by itself, from the folder of the command or from one that cannot be told
	"git config -f .git/config commit.gpgsign gpg.format",
	"git config --file .git/config commit.gpgsign gpg.format",
	"git config --file=.git/config commit.gpgsign gpg.format",
	"git config --fil .git/config commit.gpgsign gpg.format",
	"git config -f.git/config commit.gpgsign gpg.format",
	"git config -zf /srv/repo.git/config commit.gpgsign gpg.format",
	`git config -f "$repo/.git/config" commit.gpgsign gpg.format`,
	`git config -f '.git\config' commit.gpgsign gpg.format`,
	`git config -f '.config\git\config' commit.gpgsign gpg.format`,
	`cd '.config\git' && git config -f config commit.gpgsign gpg.format`,
	`env -C '.config\git' git config -f config commit.gpgsign gpg.format`,
	`git -C '.config\git' config -f config commit.gpgsign gpg.format`,
	"git config -f .git/config.worktree commit.gpgsign gpg.format",
	"git config -f ~/.gitconfig commit.gpgsign gpg.format",
	"git config -f ~/.config/git/config commit.gpgsign gpg.format",
	"git config --file /etc/gitconfig commit.gpgsign gpg.format",
	"git config set -f .git/config commit.gpgsign gpg.format",
	"git config -f fixture.cfg -f .git/config commit.gpgsign gpg.format",
	"git config -f .git/./config commit.gpgsign gpg.format",
	"git config -f .git//config commit.gpgsign gpg.format",
	"cd .git && git config -f config commit.gpgsign gpg.format",
	"cd .git; git config --file config commit.gpgsign gpg.format",
	"cd .git && git config -f ./config commit.gpgsign gpg.format",
	"cd -P .git && git config -f config commit.gpgsign gpg.format",
	"cd ~/.config/git && git config -f config commit.gpgsign gpg.format",
	"cd .config && cd git && git config -f config commit.gpgsign gpg.format",
	"cd .git/objects && cd .. && git config -f config commit.gpgsign gpg.format",
	"cd sub* && git config -f fixture.cfg commit.gpgsign gpg.format",
	"pushd .git && git config -f config commit.gpgsign gpg.format",
	"command cd .git && git config -f config commit.gpgsign gpg.format",
	"git -C .git config -f config commit.gpgsign gpg.format",
	"git -C /srv/repo/.git config --file=config commit.gpgsign gpg.format",
	"env -C .git git config -f config commit.gpgsign gpg.format",
	"env --chdir=.git git config -f config commit.gpgsign gpg.format",
	`git config -f "$(git rev-parse --git-common-dir)/config" commit.gpgsign gpg.format`,
	`git config -f "$GIT_DIR/config" commit.gpgsign gpg.format`,
	`git config -f "$XDG_CONFIG_HOME/git/config" commit.gpgsign gpg.format`,
	`git config -f "$fixture" commit.gpgsign gpg.format`,
	`cd "$dir" && git config -f fixture.cfg commit.gpgsign gpg.format`,
	"cd $dir && git config -f fixture.cfg commit.gpgsign gpg.format",
	"cd - && git config -f fixture.cfg commit.gpgsign gpg.format",
	"popd && git config -f fixture.cfg commit.gpgsign gpg.format",
	"pushd +1 && git config -f fixture.cfg commit.gpgsign gpg.format",
	`git -C "$dir" config -f fixture.cfg commit.gpgsign gpg.format`,
	// the command, its wrappers and Git's own options
	`git config commit.gpgsign "gpg.format"`,
	"git config commit.gpgsign gpg.format 2>/dev/null",
	"git config commit.gpgsign \\\n  gpg.format",
	"git -C /srv/repo config commit.gpgsign gpg.format",
	"git -c core.pager=cat config commit.gpgsign gpg.format",
	"git --no-pager --git-dir /srv/repo/.git config commit.gpgsign gpg.format",
	"git -C $dir config commit.gpgsign gpg.format",
	"git $FLAGS config commit.gpgsign gpg.format",
	"/usr/bin/git config commit.gpgsign gpg.format",
	"env GIT_TRACE=1 git config commit.gpgsign gpg.format",
	"env -u GIT_DIR git config commit.gpgsign gpg.format",
	"nice -n 10 git config commit.gpgsign gpg.format",
	"timeout 5 nice git config commit.gpgsign gpg.format",
	"praetorctl admit --local -- git config commit.gpgsign gpg.format",
	"LANG=C git config commit.gpgsign gpg.format",
	"cd /srv/repo && git config commit.gpgsign gpg.format",
	"git status; git config commit.gpgsign gpg.format",
	"signing=$(git config commit.gpgsign gpg.format)",
	"{ git config commit.gpgsign gpg.format; }",
	"for r in a b; do git config commit.gpgsign gpg.format; done",
	// a shift behind a [[ that opens no test starts no document, so the lines below it run
	"echo [[ x && ((1<<EOF))\ngit config commit.gpgsign gpg.format\nEOF",
	"[[ -n $( ((1<<EOF)) ) ]]\ngit config commit.gpgsign gpg.format\nEOF",
	"shopt -s expand_aliases\nalias '[['=:\n[[ x && ((1<<EOF))\ngit config commit.gpgsign gpg.format\nEOF",
	"${x:-\n} [[ a && ((1<<EOF))\ngit config commit.gpgsign gpg.format\nEOF",
}

// TestGitConfigWriteOfASettingNameRefused: every spelling of the incident call is refused and both keys are named.
func TestGitConfigWriteOfASettingNameRefused(t *testing.T) {
	built := policy(t)
	assertConfigWriteRefused(t, built, incidentCommand, "commit.gpgsign", "gpg.format")
	for _, command := range incidentSpellings {
		assertConfigWriteRefused(t, built, command, "commit.gpgsign", "gpg.format")
	}
	assertConfigWriteRefused(t, built, "git config user.name remote.origin.url", "user.name", "remote.origin.url")
	assertConfigWriteRefused(t, built, "git config user.name Commit.GPGSign", "user.name", "Commit.GPGSign")
	assertConfigWriteRefused(t, built, `git config "$key" gpg.format`, "(variable)", "gpg.format")
	assertConfigWriteRefused(t, built, `git config core.editor "remote.$R.url"`, "core.editor", "remote.(variable).url")
}

// TestGitConfigRefusalIsBounded: a key of any length leaves the reason within the bound.
func TestGitConfigRefusalIsBounded(t *testing.T) {
	verdict := policy(t).Command("git config core." + strings.Repeat("x", 2*MaxReasonBytes) + " gpg.format")
	if verdict.Outcome != Deny || len(verdict.Reason) > MaxReasonBytes {
		t.Errorf("outcome %v, reason of %d bytes", verdict.Outcome, len(verdict.Reason))
	}
}

// TestGitConfigFolders: the folder a relative -f file is named from is the working folder and every one the command changes to, the folder
// it started in included, so a change that a subshell ends is not taken along; past the bound the folder cannot be told.
func TestGitConfigFolders(t *testing.T) {
	built := policy(t)
	write := "git config -f config commit.gpgsign gpg.format"
	for command, workDir := range map[string]string{
		"(cd /tmp/x) && cd .. && " + write:    "/srv/repo/.git/objects",
		"(cd /tmp/x); cd objects && " + write: "/srv/repo/.git",
	} {
		if verdict := built.CommandIn(t.Context(), command, workDir); verdict.Outcome != Deny {
			t.Errorf("%q in %q: %+v", command, workDir, verdict)
		}
	}
	if verdict := built.CommandIn(t.Context(), write, "/srv/repo"); verdict.Outcome != Allow {
		t.Errorf("a file named config outside a Git folder: %+v", verdict)
	}
	fixture := "git config -f fixture.cfg commit.gpgsign gpg.format"
	assertConfigWriteRefused(t, built, strings.Repeat("cd sub && ", maxCommandFolders)+fixture, "commit.gpgsign", "gpg.format")
	if verdict := built.Command("cd sub && cd sub && " + fixture); verdict.Outcome != Allow {
		t.Errorf("two changes of folder are followed: %+v", verdict)
	}
}

// TestGitConfigFolders_Boundary_ManyChangesStayBounded: a long line of popd, cd and pushd keeps the number of folders that every later
// config call is judged from within its bound, and a write behind it is refused as before.
func TestGitConfigFolders_Boundary_ManyChangesStayBounded(t *testing.T) {
	built := policy(t)
	for _, change := range []string{"popd", "pushd sub", "cd sub", "popd; cd sub"} {
		command := strings.Repeat(change+"; ", 4*maxCommandFolders)
		segments, ok := commandParts(command)
		if !ok {
			t.Fatalf("%s: the reader cannot follow the command", change)
		}
		var guard configGuard
		if reason := guard.collect(segments); reason != "" {
			t.Errorf("%s alone is refused: %s", change, reason)
		}
		if folders := startFolders("/srv/repo").after(guard.changes); len(folders) > maxCommandFolders+1 {
			t.Errorf("%s: %d folders are followed, the bound is %d", change, len(folders), maxCommandFolders+1)
		}
		assertConfigWriteRefused(t, built, command+"git config commit.gpgsign gpg.format", "commit.gpgsign", "gpg.format")
	}
}

// allowedConfigCalls read, store a value that is no setting name, or write a file Git does not read by itself.
var allowedConfigCalls = []string{
	"git config --get commit.gpgsign",
	"git config --get commit.gpgsign gpg.format",
	"git config --get-all commit.gpgsign gpg.format",
	"git config --get-regexp ^commit gpg.format",
	"git config --get-urlmatch http.sslVerify https://example.com",
	"git config --get-color color.diff.new color.diff.old",
	"git config --get-colorbool color.diff true",
	"git config --global --get user.name user.email",
	"git config get commit.gpgsign",
	"git config get --default gpg.format commit.gpgsign",
	"git config list",
	"git config --list",
	"git config -l",
	"git config -zl",
	"git config --unset commit.gpgsign gpg.format",
	"git config --uns commit.gpgsign gpg.format",
	"git config unset --value gpg.format commit.gpgsign",
	"git config --rename-section gpg.old gpg.new",
	"git config --edit",
	"git config -e",
	// verbs that store nothing
	"git config list commit.gpgsign gpg.format",
	"git config get commit.gpgsign gpg.format",
	"git config unset commit.gpgsign gpg.format",
	"git config rename-section gpg.format user.name",
	"git config remove-section commit.gpgsign gpg.format",
	"git config edit commit.gpgsign gpg.format",
	// values that are no setting name
	"git config commit.gpgsign",
	"git config commit.gpgsign true",
	"git config --ty bool commit.gpgsign true",
	"git config --default gpg.format commit.gpgsign",
	"git config --value gpg.format commit.gpgsign",
	"git config --url https://example.com http.sslVerify",
	"git config gpg.format ssh",
	"git config user.email me@example.org",
	"git config user.email user.name@example.com",
	"git config remote.origin.url https://example.com/group/repo.git",
	"git config remote.origin.url git@example.com:group/repo.git",
	"git config remote.origin.url web.example.com:g/r.git",
	"git config remote.origin.url web.example.com:repo.git",
	"git config remote.origin.pushurl ssh.example.com:group/repo",
	"git config remote.origin.url core.git",
	"git config remote.origin.url user.github.io",
	"git config http.proxy web.example.com",
	"git config http.proxy http.corp.example",
	"git config x.y bundle.io",
	"git config x.y alias.js",
	"git config x.y pretty.log",
	"git config core.editor alias.st",
	"git config diff.external diff.d/driver.sh",
	"git config commit.template commit.txt",
	"git config gpg.program gpg.exe",
	"git config core.sshCommand ssh.exe",
	"git config merge.tool merge.sh",
	"git config core.attributesFile diff.attributes",
	"git config core.excludesFile .gitignore",
	"git config core.hooksPath",
	`git config alias.last "log.date short"`,
	// files Git does not read by itself
	"git config --file fixture.cfg commit.gpgsign gpg.format",
	"git config --file=fixture.cfg commit.gpgsign gpg.format",
	"git config --fil fixture.cfg commit.gpgsign gpg.format",
	"git config -f fixture.cfg commit.gpgsign gpg.format",
	"git config -zf fixture.cfg commit.gpgsign gpg.format",
	"git config -ffixture.cfg commit.gpgsign gpg.format",
	"git config -f .gitmodules commit.gpgsign gpg.format",
	"git config -f /srv/bare/config commit.gpgsign gpg.format",
	"git config -f .git/config -f fixture.cfg commit.gpgsign gpg.format",
	"git config -f - commit.gpgsign gpg.format",
	"git config --blob HEAD:fixture.cfg commit.gpgsign gpg.format",
	"git config set -f fixture.cfg commit.gpgsign gpg.format",
	"cd /tmp/fixture && git config -f config commit.gpgsign gpg.format",
	"git -C /tmp/fixture config -f config commit.gpgsign gpg.format",
	"cd && git config -f fixture.cfg commit.gpgsign gpg.format",
	// no write, or no call
	`git config user.name "$NAME"`,
	"git config $SCOPE gpg.format",
	"git log --grep config commit.gpgsign gpg.format",
	"command -v git config commit.gpgsign gpg.format",
	"echo git config commit.gpgsign gpg.format",
	"grep -rn 'git config commit.gpgsign gpg.format' docs",
	"git commit -m 'docs: never run git config commit.gpgsign gpg.format'",
	"cat <<'EOF' > note.md\ngit config commit.gpgsign gpg.format\nEOF\n",
	"echo 'open",
}

// TestGitConfigReadsAndPlainValuesAllowed: reads, plain values and files Git does not read by itself pass.
func TestGitConfigReadsAndPlainValuesAllowed(t *testing.T) {
	built := policy(t)
	for _, command := range allowedConfigCalls {
		if verdict := built.Command(command); verdict.Outcome != Allow {
			t.Errorf("%q: %+v", command, verdict)
		}
	}
}

// TestGitConfigAbbreviatedOptions: a shortened long option does what every option it abbreviates does, and a name that stands for options of
// two kinds is read as neither, because Git refuses such a call.
func TestGitConfigAbbreviatedOptions(t *testing.T) {
	for name, want := range map[string]configOption{
		"--get": configMode, "--ge": configMode, "--ty": configValue, "--fil": configFile, "--glo": configFlag, "--nosuch": configFlag,
		"--bl": configBlob, "--b": configFlag, "--no-fil": configNoFile, "--no-b": configNoBlob, "--no-fi": configFlag, "--no": configFlag,
	} {
		if got := gitConfigLongOption(name); got != want {
			t.Errorf("%q: %d, want %d", name, got, want)
		}
	}
	for range 100 {
		if got := gitConfigLongOption("--g"); got != configFlag {
			t.Fatalf("--g stands for --global and --get, read as %d", got)
		}
	}
}

// TestGitConfigSettingNameBoundary: a value is refused when it is a listed name or fills a listed form, and in no other case.
func TestGitConfigSettingNameBoundary(t *testing.T) {
	built := policy(t)
	for _, tc := range []struct {
		value   string
		refused bool
	}{
		{"gpg.format", true}, {"GPG.Format", true}, {"gpg.formats", false}, {"nosuch.format", false}, {"gpg", false}, {"gpg.", false},
		{".format", false}, {"gpg.format.", false}, {"./gpg.format", false},
		{"remote.origin.url", true}, {"remote.my.fork.url", true}, {"remote.url", false}, {"remote.origin.nosuch", false},
		{"branch.main.remote", true}, {"gpg.ssh.program", true}, {"url.base.insteadOf", true}, {"difftool.meld.cmd", true},
		{"commit.template", true}, {"submodule.lib.ignore", true}, {"submodule.example.url", true}, {"sendemail.work.smtpServer", true},
		// a free end is filled by a listed variable of the section only, so host and file names pass
		{"http.example.sslVerify", true}, {"credential.x.helper", true}, {"http.corp.example", false}, {"credential.corp.example", false},
		{"sideband.example.com", false}, {"sendemail.corp.smtp", false}, {"http.proxy.pac", false},
		// names a user makes up
		{"alias.st", false}, {"alias.js", false}, {"alias.command", false}, {"alias.st.command", true}, {"pretty.log", false},
		{"pager.log", false}, {"bundle.io", false}, {"feature.x", false}, {"feature.manyFiles", true}, {"feature.dev.manyFiles", false},
		// addresses, paths and texts, in a form that would be filled otherwise
		{"http.me@example.sslVerify", false}, {"http.host:1.sslVerify", false}, {"http.a/b.sslVerify", false},
		{`'http.a\b.sslVerify'`, false}, {`"http.a b.sslVerify"`, false},
	} {
		if verdict := built.Command("git config core.editor " + tc.value); (verdict.Outcome == Deny) != tc.refused {
			t.Errorf("%q: refused=%v, got %+v", tc.value, tc.refused, verdict)
		}
	}
	// No reader of this package reads the script of a -c option, for git push as little as here.
	if verdict := built.Command("sh -c '" + incidentCommand + "'"); verdict.Outcome != Allow {
		t.Errorf("sh -c is read now; say so in docs/guides/agent-hooks.md: %+v", verdict)
	}
}

// TestGitConfigUnreadableCommandJudgedByLine: where the shell reader gives up, a line that spells the write is refused and nothing else is.
func TestGitConfigUnreadableCommandJudgedByLine(t *testing.T) {
	built := policy(t)
	rows := strings.Repeat("row\n", admissionMaxLines+1)
	broken := `echo "${x:-'}"; `
	for _, command := range []string{
		incidentCommand + " 'open",
		broken + incidentCommand,
		"echo $[1<<2] && env " + incidentCommand,
		"true | git config commit.gpgsign gpg.format 'open",
		`x="$(git config commit.gpgsign gpg.format)" 'open`,
		"x=\"`git config commit.gpgsign gpg.format`\" 'open",
		`x="$(true)"; git config commit.gpgsign gpg.format; echo "y" 'open`,
		"git config commit.gpgsign \\\n  gpg.format 'open",
		"git con\\\nfig commit.gpgsign gpg.format 'open",
		`git config commit.gpgsign "gpg.format" 'open`,
		`git config commit.gpgsign "gpg.format' `,
		"x=`git config commit.gpgsign gpg.format` 'open",
		"{ git config commit.gpgsign gpg.format 'open",
		broken + `git -C "/a b" config commit.gpgsign gpg.format`,
		broken + `git -c "core.x=a b" config commit.gpgsign gpg.format`,
		broken + "git config commit.gpgsign gpg.format>/dev/null",
		broken + "git config commit.gpgsign gpg.format 2>&1",
		broken + "git config >o commit.gpgsign gpg.format",
		broken + "git config 2>/dev/null commit.gpgsign gpg.format",
		broken + `git config commit.gpgsign gpg\.format`,
		broken + `\git config commit.gpgsign gpg.format`,
		broken + "cd .git\ngit config -f config commit.gpgsign gpg.format",
		broken + "git\tconfig\tcommit.gpgsign\tgpg.format",
		broken + incidentCommand + "\r\necho done",
		broken + "git -c core.x=#1 config commit.gpgsign gpg.format",
		broken + "git -C '/a b' config commit.gpgsign gpg.format",
		broken + "git config </dev/null commit.gpgsign gpg.format",
		broken + "git config 2>&1 commit.gpgsign gpg.format",
		"cat <<EOF\n" + rows + "EOF\n" + incidentCommand,
		"cat <<EOF\n" + incidentCommand + "\n",
	} {
		assertConfigWriteRefused(t, built, command, "commit.gpgsign", "gpg.format")
	}
	for _, command := range []string{
		broken + "git config --get commit.gpgsign",
		broken + "git config --get commit.gpgsign>/dev/null 2>&1",
		broken + "true # (git config commit.gpgsign gpg.format)",
		broken + `rg "x (git config commit.gpgsign gpg.format)" docs`,
		"echo $[1<<2]; git config --get commit.gpgsign gpg.format",
		"git config --get commit.gpgsign 'open",
		"cat <<EOF > note\ngit config\n",
		"cat > note <<'EOF'\ngit config\n" + rows + "EOF",
		"git config --get commit.gpgsign # " + strings.Repeat("x", 5000),
	} {
		if verdict := built.Command(command); verdict.Outcome != Allow {
			t.Errorf("%.80q: %+v", command, verdict)
		}
	}
}

// TestGitConfigSettingListFailsClosed: without the list of setting names a value of that form is refused, and Git is asked for no other one.
func TestGitConfigSettingListFailsClosed(t *testing.T) {
	built, asked := policy(t), 0
	built.settings = &settingNameCache{read: func(context.Context) (*settingNames, error) {
		asked++
		return nil, errors.New("no git")
	}}
	for _, command := range []string{
		"git config user.name x", "git config --get user.name gpg.format", "git config user.email me@example.org", "git config a.b x.9",
	} {
		if verdict := built.Command(command); verdict.Outcome != Allow {
			t.Errorf("%q: %+v", command, verdict)
		}
	}
	if asked != 0 {
		t.Errorf("Git was asked %d times for values that have not the form of a setting", asked)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		verdict := built.Command(incidentCommand)
		if verdict.Outcome != Deny || verdict.Reason != "[BLOCKED BY HISS] git config write check: cannot read setting names of Git: no git" {
			t.Errorf("setting list unreadable: %+v", verdict)
		}
		if asked != attempt {
			t.Errorf("a failed read is kept: %d reads after %d commands", asked, attempt)
		}
	}
}

// TestGitConfigSettingNamesReadOnce: one read serves every later value.
func TestGitConfigSettingNamesReadOnce(t *testing.T) {
	built, asked := policy(t), 0
	built.settings = &settingNameCache{read: func(context.Context) (*settingNames, error) {
		asked++
		return parseSettingNames("core.editor\ngpg.format\n")
	}}
	for _, command := range []string{"git config a.b zz.qq; git config a.b zz.qq", "git config a.b zz.qq"} {
		if verdict := built.Command(command); verdict.Outcome != Allow {
			t.Errorf("%q: %+v", command, verdict)
		}
	}
	assertConfigWriteRefused(t, built, incidentCommand, "commit.gpgsign", "gpg.format")
	if asked != 1 {
		t.Errorf("setting names read %d times", asked)
	}
}

// TestParseSettingNames: whole names and forms are read, and a list without a whole name is none.
func TestParseSettingNames(t *testing.T) {
	names, err := parseSettingNames("core.editor\nRemote.<name>.URL\nalias.*\nalias.*.command\nhttp.<url>.*\nhttp.sslVerify\n\n" +
		"'git help config' prints more.\n")
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]bool{
		"core.editor": true, "remote.o.url": true, "alias.st": false, "alias.command": false, "alias.x.command": true,
		"http.h.sslverify": true, "http.h.nosuch": false, "core.pager": false,
	} {
		if names.has(value) != want {
			t.Errorf("%q: %v, want %v", value, !want, want)
		}
	}
	for _, list := range []string{"", "no name here.\n", "alias.*\n"} {
		if _, err := parseSettingNames(list); err == nil {
			t.Errorf("%q: a list without a whole name is read", list)
		}
	}
}

// TestGitSettingNamesComeFromTheInstalledGit: the installed git lists the names, and one read is kept.
func TestGitSettingNamesComeFromTheInstalledGit(t *testing.T) {
	requireGit(t)
	cache := &settingNameCache{read: readGitSettingNames}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := cache.get(cancelled); err == nil {
		t.Error("a cancelled read is an answer")
	}
	names, err := cache.get(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for value, want := range map[string]bool{
		"commit.gpgsign": true, "gpg.format": true, "core.editor": true, "user.name": true, "remote.origin.url": true, "commit.txt": false,
		"gpg.exe": false, "core.git": false, "nosuch.key": false, "http.example.sslverify": true, "http.corp.example": false, "alias.st": false,
	} {
		if names.has(value) != want {
			t.Errorf("%q: %v, want %v", value, !want, want)
		}
	}
	if kept, err := cache.get(cancelled); err != nil || kept != names {
		t.Errorf("the list is not kept: %v", err)
	}
}

// TestGitConfigWriteSkippedOutsideAGovernedRepository: under the default hooks.scope the served hook skips an ungoverned repository, a
// --global write included, as the guide says.
func TestGitConfigWriteSkippedOutsideAGovernedRepository(t *testing.T) {
	root := repository(t, false)
	for _, command := range []string{incidentCommand, "git config --global commit.gpgsign gpg.format"} {
		payload := commandPayload(t, map[string]any{"tool_input": map[string]string{"command": command}})
		for _, client := range preToolClients {
			response := serve(t, client, "pre-tool", root, payload)
			if response.ExitCode != 0 || !strings.Contains(string(response.Stderr), "workspace not governed") {
				t.Errorf("%s %q in an ungoverned repository: %v", client, command, response)
			}
		}
	}
}

// TestGitConfigWriteRefusedThroughTheHook runs the incident command and its read form through the served pre-tool entrypoint.
func TestGitConfigWriteRefusedThroughTheHook(t *testing.T) {
	root := repository(t, true)
	for command, refused := range map[string]bool{incidentCommand: true, "git config --get commit.gpgsign": false} {
		payload, err := json.Marshal(map[string]any{"tool_input": map[string]string{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		for _, client := range preToolClients {
			response := serve(t, client, "pre-tool", root, payload)
			if (response.ExitCode != 0) != refused || refused && response.ExitCode != denyExit(client) {
				t.Errorf("%s %q: refused=%v, got %+v", client, command, refused, response)
			}
		}
	}
}

// writeFromFolder stores the value of the incident in the file named config, seen from the folder of the command.
const writeFromFolder = "git config -f config commit.gpgsign gpg.format"

// assertConfigCallsFrom checks the outcome of each command run in workDir.
func assertConfigCallsFrom(t *testing.T, built *Policy, workDir string, want Outcome, commands ...string) {
	t.Helper()
	for _, command := range commands {
		if verdict := built.CommandIn(t.Context(), command, workDir); verdict.Outcome != want {
			t.Errorf("%.200q in %s: want outcome %v, got %+v", command, workDir, want, verdict)
		}
	}
}

// TestGitConfigFolders_SubshellKeepsEveryFolder: every folder kept gets its own successor, so a change that a subshell ends leaves the
// folder of the shell followed.
func TestGitConfigFolders_SubshellKeepsEveryFolder(t *testing.T) {
	built := policy(t)
	assertConfigCallsFrom(t, built, "/srv/repo", Deny,
		"cd .git/objects; (cd /tmp); cd ..; "+writeFromFolder,
		"cd .git/objects && (cd /tmp && true) && cd .. && "+writeFromFolder,
		"cd .git/objects; (cd /tmp); (pushd /var); cd ..; "+writeFromFolder,
	)
	root := filepath.ToSlash(t.TempDir())
	assertConfigCallsFrom(t, built, "/srv/repo", Allow, fmt.Sprintf("cd '%s/a'; (cd '%s/b'); cd '%s/c'; ", root, root, root)+writeFromFolder)
	// a file at an absolute place is the same from a folder that cannot be told
	assertConfigCallsFrom(t, built, "/srv/repo", Allow, `cd "$dir" && git config -f '`+root+`/fixture.cfg' commit.gpgsign gpg.format`)
}

// TestGitConfigFolders_FailedChangeStaysInTheEarlierFolder: the shell stays where it was when a change of folder fails and the chain goes
// on, so the folders from before the change get their own successors too.
func TestGitConfigFolders_FailedChangeStaysInTheEarlierFolder(t *testing.T) {
	assertConfigCallsFrom(t, policy(t), "/srv/repo", Deny,
		"cd .git/objects; cd /nonexistent; cd ..; "+writeFromFolder,
		"cd .git; cd /nonexistent || true; "+writeFromFolder,
		"cd .git/objects; cd /nonexistent; cd /also/nonexistent; cd ..; "+writeFromFolder,
		"cd .git/objects; pushd /nonexistent; cd ..; "+writeFromFolder,
	)
}

// TestGitConfigFolders_SubstitutionRunsBehindTheChange: a write inside a substitution runs behind the change of folder in front of it, though
// the shell reader lists it first, and a write in front of a change runs behind it in the next round of a loop.
func TestGitConfigFolders_SubstitutionRunsBehindTheChange(t *testing.T) {
	built := policy(t)
	inner := `echo "$(` + writeFromFolder + `)"`
	assertConfigCallsFrom(t, built, "/srv/repo", Deny,
		"cd .git; "+inner,
		"cd .git && "+inner,
		"cd .git\n"+inner,
		"pushd .git; "+inner,
		"( cd .git; "+inner+" )",
		"cd .git; echo `"+writeFromFolder+"`",
		"cd .git; cat <("+writeFromFolder+")",
		`cd .git; echo "$(echo "$(`+writeFromFolder+`)")"`,
		`cd .git/objects; echo "$(cd ..; `+writeFromFolder+`)"`,
		`cd .git; echo "$(`+writeFromFolder+`)" 'open`,
		"for i in 1 2; do "+writeFromFolder+"; cd .git; done",
		writeFromFolder+"; cd .git",
	)
	assertConfigCallsFrom(t, built, "/srv/repo", Allow, "cd /tmp/fixture; "+inner, inner+"; cd /tmp/fixture", `echo "$(cd .git)"; git status`)
}

// TestGitConfigFolders_Boundary_PathLength: a folder of maxFolderBytes is followed and a longer one cannot be told, whether one change, two
// changes or the hook's working folder make it.
func TestGitConfigFolders_Boundary_PathLength(t *testing.T) {
	built, root := policy(t), filepath.ToSlash(t.TempDir())
	fixture := "; git config -f fixture.cfg commit.gpgsign gpg.format"
	full := root + "/" + strings.Repeat("a", maxFolderBytes-len(root)-1)
	half := strings.Repeat("b", maxFolderBytes/2)
	assertConfigCallsFrom(t, built, root, Allow, "cd '"+full+"'"+fixture, "cd "+half+fixture)
	assertConfigCallsFrom(t, built, root, Deny, "cd '"+full+"a'"+fixture, "cd "+half+"; cd "+half+fixture)
	assertConfigCallsFrom(t, built, full, Allow, "true"+fixture)
	assertConfigCallsFrom(t, built, full+"a", Deny, "true"+fixture)
	call := " git config -f fixture.cfg commit.gpgsign gpg.format"
	assertConfigCallsFrom(t, built, root, Allow, "env -C '"+full+"'"+call)
	assertConfigCallsFrom(t, built, root, Deny, "env -C '"+full+"a'"+call)
}

// TestGitConfigFolders_Boundary_LongPathIsNotKept: a change to a folder of 500 KB keeps no such folder, so none of the 16000 changes behind it
// walks that path; with it kept the call took 20 s.
func TestGitConfigFolders_Boundary_LongPathIsNotKept(t *testing.T) {
	command := "cd /" + strings.Repeat("a", 500<<10) + "\n" + strings.Repeat("cd .\n", 16000)
	var guard configGuard
	if reason := guard.lines(command); reason != "" {
		t.Fatalf("the changes alone are refused: %s", reason)
	}
	folders := startFolders("/srv/repo").after(guard.changes)
	long := slices.ContainsFunc(folders, func(folder string) bool { return len(folder) > maxFolderBytes })
	if len(guard.changes) != 16001 || long || !slices.Contains(folders, "") {
		t.Errorf("%d changes lead to %d folders, a long one kept: %v", len(guard.changes), len(folders), long)
	}
	assertConfigCallsFrom(t, policy(t), "/srv/repo", Deny, command+"git config -f fixture.cfg commit.gpgsign gpg.format")
}

// TestGitConfigFolders_Boundary_OneFolderMore: maxCommandFolders folders are followed and one more cannot be told, also where every change
// doubles the folders kept.
func TestGitConfigFolders_Boundary_OneFolderMore(t *testing.T) {
	built, root := policy(t), filepath.ToSlash(t.TempDir())
	changes := make([]string, 0, maxCommandFolders)
	for i := range maxCommandFolders {
		changes = append(changes, fmt.Sprintf("cd '%s/d%d'", root, i))
	}
	fixture := "; git config -f fixture.cfg commit.gpgsign gpg.format"
	// two relative changes in either order are 7 folders, three are 40
	assertConfigCallsFrom(t, built, root, Allow, strings.Join(changes[1:], "; ")+fixture, "cd a; cd b"+fixture)
	assertConfigCallsFrom(t, built, root, Deny, strings.Join(changes, "; ")+fixture, "cd a; cd b; cd c"+fixture)
}

// TestGitConfigFolders_Boundary_SixteenThousandLines: changes of folder on 16000 lines, each read by itself, leave the list within its bound.
func TestGitConfigFolders_Boundary_SixteenThousandLines(t *testing.T) {
	for _, change := range []string{"cd sub", "cd ..", "pushd /tmp/x", "(cd /tmp/y)", "popd"} {
		var guard configGuard
		if reason := guard.lines(strings.Repeat(change+"\n", 16000)); reason != "" {
			t.Errorf("%s alone is refused: %s", change, reason)
		}
		if folders := startFolders("/srv/repo").after(guard.changes); len(folders) > maxCommandFolders+1 {
			t.Errorf("%s: %d folders are followed, the bound is %d", change, len(folders), maxCommandFolders+1)
		}
	}
}

// TestGitConfigFolders_WrapperOptions: the working folder of systemd-run is read in each spelling, and the folder from before is judged
// too, on the safe side. env -C leaves it, and an option of one wrapper is none of another.
func TestGitConfigFolders_WrapperOptions(t *testing.T) {
	built := policy(t)
	for _, option := range []string{
		"--working-directory=/srv/repo/.git", "--working-directory /srv/repo/.git", "--user --working-directory=.git",
		"-p WorkingDirectory=/srv/repo/.git", "-pWorkingDirectory=/srv/repo/.git", "--property=WorkingDirectory=/srv/repo/.git",
		"--property WorkingDirectory=.git", "--working-directory=",
	} {
		assertConfigCallsFrom(t, built, "/srv/repo", Deny, "systemd-run "+option+" "+writeFromFolder)
	}
	assertConfigCallsFrom(t, built, "/srv/repo", Deny,
		"/usr/bin/systemd-run --user --working-directory=.git env "+writeFromFolder,
		"cd .git && systemd-run --user --scope --working-directory=/tmp/fixture "+writeFromFolder,
		"cd .git && systemd-run --user -Ccapsule "+writeFromFolder,
		"systemd-run --working-directory=/tmp/fixture git config -f .git/config commit.gpgsign gpg.format",
	)
	assertConfigCallsFrom(t, built, "/srv/repo", Allow,
		"systemd-run --working-directory=/tmp/fixture "+writeFromFolder,
		"systemd-run --working-directory /tmp/fixture "+writeFromFolder,
		"systemd-run -p MemoryMax=8G "+writeFromFolder,
		"env WorkingDirectory=.git "+writeFromFolder,
	)
	// the folder from before is kept beside the one a unit property names, as beside --working-directory
	assertConfigCallsFrom(t, built, "/srv/repo/.git", Deny,
		"systemd-run -p WorkingDirectory=/tmp/fixture "+writeFromFolder,
		"systemd-run --property=WorkingDirectory=/tmp/fixture "+writeFromFolder,
		"systemd-run --working-directory=/tmp/fixture "+writeFromFolder,
	)
	assertConfigCallsFrom(t, built, "/srv/repo/.git", Allow, "env -C /tmp/fixture "+writeFromFolder, "env --chdir=/tmp/fixture "+writeFromFolder)
}

// TestGitConfigUnreadableCommandJudgedByLine_QuotedWords: a line is read when it holds a named word once the quotes and backslashes are
// taken out, as the shell takes them out.
func TestGitConfigUnreadableCommandJudgedByLine_QuotedWords(t *testing.T) {
	built := policy(t)
	rows := strings.Repeat("\n", admissionMaxLines+1)
	for _, call := range []string{`git con""fig`, "git c'onfig'", `git con\fig`, `git 'c'"o"n\f\ig`, `git con$""fig`, `git $'\x63onfig'`} {
		assertConfigWriteRefused(t, built, rows+call+" commit.gpgsign gpg.format", "commit.gpgsign", "gpg.format")
		assertConfigCallsFrom(t, built, "/srv/repo", Allow, rows+call+" --get commit.gpgsign")
	}
	// the change of folder in front of the call
	assertConfigCallsFrom(t, built, "/srv/repo", Deny,
		rows+"c''d .git\n"+`git con""fig -f config commit.gpgsign gpg.format`,
		rows+`p""ushd .git`+"\n"+writeFromFolder,
	)
	// below, at and above the bound of the whole-command reader
	for _, lines := range []int{admissionMaxLines - 1, admissionMaxLines, admissionMaxLines + 1} {
		command := strings.Repeat("\n", lines) + `git con""fig commit.gpgsign gpg.format`
		assertConfigWriteRefused(t, built, command, "commit.gpgsign", "gpg.format")
	}
}

// TestGitConfigNegatedOptions: --no-file and --no-blob take back what an earlier option named, so the call writes where Git would without it.
func TestGitConfigNegatedOptions(t *testing.T) {
	built := policy(t)
	write := " commit.gpgsign gpg.format"
	for _, options := range []string{
		"--file fixture.cfg --no-file", "--file=fixture.cfg --no-file", "-f fixture.cfg --no-file", "-ffixture.cfg --no-fil",
		"--blob HEAD:fixture.cfg --no-blob", "--blob=HEAD:fixture.cfg --no-bl", "--blob HEAD:fixture.cfg --no-b",
		"set --file fixture.cfg --no-file", "set --blob HEAD:fixture.cfg --no-blob", "--global --no-global",
	} {
		assertConfigWriteRefused(t, built, "git config "+options+write, "commit.gpgsign", "gpg.format")
	}
	for _, options := range []string{
		"--no-file --file fixture.cfg", "--file .git/config --no-file --file fixture.cfg", "--no-blob --blob HEAD:fixture.cfg",
		// each negation takes back its own option only, and Git refuses --no-fi as ambiguous
		"--file fixture.cfg --no-blob", "--blob HEAD:fixture.cfg --no-file", "--file fixture.cfg --no-fi",
		"--global --no-global --file fixture.cfg", "--no-file --get",
	} {
		if verdict := built.Command("git config " + options + write); verdict.Outcome != Allow {
			t.Errorf("%q: %+v", options, verdict)
		}
	}
}

// TestGitConfigShortModeOptions: -e and -l, alone and in a bundle, store no value; behind -f or -t these letters belong to its value.
func TestGitConfigShortModeOptions(t *testing.T) {
	built := policy(t)
	write := " commit.gpgsign gpg.format"
	for _, options := range []string{"-e", "-ze", "-ez", "-ef .git/config", "-l", "-zl", "-lz"} {
		if verdict := built.Command("git config " + options + write); verdict.Outcome != Allow {
			t.Errorf("%q: %+v", options, verdict)
		}
	}
	for _, options := range []string{"-f.git/config.worktree", "-zf.git/config.worktree", "-tbool", "-z"} {
		assertConfigWriteRefused(t, built, "git config "+options+write, "commit.gpgsign", "gpg.format")
	}
}

// TestGitConfigLine_Boundary_MoreCommandsThanRead: a line read by itself that holds more commands than the check reads is refused, and one
// that holds as many as it reads is judged to its last command.
func TestGitConfigLine_Boundary_MoreCommandsThanRead(t *testing.T) {
	built := policy(t)
	over := "[BLOCKED BY HISS] git config write check: over 4096 commands in one line; split line"
	read := "git config --get commit.gpgsign"
	full := strings.Repeat("true && ", admissionMaxSegments-1)
	assertConfigWriteRefused(t, built, full+incidentCommand+" 'open", "commit.gpgsign", "gpg.format")
	for command, reason := range map[string]string{
		full + read + " 'open":                                          "",
		full + "true && " + read + " 'open":                             over,
		strings.Repeat("true;", admissionMaxSegments) + incidentCommand: over,
		strings.Repeat("true\n", admissionMaxSegments) + read:           "",
		strings.Repeat("true;", admissionMaxSegments) + "echo done":     "",
	} {
		if verdict := built.Command(command); verdict.Reason != reason {
			t.Errorf("%.60q of %d bytes: reason %q, want %q", command, len(command), verdict.Reason, reason)
		}
	}
	if report := caveman.CheckRuntime(over, caveman.Options{Kind: caveman.KindMessage}); !report.Passed() {
		t.Errorf("%q fails the caveman runtime check: %+v", over, report.Findings)
	}
}
