// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import "testing"

// processKillDeniedCases lists refused 1a (pkill -f), 1b (pgrep -f reaching kill), and 1c
// (killall -r) command forms.
func processKillDeniedCases() []string {
	return []string{
		"pkill -f worker",
		"pkill --full worker",
		"pkill --fu worker",
		"pkill -9f worker",
		"pkill -fx worker",
		"pkill -ef worker",
		"pkill -9 -u root -f worker",
		"pkill worker -f",
		`pkill "-f" worker`,
		"/usr/bin/pkill -f worker",
		"env LC_ALL=C timeout 5 pkill -f worker",
		"echo ok && pkill -f worker",
		`echo "$(pkill -f worker)"`,
		"pkill \\\n  -f worker",
		"pgrep -f worker | kill",
		"pgrep -f worker | /bin/kill -9",
		"pgrep -af worker | xargs kill",
		"pgrep -f worker | xargs -r -n 1 kill -9",
		"pgrep --full worker | xargs -- kill -TERM",
		"pgrep -af worker | cut -d' ' -f1 | xargs kill",
		"kill $(pgrep -f worker)",
		"kill -9 $(pgrep -af worker)",
		`kill -TERM "$(pgrep --full worker)"`,
		"kill `pgrep -f worker`",
		"kill -9 \"`pgrep -fx worker`\"",
		"/bin/kill $(env pgrep -f worker)",
		"kill $(cat safe.pid) $(pgrep -f worker)",
		"killall -r '^worker'",
		"killall --regexp '^worker'",
		"killall --reg '^worker'",
		"killall -9r '^worker'",
		"killall -ir '^worker'",
		"killall -u root -r '^worker'",
		"cat > run.sh <<EOF\n$(pkill -f x)\nEOF",
		"cat > run.sh <<EOF\n`pkill -f x`\nEOF",
		"cat > run.sh <<EOF\n$(pgrep -f x | xargs kill)\nEOF",
		"cat > run.sh <<'EOF'\necho ok\nEOF\npkill -f worker",
		"cat > run.sh <<'EOF' && pkill -f worker\necho ok\nEOF",
		"cat > run.sh <<'EOF'\npkill -f worker",
	}
}

// processKillAllowedCases lists allowed read-only pgrep, exact-name pkill/killall, PID/job
// kill, and quoted-data forms.
func processKillAllowedCases() []string {
	return []string{
		"pgrep -af worker",
		"pgrep --full worker",
		"pgrep -af worker | wc -l",
		"pgrep -af worker | xargs echo kill",
		"pgrep -af worker; kill 12345",
		"pgrep -af worker || kill 12345",
		"kill $(cat app.pid); pgrep -af worker",
		"pkill worker",
		"pkill -9 -x worker",
		"pkill -u fred worker",
		"pkill -ufred worker",
		"pkill -Ffoo.pid",
		"pkill --pidfile /tmp/foo.pid",
		"pkill -- -f",
		"kill $(pgrep worker)",
		"pgrep worker | xargs kill",
		"killall worker",
		"killall -9 -e -uroot worker",
		"killall -- -r",
		"kill 12345",
		"kill %1",
		`worker & pid=$!; kill "$pid"`,
		`grep "pkill -f worker" docs/guides/agent-hooks.md`,
		`grep 'pkill -f worker' docs/guides/agent-hooks.md`,
		`grep -E "pgrep -f .* | xargs kill" internal/agenthook/policy_pkill.go`,
		`echo '$(pkill -f worker)'`,
		`git commit -m "fix: refuse pkill -f and killall -r"`,
		"cat > run.sh <<'EOF'\npkill -f worker\nEOF",
		"cat > run.sh <<\"EOF\"\npgrep -af worker | xargs kill\nkillall -r '^worker'\nEOF",
		"cat > run.sh <<\\EOF\npkill -f worker\nEOF",
		"cat > run.sh <<-'EOF'\n\tpkill -f worker\n\tEOF",
		"cat > run.sh <<'EOF'\n$(pkill -f worker)\nEOF",
	}
}

// TestPolicyProcessKillRules checks every 1a-1c refusal and every negative case on the
// built-in Go policy.
func TestPolicyProcessKillRules(t *testing.T) {
	builtin := policy(t)
	wantReason := boundReason(rulePrefix("HISS", processKillMessage) + processKillCommandSource)
	for _, command := range processKillDeniedCases() {
		verdict := builtin.Command(command)
		if verdict.Outcome != Deny || verdict.Reason != wantReason {
			t.Errorf("deny %q: got %+v, want %q", command, verdict, wantReason)
		}
	}
	for _, command := range processKillAllowedCases() {
		if verdict := builtin.Command(command); verdict.Outcome != Allow || verdict.Reason != "" {
			t.Errorf("allow %q: got %+v", command, verdict)
		}
	}
}

// TestPolicyProcessKillPerClientHook replays every process-kill-* corpus fixture through
// each registered Go client dialect.
func TestPolicyProcessKillPerClientHook(t *testing.T) {
	root := repository(t, true)
	for _, client := range []string{"claude", "gemini", "codex", "agy"} {
		t.Run(client, func(t *testing.T) {
			replayClientPrefix(t, client, root, "process-kill-", processKillMessage)
		})
	}
}

// TestPolicyProcessKillNativePythonHooks exercises the compatibility Python hook scripts
// against one refused pkill -f command and one allowed pgrep -af command.
func TestPolicyProcessKillNativePythonHooks(t *testing.T) {
	runNativePythonHookPair(t, "pkill -f worker", "pgrep -af worker", processKillMessage)
}

// TestPolicyProcessKillMutantAdmitsPlantedRefusals proves that removing
// processKillCommandSource leaves every planted 1a-1c refusal unblocked by other rules.
func TestPolicyProcessKillMutantAdmitsPlantedRefusals(t *testing.T) {
	var rules []denyRule
	for _, rule := range BuiltinRules() {
		if rule.Source == processKillCommandSource {
			continue
		}
		rules = append(rules, builtinRule(rule, builtinMessages[rule.RefusalKey()]))
	}
	mutant := &Policy{rules: rules}
	for _, command := range processKillDeniedCases() {
		if verdict := mutant.Command(command); verdict.Outcome != Allow {
			t.Errorf("mutant without processKillCommandSource still denied %q: %+v", command, verdict)
		}
	}
}

// TestPolicyProcessKillHeredocMaskingMutant proves the raw pattern would refuse a quoted
// here-document body without heredocCommands masking, while Policy.Command allows it.
func TestPolicyProcessKillHeredocMaskingMutant(t *testing.T) {
	const quotedHeredoc = "cat > run.sh <<'EOF'\npkill -f worker\nEOF"
	rawRule := builtinRule(BuiltinRule{Source: processKillCommandSource, Invariant: "HISS"}, processKillMessage)
	if !rawRule.matches(quotedHeredoc) {
		t.Fatal("raw process-kill pattern did not match quoted heredoc fixture")
	}
	if verdict := policy(t).Command(quotedHeredoc); verdict.Outcome != Allow {
		t.Fatalf("Policy.Command refused quoted heredoc: %+v", verdict)
	}
}
