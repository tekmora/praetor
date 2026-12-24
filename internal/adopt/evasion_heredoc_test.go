// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"strings"
	"testing"
)

// TestEmittedEvasionHeredocForms: the interceptor an adopter gets reads text as data only in the shell forms it knows. The full table is
// TestParityHeredocForms in internal/agenthook; here one form of each kind runs, among them some that the interceptor refused before as well.
// Nothing is executed.
func TestEmittedEvasionHeredocForms(t *testing.T) {
	python, script := emittedInterceptor(t)
	const flagged = "\ngit commit -n -m x\n"
	for _, tc := range []struct {
		name, command string
		want          int
	}{
		{"process substitution behind the word", "cat <<EOF<(x)\nEOF<(x)" + flagged + "EOF", 2},
		{"delimiter of two parts", "cat <<E'OF'\nEOF" + flagged + "E", 2},
		{"the same behind a blank", "cat <<- E'OF'\nEOF" + flagged + "-", 2},
		{"further characters", "cat <<EOF.txt\nEOF.txt" + flagged + "EOF", 2},
		{"joined closing line", "cat <<EOF\nEO\\\nF" + flagged + "EOF", 2},
		{"parenthesis behind the delimiter", "x=$(cat <<EOF\nEOF)" + flagged + "EOF\n)", 2},
		{"parenthesis opened behind the document", "cat <<EOF; (\nEOF\n)" + flagged + "EOF", 2},
		{"shift in arithmetic", "((1<<EOF\n))" + flagged + "EOF\n))", 2},
		{"shift in an index", "a[1<<EOF]=1" + flagged + "EOF]=1", 2},
		{"function substitution", "cat <<EOF\n${ git commit -n -m x; }\nEOF", 2},
		{"case pattern in a message", "git commit -m \"$(case x in x) git commit -n -m x;; esac)\"", 2},
		{"bare word", "cat <<EOF" + flagged + "EOF", 0},
		{"escaped file name behind the word", "cat <<EOF>\\out" + flagged + "EOF", 0},
		{"joined line behind the sign", "cat <<EOF>\\\n(x)\ntext\nEOF\ngit commit -m x", 2},
		{"parameter named case", "case=word; echo $case && git commit -m 'mention -n here'", 0},
		{"case behind a separator", "git commit -m \"$(true;case x in x) git commit -n -m x;; esac)\"", 2},
		{"quoted word before a pipe", "cat <<'EOF'|sort" + flagged + "EOF", 0},
		{"message of a commit", "git commit -m \"$(cat <<'EOF'\nfix(x): a (b)\n\n1) `-n`\nEOF\n)\"", 0},
		{"flag in an ANSI string", "git commit -m x $'-n'", 2},
		{"unknown argument behind a default value", "F=-n; git commit -m \"${1:-a b}\" $F", 2},
		{"unread form without the flag", "cat <<EOF; echo ${x:-a b}\ntext\nEOF\ngit commit -m x", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, stderr := runInterceptorOutput(t, python, script, nil, nil, tc.command)
			if got != tc.want {
				t.Errorf("exit %d, want %d: %s", got, tc.want, strings.TrimSpace(stderr))
			}
		})
	}
}
