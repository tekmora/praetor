package agenthook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// controllerEnv returns a Getenv holding ControllerCheckoutEnv and the extra pairs.
func controllerEnv(checkout string, extra map[string]string) func(string) string {
	vars := map[string]string{ControllerCheckoutEnv: checkout}
	for key, value := range extra {
		vars[key] = value
	}
	return roleEnv(vars)
}

// assertQuestionAllowed fails unless the call is a silent allow.
func assertQuestionAllowed(t *testing.T, label string, got Response) {
	t.Helper()
	if got.ExitCode != 0 || len(got.Stdout) != 0 || len(got.Stderr) != 0 {
		t.Errorf("%s: got %s, want a silent allow", label, got)
	}
}

// assertQuestionRefused fails unless the call is the controller-checkout refusal naming
// channel, and returns the refusal text for further checks.
func assertQuestionRefused(t *testing.T, client, channel string, got Response) string {
	t.Helper()
	stderr := string(got.Stderr)
	want := "question tool " + questionTools[client] + " refused: "
	if got.ExitCode != denyExit(client) || len(got.Stdout) != 0 || !strings.HasPrefix(stderr, "[BLOCKED BY HISS] "+want) ||
		!strings.Contains(stderr, "; send questions "+channel) {
		t.Errorf("%s: got %s, want refusal %q naming %q", client, got, want, channel)
	}
	assertCavemanRuntime(t, client, stderr)
	return stderr
}

// TestControllerCheckout_Positive_ControllerRootAllowed verifies that a question-tool call
// from the declared checkout is allowed, through the root itself and through a symlink to it.
func TestControllerCheckout_Positive_ControllerRootAllowed(t *testing.T) {
	root := repository(t, true)
	link := filepath.Join(t.TempDir(), "controller-link")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlinks unavailable on this leg: %v", err)
	}
	for _, client := range questionToolClients {
		tool := questionTools[client]
		assertQuestionAllowed(t, client+" same root", runPreToolTool(t, client, root, tool, controllerEnv(root, nil)))
		assertQuestionAllowed(t, client+" symlinked declaration", runPreToolTool(t, client, root, tool, controllerEnv(link, nil)))
		assertQuestionAllowed(t, client+" unclean declaration", runPreToolTool(t, client, root, tool, controllerEnv(root+string(filepath.Separator)+".", nil)))
	}
}

// TestControllerCheckout_Positive_SubdirectoryOfControllerAllowed verifies that the comparison
// is on the repository root: a session started inside the controller checkout is allowed.
func TestControllerCheckout_Positive_SubdirectoryOfControllerAllowed(t *testing.T) {
	root := repository(t, true)
	sub := filepath.Join(root, "internal", "pkg")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, client := range questionToolClients {
		assertQuestionAllowed(t, client, runPreToolTool(t, client, sub, questionTools[client], controllerEnv(root, nil)))
	}
}

// TestControllerCheckout_Negative_OtherRootRefused verifies that a call from any other
// checkout is refused, that the text echoes neither path, and that it names the generic
// ASK/DECISION channel without a hint and the hint when SessionAskHintEnv carries one.
func TestControllerCheckout_Negative_OtherRootRefused(t *testing.T) {
	controller := repository(t, true)
	other := repository(t, true)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		got := runPreToolTool(t, client, other, tool, controllerEnv(controller, nil))
		stderr := assertQuestionRefused(t, client, "as ASK or DECISION lines to controller", got)
		if strings.Contains(stderr, controller) || strings.Contains(stderr, other) || !strings.Contains(stderr, ControllerCheckoutEnv) {
			t.Errorf("%s: refusal text %q must name the variable and no path", client, stderr)
		}
		hinted := controllerEnv(controller, map[string]string{SessionAskHintEnv: "ask-bus --queue main"})
		assertQuestionRefused(t, client, "through ask-bus --queue main", runPreToolTool(t, client, other, tool, hinted))
		blank := controllerEnv(controller, map[string]string{SessionAskHintEnv: "   "})
		assertQuestionRefused(t, client, "as ASK or DECISION lines to controller ("+SessionAskHintEnv+" blank after cleaning)",
			runPreToolTool(t, client, other, tool, blank))
	}
}

// TestControllerCheckout_Negative_NearMissesRefused verifies that a declared checkout that
// is the parent or a subdirectory of the session's root, or that names no repository at all,
// is another checkout.
func TestControllerCheckout_Negative_NearMissesRefused(t *testing.T) {
	root := repository(t, true)
	sub := filepath.Join(root, "sub")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	notRepository := t.TempDir()
	for _, client := range questionToolClients {
		tool := questionTools[client]
		generic := "as ASK or DECISION lines to controller"
		assertQuestionRefused(t, client, generic, runPreToolTool(t, client, root, tool, controllerEnv(filepath.Dir(root), nil)))
		assertQuestionRefused(t, client, generic, runPreToolTool(t, client, root, tool, controllerEnv(sub, nil)))
		assertQuestionRefused(t, client, generic, runPreToolTool(t, client, notRepository, tool, controllerEnv(root, nil)))
	}
}

// TestControllerCheckout_Negative_RelativeDeclarationRefused verifies that a declared value
// that is not an absolute path fails closed with its own reason.
func TestControllerCheckout_Negative_RelativeDeclarationRefused(t *testing.T) {
	root := repository(t, true)
	for _, client := range questionToolClients {
		got := runPreToolTool(t, client, root, questionTools[client], controllerEnv("praetor", nil))
		stderr := assertQuestionRefused(t, client, "as ASK or DECISION lines to controller", got)
		if !strings.Contains(stderr, ControllerCheckoutEnv+" needs absolute path") {
			t.Errorf("%s: refusal %q must name the relative value", client, stderr)
		}
	}
}

// assertFixedRefusalText fails unless a refusal text starts its reason with the fixed reason and
// carries none of the forbidden fragments (a path, text of the error behind the reason).
func assertFixedRefusalText(t *testing.T, label, stderr, reason string, forbidden ...string) {
	t.Helper()
	if !strings.Contains(stderr, reason+";") {
		t.Errorf("%s: refusal %q lacks the fixed reason %q", label, stderr, reason)
	}
	for _, fragment := range forbidden {
		if strings.Contains(stderr, fragment) {
			t.Errorf("%s: refusal %q carries %q", label, stderr, fragment)
		}
	}
}

// TestControllerCheckout_Negative_UnresolvableRefusalNamesNoPath verifies that a refusal whose
// cause is a path the guard could not resolve (a symlink loop as the declaration, a root lookup
// that failed on a workspace path) is fixed text: it carries neither path nor resolver error
// text, and still names the channel.
func TestControllerCheckout_Negative_UnresolvableRefusalNamesNoPath(t *testing.T) {
	other := repository(t, true)
	loops := t.TempDir()
	first, second := filepath.Join(loops, "loopa"), filepath.Join(loops, "loopb")
	if err := os.Symlink(second, first); err != nil {
		t.Skipf("symlinks unavailable on this leg: %v", err)
	}
	if err := os.Symlink(first, second); err != nil {
		t.Fatal(err)
	}
	const workspaceMarker = "workspace-path-marker"
	const channel = "as ASK or DECISION lines to controller"
	previous := resolveWorkspaceRoot
	t.Cleanup(func() { resolveWorkspaceRoot = previous })
	for _, client := range questionToolClients {
		tool := questionTools[client]
		resolveWorkspaceRoot = previous
		loop := assertQuestionRefused(t, client, channel, runPreToolTool(t, client, other, tool, controllerEnv(first, nil)))
		assertFixedRefusalText(t, client+" symlink loop", loop, "checkout comparison failed", loops, "loopa", "too many links")
		resolveWorkspaceRoot = func(context.Context, []string, string) (string, error) {
			return "", errors.New("resolve workspace root: " + workspaceMarker + " " + other)
		}
		lookup := assertQuestionRefused(t, client, channel, runPreToolTool(t, client, other, tool, controllerEnv(other, nil)))
		assertFixedRefusalText(t, client+" unresolved root", lookup, "repository root unresolved", workspaceMarker, other)
	}
}

// TestDeclarationNotice covers the finding for a declared checkout the guard can never match:
// silent for a repository root (also through a symlink), named for a folder inside a
// repository, a folder outside any repository, a missing folder and a relative value.
func TestDeclarationNotice(t *testing.T) {
	ctx := context.Background()
	root := repository(t, true)
	sub := filepath.Join(root, "internal", "pkg")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := DeclarationNotice(ctx, root); got != "" {
		t.Errorf("repository root: notice %q, want none", got)
	}
	link := filepath.Join(t.TempDir(), "controller-link")
	if err := os.Symlink(root, link); err == nil {
		if got := DeclarationNotice(ctx, link); got != "" {
			t.Errorf("symlink to the repository root: notice %q, want none", got)
		}
	}
	cases := map[string]struct{ declared, want string }{
		"subfolder of a repository": {sub, "folder inside the git repository " + root + ", declare that root instead"},
		"no repository":             {t.TempDir(), "not inside a git repository"},
		"missing folder":            {filepath.Join(root, "absent"), "does not resolve to a git repository root"},
		"relative value":            {"praetor", "does not resolve to a git repository root"},
	}
	for name, tc := range cases {
		got := DeclarationNotice(ctx, tc.declared)
		if !strings.Contains(got, tc.want) || !strings.HasSuffix(got, declarationConsequence) {
			t.Errorf("%s: notice %q, want %q and the consequence", name, got, tc.want)
		}
	}
}

// TestControllerCheckout_Negative_WorkerKeepsRoleRefusal verifies that a worker session is
// still refused by its role, with the worker text, also from the controller checkout.
func TestControllerCheckout_Negative_WorkerKeepsRoleRefusal(t *testing.T) {
	root := repository(t, true)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		env := controllerEnv(root, map[string]string{SessionRoleEnv: "worker"})
		got := runPreToolTool(t, client, root, tool, env)
		if got.ExitCode != denyExit(client) || !strings.Contains(string(got.Stderr), "worker session (PRAETOR_SESSION_ROLE=worker): structured question tool "+tool+" refused") {
			t.Errorf("%s worker at controller root: got %s, want the worker refusal", client, got)
		}
	}
}

// TestControllerCheckout_Positive_OtherToolsUnaffected verifies that the guard judges the
// question tool only: any other tool call from another checkout is allowed.
func TestControllerCheckout_Positive_OtherToolsUnaffected(t *testing.T) {
	controller := repository(t, true)
	other := repository(t, true)
	for _, client := range questionToolClients {
		for _, tool := range [...]string{"Read", "read_file", questionTools[client] + "_extra"} {
			assertQuestionAllowed(t, client+" "+tool, runPreToolTool(t, client, other, tool, controllerEnv(controller, nil)))
		}
	}
}

// TestControllerCheckout_Boundary_UnsetChangesNothing verifies that with the variable unset
// or empty the question tool stays allowed in every checkout, silently where no fleet marker
// exists, also in a directory that is no repository.
func TestControllerCheckout_Boundary_UnsetChangesNothing(t *testing.T) {
	root := repository(t, true)
	notRepository := t.TempDir()
	for _, client := range questionToolClients {
		tool := questionTools[client]
		assertQuestionAllowed(t, client+" unset", runPreToolTool(t, client, root, tool, roleEnv(nil)))
		assertQuestionAllowed(t, client+" empty", runPreToolTool(t, client, root, tool, controllerEnv("", nil)))
		assertQuestionAllowed(t, client+" no repository", runPreToolTool(t, client, notRepository, tool, roleEnv(nil)))
	}
}

// TestControllerCheckout_Boundary_FleetMarkerNamesMissingVariable verifies that the allow of
// an unset variable names it only where the fleet marker (config.FleetTopologyFile) exists at
// the repository root, and stays an allow.
func TestControllerCheckout_Boundary_FleetMarkerNamesMissingVariable(t *testing.T) {
	root := repository(t, true)
	marker := filepath.Join(root, filepath.FromSlash(config.FleetTopologyFile))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("orgs: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := repository(t, true)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		got := runPreToolTool(t, client, root, tool, roleEnv(nil))
		if got.ExitCode != 0 || !strings.Contains(string(got.Stderr), ControllerCheckoutEnv+" unset in fleet checkout") {
			t.Errorf("%s fleet marker, variable unset: got %s, want an allow naming %s", client, got, ControllerCheckoutEnv)
		}
		assertQuestionAllowed(t, client+" no marker", runPreToolTool(t, client, plain, tool, roleEnv(nil)))
		assertQuestionAllowed(t, client+" marker, variable set to root", runPreToolTool(t, client, root, tool, controllerEnv(root, nil)))
	}
}

// TestControllerCheckout_Boundary_EnvironmentReadOncePerInvocation pins single-read access to
// ControllerCheckoutEnv and, on a refusal, to SessionAskHintEnv.
func TestControllerCheckout_Boundary_EnvironmentReadOncePerInvocation(t *testing.T) {
	controller := repository(t, true)
	other := repository(t, true)
	base := controllerEnv(controller, map[string]string{SessionAskHintEnv: "ask-bus"})
	for _, client := range questionToolClients {
		counts := map[string]int{}
		getenv := func(key string) string {
			counts[key]++
			return base(key)
		}
		_ = runPreToolTool(t, client, other, questionTools[client], getenv)
		if counts[ControllerCheckoutEnv] != 1 || counts[SessionAskHintEnv] != 1 {
			t.Errorf("%s env reads: %v", client, counts)
		}
	}
}

// TestSameCheckout covers the comparison: exact on linux, case-folded on windows and darwin,
// cleaned, and an unresolvable path is an error rather than a mismatch.
func TestSameCheckout(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(string(filepath.Separator), "praetor-case-test-A", "Repo")
	folded := filepath.Join(string(filepath.Separator), "praetor-case-test-a", "repo")
	for goos, want := range map[string]bool{"linux": false, "freebsd": false, "windows": true, "darwin": true} {
		got, err := sameCheckout(ctx, goos, root, folded)
		if err != nil || got != want {
			t.Errorf("sameCheckout(%s, case-folded pair) = %v, %v; want %v", goos, got, err, want)
		}
		if same, err := sameCheckout(ctx, goos, root, root+string(filepath.Separator)+"."); err != nil || !same {
			t.Errorf("sameCheckout(%s, unclean pair) = %v, %v; want true", goos, same, err)
		}
		if other, err := sameCheckout(ctx, goos, root, filepath.Join(root, "child")); err != nil || other {
			t.Errorf("sameCheckout(%s, parent and child) = %v, %v; want false", goos, other, err)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if same, err := sameCheckout(cancelled, "linux", root, root); err == nil || same {
		t.Errorf("sameCheckout(cancelled context) = %v, %v; want an error", same, err)
	}
}
