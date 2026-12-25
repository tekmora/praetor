package agenthook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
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

// folderPair makes two empty folders in a fresh temp directory whose names differ only in
// case ("Controller" and "controller") and returns their paths. caseFolds is true when the
// temp directory's file system folds case: the second name then is the first folder, no second
// one exists, and the pair is one location spelled twice.
func folderPair(t *testing.T) (upper, lower string, caseFolds bool) {
	t.Helper()
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upper, lower = filepath.Join(parent, "Controller"), filepath.Join(parent, "controller")
	if err := os.Mkdir(upper, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	err = os.Mkdir(lower, util.SecureDirPerm)
	if errors.Is(err, os.ErrExist) {
		return upper, lower, true
	}
	if err != nil {
		t.Fatal(err)
	}
	return upper, lower, false
}

// TestSameCheckout covers the comparison by file identity: a path and its unclean spelling are
// one checkout, parent and child and two siblings are not, a symlink alias is one, folders
// named alike except for case are one location only where the file system folds case, a
// missing path is a mismatch, and a cancelled context is an error.
func TestSameCheckout(t *testing.T) {
	ctx := context.Background()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child, sibling := filepath.Join(root, "child"), filepath.Join(root, "sibling")
	for _, dir := range []string{child, sibling} {
		if err := os.Mkdir(dir, util.SecureDirPerm); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		first, second string
		want          bool
	}{
		"unclean pair":       {root, root + string(filepath.Separator) + ".", true},
		"parent and child":   {root, child, false},
		"siblings":           {child, sibling, false},
		"missing second":     {root, filepath.Join(root, "absent"), false},
		"missing first":      {filepath.Join(root, "absent"), root, false},
		"missing both alike": {filepath.Join(root, "absent"), filepath.Join(root, "absent"), false},
	} {
		if got, err := sameCheckout(ctx, tc.first, tc.second); err != nil || got != tc.want {
			t.Errorf("%s: sameCheckout = %v, %v; want %v", name, got, err, tc.want)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if same, err := sameCheckout(cancelled, root, root); err == nil || same {
		t.Errorf("sameCheckout(cancelled context) = %v, %v; want an error", same, err)
	}
}

// TestSameCheckout_Positive_SymlinkAliasIsTheSameCheckout verifies that a symlink to a folder
// is the same checkout as the folder, in either argument order. It is a host-native check: the
// symlink is resolved before the comparison, so it holds under a comparison by spelling as
// well; the identity itself is held by controller_checkout_identity_test.go.
func TestSameCheckout_Positive_SymlinkAliasIsTheSameCheckout(t *testing.T) {
	root := repository(t, false)
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, link); err != nil {
		t.Skipf("symlinks unavailable on this leg: %v", err)
	}
	for name, pair := range map[string][2]string{"alias first": {link, root}, "alias second": {root, link}} {
		if got, err := sameCheckout(context.Background(), pair[0], pair[1]); err != nil || !got {
			t.Errorf("%s: sameCheckout = %v, %v; want true", name, got, err)
		}
	}
}

// TestSameCheckout_Boundary_CaseFollowsTheFileSystem verifies that two spellings of one folder
// that differ only in case are compared by what the file system says, not by string folding:
// two folders where the file system keeps the cases apart (Linux, a case-sensitive macOS
// volume) are two checkouts, one folder spelled twice where it folds case (Windows, the
// default macOS volume) is one. It is a host-native check that can fail only on a host whose
// file system disagrees with the old case folding (a case-sensitive macOS volume, a casefold
// folder); the identity itself is held by controller_checkout_identity_test.go.
func TestSameCheckout_Boundary_CaseFollowsTheFileSystem(t *testing.T) {
	upper, lower, caseFolds := folderPair(t)
	got, err := sameCheckout(context.Background(), upper, lower)
	if err != nil || got != caseFolds {
		t.Errorf("sameCheckout(%q, %q) = %v, %v; want %v (file system folds case: %v)", upper, lower, got, err, caseFolds, caseFolds)
	}
}

// TestControllerCheckout_Negative_CaseDistinctCheckoutIsAnotherCheckout verifies the guard on
// two git checkouts whose folder names differ only in case: where the file system keeps them
// apart, a session in one is refused when the other is declared and allowed in its own; where
// it folds case, the other spelling of the declared folder is that checkout and allowed. It is
// a host-native check, as TestSameCheckout_Boundary_CaseFollowsTheFileSystem is.
func TestControllerCheckout_Negative_CaseDistinctCheckoutIsAnotherCheckout(t *testing.T) {
	requireGit(t)
	upper, lower, caseFolds := folderPair(t)
	testsupport.RunFixtureGit(t, upper, []string{"init", "-q"})
	if !caseFolds {
		testsupport.RunFixtureGit(t, lower, []string{"init", "-q"})
	}
	for _, client := range questionToolClients {
		tool := questionTools[client]
		assertQuestionAllowed(t, client+" own checkout", runPreToolTool(t, client, upper, tool, controllerEnv(upper, nil)))
		got := runPreToolTool(t, client, upper, tool, controllerEnv(lower, nil))
		if caseFolds {
			assertQuestionAllowed(t, client+" other spelling of the folder", got)
			continue
		}
		assertQuestionRefused(t, client, "as ASK or DECISION lines to controller", got)
		assertQuestionAllowed(t, client+" lower own checkout", runPreToolTool(t, client, lower, tool, controllerEnv(lower, nil)))
	}
}
