package agenthook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// identityTable is a file identity read from ids: two paths are one file when they map to one
// id, and a path ids does not list does not exist. It states the identities no CI host can
// produce on demand (two spellings of one folder that no symlink joins, as on a bind mount or a
// case-folding folder), so a comparison by spelling fails against it on every host, where
// the host-native tests below can fail only on a host whose file system folds case.
func identityTable(ids map[string]string) util.SameFileFunc {
	return func(_ context.Context, first, second string) (bool, error) {
		left, listedLeft := ids[first]
		right, listedRight := ids[second]
		if !listedLeft || !listedRight {
			return false, fmt.Errorf("compare files: %w", fs.ErrNotExist)
		}
		return left == right, nil
	}
}

// differentIdentity is a file identity that calls every pair two files.
func differentIdentity(context.Context, string, string) (bool, error) { return false, nil }

// failedIdentity is a file identity whose stat failed for a reason other than a missing path.
func failedIdentity(context.Context, string, string) (bool, error) {
	return false, errors.New("compare files: permission denied")
}

// TestSameCheckout_Positive_IdentityNotSpellingDecides verifies that two paths whose resolved
// spellings differ are one checkout when the file system calls them one file, in either
// argument order: the bind mount of a checkout, a case-folding folder, a macOS alias that is
// no symlink. A comparison of the resolved strings answers false and fails here.
func TestSameCheckout_Positive_IdentityNotSpellingDecides(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original, mounted := filepath.Join(root, "original"), filepath.Join(root, "mounted")
	ids := identityTable(map[string]string{original: "dev1:ino7", mounted: "dev1:ino7"})
	for name, pair := range map[string][2]string{"original first": {original, mounted}, "mounted first": {mounted, original}} {
		if got, err := sameCheckoutBy(context.Background(), pair[0], pair[1], ids); err != nil || !got {
			t.Errorf("%s: sameCheckoutBy = %v, %v; want true (one file under two spellings)", name, got, err)
		}
	}
}

// TestSameCheckout_Negative_EqualSpellingWithAnotherIdentityIsAnotherCheckout verifies that two
// spellings that resolve to one string are still two checkouts when the file system calls them
// two files, and that an unclean spelling of one path gets no credit from its string. A
// comparison of the resolved strings answers true and fails here.
func TestSameCheckout_Negative_EqualSpellingWithAnotherIdentityIsAnotherCheckout(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	unclean := root + string(filepath.Separator) + "."
	for name, pair := range map[string][2]string{"one path twice": {root, root}, "unclean spelling": {root, unclean}} {
		if got, err := sameCheckoutBy(context.Background(), pair[0], pair[1], differentIdentity); err != nil || got {
			t.Errorf("%s: sameCheckoutBy = %v, %v; want false (two files under one spelling)", name, got, err)
		}
	}
}

// TestSameCheckout_Boundary_IdentityAnswerIsTheOnlyEvidence verifies what the comparison does
// with the identity's own answers: a path the file system does not have is a mismatch, not an
// error, and any other failure is an error that is never read as a match.
func TestSameCheckout_Boundary_IdentityAnswerIsTheOnlyEvidence(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	listed, unlisted := filepath.Join(root, "listed"), filepath.Join(root, "unlisted")
	ids := identityTable(map[string]string{listed: "dev1:ino7"})
	if got, err := sameCheckoutBy(context.Background(), listed, unlisted, ids); err != nil || got {
		t.Errorf("a path the file system lacks: sameCheckoutBy = %v, %v; want false, nil", got, err)
	}
	if got, err := sameCheckoutBy(context.Background(), listed, listed, failedIdentity); err == nil || got {
		t.Errorf("a failed comparison: sameCheckoutBy = %v, %v; want an error and no match", got, err)
	}
}

// TestSameCheckout_Positive_HardLinkIsTheSameFile verifies, on the real file system, that two
// paths that are one file under two names are one checkout through the default identity
// (util.SameFile), and that a second file with the same bytes is not. A hard link is the one
// way to make two spellings of one file that no symlink joins on every host; a comparison of
// the resolved strings answers false and fails here, so this case can fail on every CI leg.
func TestSameCheckout_Positive_HardLinkIsTheSameFile(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original, link, copied := filepath.Join(root, "original"), filepath.Join(root, "link"), filepath.Join(root, "copy")
	for _, path := range [...]string{original, copied} {
		if err := os.WriteFile(path, []byte("one checkout\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(original, link); err != nil {
		t.Skipf("hard links unavailable on this leg: %v", err)
	}
	if got, err := sameCheckout(context.Background(), original, link); err != nil || !got {
		t.Errorf("hard link: sameCheckout = %v, %v; want true", got, err)
	}
	if got, err := sameCheckout(context.Background(), original, copied); err != nil || got {
		t.Errorf("copy with the same bytes: sameCheckout = %v, %v; want false", got, err)
	}
}

// TestControllerCheckout_Negative_PayloadWorkspaceListCannotOpenTheQuestionTool verifies that the
// guard judges the repository of the folder a session runs in, never a folder list the payload
// carries: a non-worker session whose cwd is another repository is refused when its payload also
// lists the controller checkout first, under the key names clients use for extra folders. The
// question-tool clients' dialects read cwd alone (fillWorkspace), while ResolveRoot takes the
// first governed entry of any list it is given, so a dialect that kept such a list would let
// payload order open the tool; agy, the one dialect that does keep one, has no question tool.
func TestControllerCheckout_Negative_PayloadWorkspaceListCannotOpenTheQuestionTool(t *testing.T) {
	controller := repository(t, true)
	other := repository(t, true)
	for _, client := range questionToolClients {
		payload := commandPayload(t, map[string]any{
			"tool_name": questionTools[client], "tool_input": map[string]any{}, "cwd": other,
			"workspacePaths": []string{controller, other}, "workspace_roots": []string{controller, other},
			"additionalDirectories": []string{controller}, "add_dirs": []string{controller},
		})
		got := Run(context.Background(), Invocation{
			Client: client, Event: "pre-tool", Stdin: bytes.NewReader(payload),
			Getenv: controllerEnv(controller, nil), WorkDir: other, Policy: policy(t),
		})
		assertQuestionRefused(t, client, "as ASK or DECISION lines to controller", got)
	}
}
