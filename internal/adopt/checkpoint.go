package adopt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	checkpointScript      = ".config/lefthook/scripts/checkpoint.py"
	checkpointCommon      = ".config/lefthook/scripts/common.py"
	checkpointLaunch      = ".config/lefthook/scripts/launch.py"
	checkpointSessionFile = ".config/lefthook/scripts/checkpoint_session.py"
	// checkpointLauncher starts the interpreter of the checkpoint jobs. It is the canonical
	// policy's launcher: it tries a fixed list of candidates and runs the first that answers a
	// version probe as Python 3 (#339). The generated lefthook.yml calls it by this path
	// (lefthookPythonCommand).
	checkpointLauncher = ".config/lefthook/python.sh"
	checkpointPolicy   = ".config/agent/checkpoint.json"
)

// Install dependencies before the files that import them. An interrupted upgrade leaves
// the previous evaluator usable until its new helpers are in place.
var checkpointHelpers = []string{checkpointLaunch, checkpointSessionFile}
var checkpointBundle = slices.Concat(checkpointHelpers, []string{checkpointCommon, checkpointScript, checkpointLauncher})

var checkpointBranchPrefixes = []string{"checkpoint/", "audit/", "fix/", "feat/", "chore/", "docs/", "refactor/", "test/", "ci/"}

type checkpointSource struct {
	path string
	data []byte
}

// priorCheckpointDigests are the digests (priorRendering) of every text a Praetor release
// shipped at each checkpoint bundle path, keyed by path and then to the release that shipped
// it; the current texts are among them. Audit does not read the bundle, so --force keeps an
// edited script: these texts are what adoption refreshes to the verified source bundle without
// --force (#239). testdata/checkpoint reproduces each digest, and
// TestPriorCheckpointDigests_Boundary_CurrentSourcesRecorded fails until a changed script is
// recorded here (checkpoint_prior_test.go).
var priorCheckpointDigests = map[string]map[string]string{
	checkpointScript: {
		"f83bd89938ab00581becbc160d59c1df866f2bcf01f7ab4b8103a6dba05746a2": "checkpoint remote mismatch names the organization move repair",
		"6d22fbcab1cdd08efcb0975ad0c09cfc46107346365e16a05e06b2ce9b565691": "complete emitted docstrings and explained empty handlers",
		"54130726f2c6830a763a2485b849293d4c014e34c308596cc3e28d5330e6fc3f": "stop checkpoint retries PR listing and collapses failure",
		"6295b09a4077a3c3bc6819ecf69b3eb18fe4c3a23d4473d99c880fc3184ce3b5": "stop checkpoint judges landed worktrees by their merged pull request",
		"a466f3ca69d1f93374ebcf999210d288eeefb4b77c0c13ada09dca2bcb090b55": "Go hooks share session ownership and verify live gate scratch owners",
		"ca53c59946b809a991a8c0d3d8e7ce164786fb4282e48865d47b5b7a7bbd4338": "platform promotion (#14)",
		"df7029ac02521544a9d32b4e75105512cdc047e28746d476b98f291e87c71a34": "Windows suite (#149)",
		"57aa9d7a711627bf64b74d23d12e8725e0980bb96d140a289c8ee376b77f9498": "register-sourced hook text (#487)",
		"8ca7e7926028b518902006ced9f59cce952eee5e056cd690c39a43455c2d0278": "neutrality sweep (#509)",
		"00bb0ecb2e3c257d23cb2719c7c5513461e0386c3e9795d259f273283bc6f8cd": "re-run supersedes its earlier run (#786)",
		"2c65c03d940b25ccfa90041d90aabb57ed400c5253158c798163bddfc32e523c": "draft gate refusal reads as draft pending (#815)",
		"ffb3fc5d33818c465b57f5bfd758a45c72ea05d60c794750915756189f553941": "policy descriptors closed where they are opened (#1219)",
		"2b933d3cefb1c51a40766ab0df36ef2b8fa090f7c91984809eb3e290c2c9df83": "clean import order and merged comparisons under adopter ruff",
		"39138445b6927bde92db48182781070d48fed84daa8417e555bec744015606e9": "defer the checkpoint inside a detached job that cannot publish",
		"2c08cd616a4a2d53bcbdc2a4e3bb8a4fc235a718dd0913c53d95f9943b53eb6c": "stop checkpoint finds recent unnamed worktrees",
		"d3b85026905c9006b1ddd063550d673db0fd0e46639a499943f8934b79b89192": "checkpoint evaluator passes ruff PLR rules",
		"80a0a2da3dc2222e12b5c70ab7bc442fae586f1d06d5bdcb0516df3c20a144ca": "stop checkpoint counts session-owned worktrees and ignores gate scratch",
		"4d59e27c706b22d727038f98761485607de76e096822027b37506ccd9fe6074e": "checkpoint remote and base names judged by git check-ref-format",
		"8faeec906f69279d3d80f5190946457cf58d3cfac3d40d861f941ca228a833b6": "a refused tool event leaves the session record marked incomplete, the stop judges every recent worktree and drops the marker only when it returns not due, under a lock and a generation counter that no reader reads around, its claims in a folder of their own, and a claim or lock an interrupted stop left stands for the marker",
	},
	checkpointCommon: {
		"d52e3bd6ef25b5dd8753cbf163ecf8053bbaa30a8559165b8531baf791485054": "shared hook process launcher and session helpers",
		"850d83674f95e0b6ddcb66ed4acfa0b390734ded4969e5cb382b2193c9237092": "checkpoint name checks retain bounded Git diagnostics",
		"c1c74e9d3ecfc87e3afb9b6db19500a961c8e8235a1d38540a4a54b04f1cd278": "checkpoint timeouts name bounded command and limit (#1983)",
		"a8d89c11f41cb3a5ca6497e84ec5dd66e38cb83c9916b56f0985f9fd8a9d854f": "missing hook tools name their restore command",
		"385b25fdbb89d0d8a4d1e6ee2a3dbf570e2a058c8c308a2363aaf77b0871b7b1": "complete emitted docstrings and explained empty handlers",
		"12ef141c8cf1857650c9f4653653472278caf24c226371927021618743ca94b5": "pre-push commit message check skips published commits",
		"daf13baf16b776de9a976809a7e064971fd5946ed4508761c229dba0ef4b4e65": "Go hooks share session ownership and verify live gate scratch owners",
		"61ccf1481d43073ca29aab6c6e6b78cc6f5cb4a86bf1e7603b8b0e01d02f71a9": "platform promotion (#14)",
		"28ba4c3481f26f90eb48b371d4a757e16e965280ad1352dfad8c412562d19dbd": "Windows gate (#102)",
		"d4cf017e548ad619f75869f8cda22b3c03d2e5da02f176dec685df99dc5e0a4a": "Windows suite (#149)",
		"e3eb30a9b9a0b276d8e55214bbdb560c981d232e3c0d55506d68ba1996097f7a": "devcontainer LF pin (#285)",
		"c0c49adebaa1e0cb98b187b2e55520369d9c363674d73e88825f3c0e0606a567": "cross-platform matrix (#346)",
		"3327c281a4ddd8d2bafae75ad83a0d84b07fcdf6219ece3ff6e0928d86e9afb0": "hook Git config isolation (#427)",
		"10bd958f9e08481a39e593c2fa662e14badf033b6ed09a3cd35ba36c97fd2136": "split command output (#436)",
		"2464805e827368e22b3299f8296c3a6c06f100576e0ec248281f3ac607e3a9ed": "hook client roots (#461)",
		"a414804b60c86153208c0265b824a759e01c06b43ab4810d57ffd20c5d5b30aa": "Platform Neutrality gaps (#469)",
		"c1572868510a383605b92cd80fad267c1a0b3d14e2bfd3dadd4d29db1aa5907a": "neutrality sweep (#509)",
		"23dc3a3f64fcf17d5fb1a3aac8b0b42d5f266470bd8a67579dbcca6cd533c0ed": "stated reason for a component the root walk skips (#1219)",
		"f5e11ef5e868e8799d47d9cf845dbcd5ad7f36f51d2dc34f759993a1dc0c07b2": "clean import order under adopter ruff",
		"b42948bf8e9281d0e93f69aa3590e974929c9bc3dcfa73c83996f65423b59606": "process signal bound above 1",
		"dfe0975c01017ee575fdd57ecd28cb8963e253e4ccc698f83e63f3b1b3375a07": "snapshots of killed hooks swept after three hours",
	},
	checkpointLaunch: {
		"67b29f0d5e67a027dfb0b8f16f4c7a734527fa18164c903f8f6677d9478875bd": "shared hook process launcher and session helpers",
	},
	checkpointSessionFile: {
		"73eda2692b4aabf92f2f83b35cabbb7c71e9da63f1c756df27e5a32e373e0fdc": "shared hook process launcher and session helpers",
	},
	checkpointLauncher: {
		"8b6266ea16912a362c2e26d9a936887ca955ecf68f69744c935f2259d1a2c8dc": "proven interpreter candidates (#339)",
		"28f19d46625ce26a3eeafd16d88abbc7fda68f46c677bcb6566cf8dc6c70f8fd": "drop Git repository selection before starting interpreter",
		"577b85ce8fa4eb90aae8fa84b251ed828315baf5a20f5f249e346b74f49df622": "guards aligned as shfmt -i 2 -ci writes them",
	},
}

// reconcileCheckpointBundle installs the exact shared evaluator only when the explicitly
// selected source root contains every file of the bundle (checkpointBundle). An existing file that differs from the
// source bundle is kept, --force included, and leaves the lifecycle unavailable; one holding an
// earlier Praetor text of it is refreshed (installCheckpointSources). With vendored set, the
// repository's lefthook.yml extends the canonical policy, whose scripts are vendored from one
// reviewed Praetor commit with it: existing scripts stay as they are, never refreshed, so
// policy and scripts never mix versions (BUG-858), and only missing ones are installed, none
// beside an older helper it imports (vendoredHelperFits).
func reconcileCheckpointBundle(ctx context.Context, s *adoptSession, vendored bool) (bool, error) {
	if s.opts.LockSourceRoot == "" {
		return false, errors.New("no explicit verified checkpoint source root")
	}
	sources, err := readCheckpointSources(ctx, s.opts.LockSourceRoot)
	if err != nil {
		return false, err
	}
	// The policy names the repository it publishes to, so it is resolved before anything is
	// installed: an unresolved identity installs no half of the lifecycle.
	policy, err := checkpointPolicyJSON(ctx, s)
	if err != nil {
		return false, err
	}
	if err := installCheckpointSources(ctx, s, sources, vendored); err != nil {
		return false, err
	}
	_, err = s.scaffoldFile(ctx, scaffold{
		rel: checkpointPolicy, perm: filePerm, content: policy,
		created:  "Created local-only checkpoint policy for adopted repository",
		verified: "Existing checkpoint policy preserved",
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// installCheckpointSources installs every evaluator file. Without vendored the bundle is one
// unit: a file adoption keeps (keptCheckpointSource) is found before any file is written,
// reported, and leaves the lifecycle unavailable, so no file of the bundle is installed or
// refreshed beside one that stays. With vendored set, each file goes on its own unless a
// kept helper is too old for the file that imports it (vendoredHelperFits).
func installCheckpointSources(ctx context.Context, s *adoptSession, sources []checkpointSource, vendored bool) error {
	if !vendored {
		kept, err := keptCheckpointSource(ctx, s, sources)
		if err != nil {
			return err
		}
		if kept >= 0 {
			return reportKeptCheckpoint(ctx, s, sources, kept)
		}
	} else if err := vendoredHelperFits(ctx, s, sources); err != nil {
		return err
	}
	for i := 0; i < len(sources) && i < maxCheckpointSources; i++ {
		if err := installCheckpointSource(ctx, s, sources[i], vendored); err != nil {
			return err
		}
	}
	return nil
}

// reportKeptCheckpoint names missing dependencies when a local edit prevents an upgrade.
func reportKeptCheckpoint(ctx context.Context, s *adoptSession, sources []checkpointSource, kept int) error {
	refusal := installCheckpointSource(ctx, s, sources[kept], false)
	for _, rel := range checkpointHelpers {
		state, err := bundleFileStateOf(ctx, s, sources, rel)
		if err != nil {
			return errors.Join(refusal, err)
		}
		if state == bundleFileMissing {
			refusal = errors.Join(refusal, fmt.Errorf("%s is missing", rel))
		}
	}
	return refusal
}

// checkpointImports lists the imports among the bundle's Python files, importer first. A file
// adoption installs beside an older copy of one it imports fails at its first run.
var checkpointImports = []struct{ importer, helper string }{
	{checkpointCommon, checkpointLaunch},
	{checkpointCommon, checkpointSessionFile},
	{checkpointScript, checkpointCommon},
}

// vendoredHelperFits refuses a vendored bundle whose importer would run beside a kept helper that
// is not the text it runs with (checkpointImports): common.py beside an older launch.py or
// checkpoint_session.py, checkpoint.py beside an older common.py. It checks the helper when the
// importer is missing (about to be installed) and when it is the verified text (an importer that
// is present and verified runs with the helper it loads): the importer calls functions of its
// helper, so it would fail at its first run, and another adoption would keep the helper again, so
// the owner brings both from one Praetor commit. An importer that is an older Praetor text or an
// edited copy is skipped: it ran with the helper it was written for, and the helper keeps what it
// already offered. Each refusal names the importer and its state (missing, or the verified text)
// and the kept helper; nothing is installed.
func vendoredHelperFits(ctx context.Context, s *adoptSession, sources []checkpointSource) error {
	var refusal error
	for _, link := range checkpointImports {
		importer, err := bundleFileStateOf(ctx, s, sources, link.importer)
		if err != nil {
			return err
		}
		if importer == bundleFileOther {
			continue
		}
		helper, err := bundleFileStateOf(ctx, s, sources, link.helper)
		if err != nil {
			return err
		}
		if helper == bundleFileOther {
			refusal = errors.Join(refusal, fmt.Errorf("%s %s, and the kept %s is not the text it runs with: "+
				"restore both from the Praetor commit the vendored policy names, then adopt again",
				link.importer, importerStateText(importer), link.helper))
		}
	}
	return refusal
}

// importerStateText says in a refusal how the importer stands: absent, or present as its verified text.
func importerStateText(state bundleFileState) string {
	if state == bundleFileMissing {
		return "is missing"
	}
	return "is the verified text"
}

// bundleFileState says how a bundle file of the repository compares with its verified source.
type bundleFileState int

const (
	bundleFileMissing bundleFileState = iota
	bundleFileCurrent                 // the verified text, line endings aside
	bundleFileOther                   // another text, or one that could not be read
)

// bundleFileStateOf compares the repository's copy of the bundle file rel with its source.
func bundleFileStateOf(ctx context.Context, s *adoptSession, sources []checkpointSource, rel string) (bundleFileState, error) {
	full, err := repoFile(s.repoPath, rel)
	if err != nil {
		return bundleFileOther, err
	}
	actual, exists, readErr := contextopt.ObserveSnapshot(ctx, full)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return bundleFileOther, ctxErr
	}
	source := slices.IndexFunc(sources, func(candidate checkpointSource) bool { return candidate.path == rel })
	if source < 0 {
		return bundleFileOther, fmt.Errorf("%s is no file of the checkpoint bundle", rel)
	}
	return bundleTextState(actual, exists, readErr, sources[source].data), nil
}

// bundleTextState judges an observed file; one that could not be read (readErr) is another text.
func bundleTextState(actual []byte, exists bool, readErr error, source []byte) bundleFileState {
	if readErr != nil {
		return bundleFileOther
	}
	if !exists {
		return bundleFileMissing
	}
	if current, err := util.CanonicalTextEquivalent(actual, source); err == nil && current {
		return bundleFileCurrent
	}
	return bundleFileOther
}

// keptConfigOwnsCheckpoint reports whether the checkpoint bundle beside a kept lefthook.yml
// belongs to that configuration: a bundle file holds neither its verified source nor an earlier
// Praetor text of it (keptCheckpointSource), or the bundle cannot be read to tell, in which case
// reconcileCheckpointBundle reports why. Otherwise every file is absent, current or an unedited
// earlier Praetor text, and the bundle is refreshed as one unit.
func keptConfigOwnsCheckpoint(ctx context.Context, s *adoptSession) bool {
	if s.opts.LockSourceRoot == "" {
		return true
	}
	sources, err := readCheckpointSources(ctx, s.opts.LockSourceRoot)
	if err != nil {
		return true
	}
	kept, err := keptCheckpointSource(ctx, s, sources)
	return err != nil || kept >= 0
}

// maxCheckpointSources bounds a walk over the checkpoint bundle's files (HISS-02).
const maxCheckpointSources = 8

// keptCheckpointSource returns the index of the first bundle file adoption keeps, or -1 when
// there is none: a file that exists and holds neither its verified source nor an earlier Praetor
// text of it (priorCheckpointDigests), line endings aside, or one that cannot be read to tell.
func keptCheckpointSource(ctx context.Context, s *adoptSession, sources []checkpointSource) (int, error) {
	for i := 0; i < len(sources) && i < maxCheckpointSources; i++ {
		full, err := repoFile(s.repoPath, sources[i].path)
		if err != nil {
			return 0, err
		}
		actual, exists, readErr := contextopt.ObserveSnapshot(ctx, full)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		if keptCheckpointText(actual, exists, readErr, sources[i]) {
			return i, nil
		}
	}
	return -1, nil
}

// keptCheckpointText reports whether adoption keeps the bundle file it observed as actual: one
// that exists and is neither source's verified text nor an earlier Praetor text of source's
// path, in one consistent line-ending style, or one it could not read (readErr), which
// installCheckpointSource then reports as unverified.
func keptCheckpointText(actual []byte, exists bool, readErr error, source checkpointSource) bool {
	if readErr != nil {
		return true
	}
	if !exists {
		return false
	}
	if current, err := util.CanonicalTextEquivalent(actual, source.data); err == nil && current {
		return false
	}
	return !isPriorRendering(actual, priorCheckpointDigests[source.path])
}

// installCheckpointSource installs one evaluator file. An existing copy that holds an earlier
// Praetor text of it is refreshed to the verified bundle; one that differs otherwise, or cannot
// be compared with it, is kept, --force included, and leaves the lifecycle unavailable. With
// vendored set, an existing copy belongs to the vendored canonical bundle and stays as it is.
func installCheckpointSource(ctx context.Context, s *adoptSession, source checkpointSource, vendored bool) error {
	sc := scaffold{
		rel: source.path, perm: filePerm, content: source.data,
		created:   "Installed shared checkpoint evaluator from verified source bundle",
		verified:  "Existing shared checkpoint evaluator preserved",
		refreshed: "Refreshed an unedited earlier Praetor checkpoint evaluator to the verified source bundle",
	}
	if !vendored {
		sc.prior = priorCheckpointDigests[source.path]
	}
	state, err := s.scaffoldFile(ctx, sc)
	if err != nil || vendored {
		return err
	}
	switch state {
	case scaffoldDrifted:
		return fmt.Errorf("existing %s differs from the verified checkpoint evaluator", source.path)
	case scaffoldUnverified:
		return fmt.Errorf("existing %s could not be compared with the verified checkpoint evaluator", source.path)
	}
	return nil
}

func readCheckpointSources(ctx context.Context, root string) (result []checkpointSource, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	directory, err := contextopt.OpenDirectory(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("checkpoint source root: %w", err)
	}
	defer func() { err = errors.Join(err, directory.Close()) }()
	if err := validateCheckpointSourceRoot(root); err != nil {
		return nil, err
	}
	result = make([]checkpointSource, 0, len(checkpointBundle))
	for _, name := range checkpointBundle {
		source, readErr := readCheckpointSource(ctx, root, name)
		if readErr != nil {
			return nil, readErr
		}
		result = append(result, source)
	}
	return result, nil
}

func validateCheckpointSourceRoot(root string) error {
	info, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("checkpoint source root: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("checkpoint source root must be a directory")
	}
	return nil
}

func readCheckpointSource(ctx context.Context, root, name string) (checkpointSource, error) {
	if err := ctx.Err(); err != nil {
		return checkpointSource{}, err
	}
	path := filepath.Join(root, filepath.FromSlash(name))
	info, err := os.Lstat(path)
	if err != nil {
		return checkpointSource{}, fmt.Errorf("checkpoint source %s: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return checkpointSource{}, fmt.Errorf("checkpoint source %s must be a regular file", name)
	}
	data, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		return checkpointSource{}, fmt.Errorf("read checkpoint source %s: %w", name, err)
	}
	return checkpointSource{path: name, data: data}, nil
}

// errCheckpointIdentity refuses a checkpoint policy for a repository whose identity adoption
// could not resolve: the evaluator validates the named repository against the origin remote,
// and a guessed name fails that check on every checkpoint.
var errCheckpointIdentity = errors.New("repository identity unresolved; the checkpoint policy must name the repository it publishes to")

func checkpointPolicyJSON(ctx context.Context, s *adoptSession) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.identity.resolved() {
		return nil, errCheckpointIdentity
	}
	policy := struct {
		Version    int      `json:"version"`
		Enabled    bool     `json:"enabled"`
		Minutes    int      `json:"commit_after_minutes"`
		Files      int      `json:"commit_after_files"`
		OnStop     bool     `json:"on_stop"`
		Publish    bool     `json:"publish"`
		Remote     string   `json:"remote"`
		Base       string   `json:"base"`
		Repository string   `json:"repository"`
		Prefixes   []string `json:"branch_prefixes"`
		RequirePR  bool     `json:"require_pr"`
	}{1, true, 30, 20, true, false, "origin", "main", s.identity.coordinate(), checkpointBranchPrefixes, false}
	return json.MarshalIndent(policy, "", "  ")
}

func checkpointFilesPresent(root string) bool {
	for _, name := range slices.Concat(checkpointBundle, []string{checkpointPolicy}) {
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}
