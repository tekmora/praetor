package adopt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	checkpointScript = ".config/lefthook/scripts/checkpoint.py"
	checkpointCommon = ".config/lefthook/scripts/common.py"
	// checkpointLauncher starts the interpreter of the checkpoint jobs. It is the canonical
	// policy's launcher: it tries a fixed list of candidates and runs the first that answers a
	// version probe as Python 3 (#339). The generated lefthook.yml calls it by this path
	// (lefthookPythonCommand).
	checkpointLauncher = ".config/lefthook/python.sh"
	checkpointPolicy   = ".config/agent/checkpoint.json"
)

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
		"67040a0f7a8617975108daa659871d288501675ee446b8c6b36bf644a69866cb": "a failed pull request lookup names its branches and uses the last read",
		"49402daddb0f98682d60de6a6be10a436dd265fded63289bab21b4de4f6543ff": "scripts split into modules below 500 lines of code",
		"a7292df6ea8d0363a4e585c3fc3157024dec1d90bee3b996eb29c0f93780e385": "stop reads share one time budget and the report keeps what they found",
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
	},
	checkpointCommon: {
		"564d6b66ab96f0d0820344bbd2653c0474bffdfa0048099ce2fab6f2e4428fae": "scripts split into modules below 500 lines of code",
		"d8fb517d19de74031ef5e8d30dc30631931266185af6e22068c0f10b3465d968": "worktree listing shares the caller budget and keeps what it found",
		"92ac50ac2a6f94da0757fdd1a5b79c549ed3825e3ff9719aa74bcebd190cd86f": "own process result type and one suppressed process start under the Semgrep audit rule",
		"8f10caa155782e97437f4e8ec5cc8932ca4b0a3c8d32c593b76a712e1460439b": "bounded hook cleanup preserves interrupts and reports tree kill failures",
		"7c9900d230c2f9ba9b97fcc9c5e7107089e0ee7bf2203f7dbf8bd36a7d6a4c24": "explicit suppression of session record cleanup errors",
		"8fe80dd3ef309f545917ee03fddca6f74a1e3c6edbf81a71c107517109aa0401": "bounded system-root taskkill, validated process start and RUF100-clean S603 waiver",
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
	checkpointLauncher: {
		"8b6266ea16912a362c2e26d9a936887ca955ecf68f69744c935f2259d1a2c8dc": "proven interpreter candidates (#339)",
		"28f19d46625ce26a3eeafd16d88abbc7fda68f46c677bcb6566cf8dc6c70f8fd": "drop Git repository selection before starting interpreter",
		"577b85ce8fa4eb90aae8fa84b251ed828315baf5a20f5f249e346b74f49df622": "guards aligned as shfmt -i 2 -ci writes them",
	},
	checkpointCommonTools: {
		"87787d4467caf5d1a73306ae28fef921a8d27f8e2a7c303336ba17808869f49e": "scripts split into modules below 500 lines of code",
	},
	checkpointCommonProcess: {
		"8c1a37f633a3db3c5b31fb681743baf720fa0e267ccc4574ec570ff68e54b571": "a failed pull request lookup names its branches and uses the last read",
		"41bce2368428182a0396cb0d5b5be7b1dd26e0285bb021653c4464a0fdae0caf": "Windows stop ends the job object of the child (#2388)",
		"3ebd3ae0c86effd79ee228fbe72e785f1293fabd2be98fd7ca2a9efb3a0fe1a4": "scripts split into modules below 500 lines of code",
	},
	checkpointCommonGitenv: {
		"2633d97e2a94fe40fe3eaccc2ac7f2fa988cf262e7d179b7014589f48c9504d7": "scripts split into modules below 500 lines of code",
	},
	checkpointCommonSession: {
		"0672d8b9b8e3c159a7769aeb30c4b940b034210956d2132a617c0353884138d1": "scripts split into modules below 500 lines of code",
	},
	checkpointBase: {
		"3e6ed4bae84bd11e7348f90a01d65a01acab5c72b9f9814382ec8b8de74d1b29": "a failed pull request lookup names its branches and uses the last read",
		"a7d2b43730c01b5fe71d1016a6e2a186302cbf60d1692f27e8e1ad64a7186b56": "scripts split into modules below 500 lines of code",
	},
	checkpointPolicyModule: {
		"61b8206edaeb1aabd9fee3caa12722ef45b6248b9ada283fcc80c6fac1b5ab5f": "a failed pull request lookup names its branches and uses the last read",
		"25e5297c5cac2480eb3c42f5bac0e694aac21775d5c2e4c5793692584d694500": "scripts split into modules below 500 lines of code",
	},
	checkpointTree: {
		"d9b8dbe4cc91729478a76125d5e49526611d267d20f74ccbc6210c5a1decb9bd": "a failed pull request lookup names its branches and uses the last read",
		"ad30fce04c7bf969150cbcdfbe84344f9fd3799f5754474d7bbe031736f13d31": "live gate identity on Windows and under both command names",
		"ff2b92cb3d517cfefd53d6a8e786f5d9330a9e051d11524995a12d8d90cebf08": "scripts split into modules below 500 lines of code",
	},
	checkpointLanded: {
		"b623b550a21c7f8e3e7447c27ebfe1bf5cf21a04e26a9e2b942532df18d10cad": "a failed pull request lookup names its branches and uses the last read",
		"090424a9d0aa5a2074176e6f42f82a60bb59d9c675e0cc94dfef8f4006d289c1": "scripts split into modules below 500 lines of code",
	},
	checkpointPublication: {
		"e785978a672d56366d5b36bf42a742a0da78cf94dfd67237a171baea4ae4036e": "optional shlex import at module scope for adopter Ruff PLC0415",
		"38f98be962919a3b10f41710aa9bc410b0c531e003d48cfb50e8f4323779403a": "scripts split into modules below 500 lines of code",
	},
}

// reconcileCheckpointBundle installs the exact shared evaluator only when the explicitly
// selected source root contains every file of the bundle (checkpointBundle). An existing file that differs from the
// source bundle is kept, --force included, and leaves the lifecycle unavailable; one holding an
// earlier Praetor text of it is refreshed (installCheckpointSources). With vendored set, the
// repository's lefthook.yml extends the canonical policy, whose scripts are vendored from one
// reviewed Praetor commit with it: existing script text stays as it is, never refreshed, so
// policy and scripts never mix versions (BUG-858), and only missing ones are installed, the
// evaluator and its helper always together (vendoredHelperFits). A matching script can still
// have its distribution mode restored.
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
// refreshed beside one that stays. With vendored set, each file goes on its own unless the
// evaluator and helper would mix versions (vendoredHelperFits).
func installCheckpointSources(ctx context.Context, s *adoptSession, sources []checkpointSource, vendored bool) error {
	if !vendored {
		kept, err := keptCheckpointSource(ctx, s, sources)
		if err != nil {
			return err
		}
		if kept >= 0 {
			return installCheckpointSource(ctx, s, sources[kept], false)
		}
	} else {
		var err error
		sources, err = vendoredHelperFits(ctx, s, sources)
		if err != nil {
			return err
		}
	}
	for i := 0; i < len(sources) && i < maxCheckpointSources; i++ {
		if err := installCheckpointSource(ctx, s, sources[i], vendored); err != nil {
			return err
		}
	}
	return nil
}

// bundleFileState says how a bundle file of the repository compares with its verified source.
type bundleFileState int

const (
	bundleFileMissing bundleFileState = iota
	bundleFileCurrent                 // the verified text, line endings aside
	bundleFileOther                   // a different vendored text
)

// bundleFileStateOf compares the repository's copy of the bundle file rel with its source and
// returns that copy's text, nil when the file is missing.
func bundleFileStateOf(ctx context.Context, s *adoptSession, sources []checkpointSource, rel string) (bundleFileState, []byte, error) {
	full, err := repoFile(s.repoPath, rel)
	if err != nil {
		return bundleFileOther, nil, err
	}
	actual, exists, readErr := contextopt.ObserveSnapshot(ctx, full)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return bundleFileOther, nil, ctxErr
	}
	source := slices.IndexFunc(sources, func(candidate checkpointSource) bool { return candidate.path == rel })
	if source < 0 {
		return bundleFileOther, nil, fmt.Errorf("%s is no file of the checkpoint bundle", rel)
	}
	if readErr != nil {
		return bundleFileOther, nil, fmt.Errorf("cannot verify vendored %s: %q", rel, readErr.Error())
	}
	return bundleTextState(actual, exists, sources[source].data), actual, nil
}

// bundleTextState compares an observed file with its verified source.
func bundleTextState(actual []byte, exists bool, source []byte) bundleFileState {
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
const maxCheckpointSources = 16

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
// vendored set, an existing copy belongs to the vendored canonical bundle and keeps its text.
func installCheckpointSource(ctx context.Context, s *adoptSession, source checkpointSource, vendored bool) error {
	sc := scaffold{
		rel: source.path, perm: filePerm, content: source.data,
		created:   "Installed shared checkpoint evaluator from verified source bundle",
		verified:  "Existing shared checkpoint evaluator preserved",
		refreshed: "Refreshed an unedited earlier Praetor checkpoint evaluator to the verified source bundle",
	}
	if runtime.GOOS != "windows" && bytes.HasPrefix(source.data, []byte("#!")) {
		sc.verifiedExecutable = true
		sc.perm = execPerm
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
