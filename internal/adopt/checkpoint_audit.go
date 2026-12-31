// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// currentCheckpointDigests are the digests (util.CanonicalTextDigest) of the checkpoint bundle
// this release ships, one per bundle path. Each is also in priorCheckpointDigests, which holds
// every text a release shipped; this map tells the current one apart, so audit can name a copy
// an earlier release left behind. TestCurrentCheckpointDigests_Boundary_MatchShippedBundle
// fails until a changed script is recorded in both.
var currentCheckpointDigests = map[string]string{
	checkpointScript:        "67040a0f7a8617975108daa659871d288501675ee446b8c6b36bf644a69866cb",
	checkpointCommon:        "564d6b66ab96f0d0820344bbd2653c0474bffdfa0048099ce2fab6f2e4428fae",
	checkpointLauncher:      "577b85ce8fa4eb90aae8fa84b251ed828315baf5a20f5f249e346b74f49df622",
	checkpointCommonTools:   "87787d4467caf5d1a73306ae28fef921a8d27f8e2a7c303336ba17808869f49e",
	checkpointCommonProcess: "8c1a37f633a3db3c5b31fb681743baf720fa0e267ccc4574ec570ff68e54b571",
	checkpointCommonGitenv:  "2633d97e2a94fe40fe3eaccc2ac7f2fa988cf262e7d179b7014589f48c9504d7",
	checkpointCommonSession: "0672d8b9b8e3c159a7769aeb30c4b940b034210956d2132a617c0353884138d1",
	checkpointBase:          "3e6ed4bae84bd11e7348f90a01d65a01acab5c72b9f9814382ec8b8de74d1b29",
	checkpointPolicyModule:  "61b8206edaeb1aabd9fee3caa12722ef45b6248b9ada283fcc80c6fac1b5ab5f",
	checkpointTree:          "d9b8dbe4cc91729478a76125d5e49526611d267d20f74ccbc6210c5a1decb9bd",
	checkpointLanded:        "b623b550a21c7f8e3e7447c27ebfe1bf5cf21a04e26a9e2b942532df18d10cad",
	checkpointPublication:   "e785978a672d56366d5b36bf42a742a0da78cf94dfd67237a171baea4ae4036e",
}

// AuditCheckpointBundle returns one warning line per checkpoint bundle file of the repository
// at rootDir that holds an earlier Praetor text of it, naming the release that shipped it
// (#239). Such a copy can fail where the current one works: before #149 the evaluator called
// os.O_DIRECTORY, which Python on Windows lacks. A plain adopt run refreshes it, beside a kept
// lefthook.yml too, unless another bundle file holds an edited copy: adoption keeps the bundle
// as one unit then, so the line names that file instead of adopt.
//
// A missing file, the current text and an edited copy are not reported: adoption installs
// the first and keeps the other two. A repository whose lefthook.yml extends the canonical
// policy vendors its scripts from one reviewed commit and keeps them on purpose (BUG-858), so
// nothing is reported there either.
func AuditCheckpointBundle(ctx context.Context, rootDir string) ([]string, error) {
	return AuditCheckpointBundleWithSource(ctx, rootDir, "")
}

// AuditCheckpointBundleWithSource compares with the bundle adoption copies from sourceRoot,
// the explicitly selected catalog. Empty sourceRoot retains the running release as reference.
func AuditCheckpointBundleWithSource(ctx context.Context, rootDir, sourceRoot string) ([]string, error) {
	vendored, err := extendsCanonicalLefthook(ctx, rootDir)
	if err != nil || vendored {
		return nil, err
	}
	digests, err := checkpointBundleDigests(ctx, rootDir)
	if err != nil {
		return nil, err
	}
	if len(digests) == 0 {
		return nil, nil
	}
	current, err := checkpointReferenceDigests(ctx, sourceRoot)
	if err != nil {
		return nil, err
	}
	command := "praetorctl adopt --lock-source-root=REVIEWED_PRAETOR_CHECKOUT"
	reference := "this release's text"
	if sourceRoot != "" {
		command = "praetorctl adopt --lock-source-root=" + sourceRoot
		reference = "the selected source bundle's text"
	}
	remedy := "run " + command + " (no --force needed) to refresh it."
	if edited := editedCheckpointFile(digests, current); edited != "" {
		remedy = "adoption keeps the bundle while " + edited + " holds an edited copy; restore that file " +
			"or replace the bundle with " + reference + ", then run " + command + "."
	}
	return checkpointWarningLines(digests, current, sourceRoot, remedy), nil
}

func checkpointWarningLines(digests, current map[string]string, sourceRoot, remedy string) []string {
	var lines []string
	reference := "this release's"
	if sourceRoot != "" {
		reference = "the selected source bundle's"
	}
	for i := 0; i < len(checkpointBundle) && i < maxCheckpointSources; i++ {
		rel := checkpointBundle[i]
		if release, ok := priorCheckpointDigests[rel][digests[rel]]; ok && digests[rel] != current[rel] {
			lines = append(lines, fmt.Sprintf("[WARN] %s holds the checkpoint evaluator Praetor shipped with %s, not %s; %s",
				rel, release, reference, remedy))
		}
	}
	return lines
}

func checkpointReferenceDigests(ctx context.Context, root string) (map[string]string, error) {
	if root == "" {
		return currentCheckpointDigests, nil
	}
	sources, err := readCheckpointSources(ctx, root)
	if err != nil {
		return nil, err
	}
	current := make(map[string]string, len(sources))
	for i := 0; i < len(sources) && i < maxCheckpointSources; i++ {
		digest, _ := util.CheckoutTextDigest(sources[i].data)
		current[sources[i].path] = digest
	}
	return current, nil
}

// checkpointBundleDigests returns the checkout digest of every existing bundle file.
func checkpointBundleDigests(ctx context.Context, rootDir string) (map[string]string, error) {
	return checkoutDigests(ctx, rootDir, checkpointBundle)
}

// maxHookScripts bounds the hook scripts one digest check reads (HISS-02).
const maxHookScripts = 32

// checkoutDigests returns the checkout digest of every file of paths that exists below rootDir.
// Consistent LF and CRLF texts share a digest with the recorded texts. Mixed endings
// hash byte for byte, so an edited copy remains visible; only missing files have no entry.
func checkoutDigests(ctx context.Context, rootDir string, paths []string) (map[string]string, error) {
	digests := make(map[string]string, len(paths))
	for i := 0; i < len(paths) && i < maxHookScripts; i++ {
		rel := paths[i]
		full, err := repoFile(rootDir, rel)
		if err != nil {
			return nil, err
		}
		data, exists, err := contextopt.ObserveSnapshot(ctx, full)
		if err != nil {
			return nil, fmt.Errorf("read hook script %s: %w", rel, err)
		}
		if !exists {
			continue
		}
		digest, _ := util.CheckoutTextDigest(data)
		digests[rel] = digest
	}
	return digests, nil
}

// editedCheckpointFile returns the first bundle path whose digest is neither this release's nor
// an earlier Praetor text of it, or "" when every existing file is one of those.
func editedCheckpointFile(digests, current map[string]string) string {
	for i := 0; i < len(checkpointBundle) && i < maxCheckpointSources; i++ {
		rel := checkpointBundle[i]
		digest, exists := digests[rel]
		if !exists || digest == current[rel] {
			continue
		}
		if _, prior := priorCheckpointDigests[rel][digest]; !prior {
			return rel
		}
	}
	return ""
}

// extendsCanonicalLefthook reports whether the repository's lefthook.yml extends the canonical
// policy (extendsCanonicalPolicy). A missing or unparsable file does not.
func extendsCanonicalLefthook(ctx context.Context, rootDir string) (bool, error) {
	full, err := repoFile(rootDir, lefthookFile)
	if err != nil {
		return false, err
	}
	data, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", lefthookFile, err)
	}
	if !exists {
		return false, nil
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return false, nil //nolint:nilerr // a lefthook.yml that does not parse extends no canonical policy
	}
	return extendsCanonicalPolicy(parsed), nil
}
