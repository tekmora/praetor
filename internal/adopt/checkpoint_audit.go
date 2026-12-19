// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"slices"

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
	checkpointSessionFile: "73eda2692b4aabf92f2f83b35cabbb7c71e9da63f1c756df27e5a32e373e0fdc",
	checkpointLaunch:      "67b29f0d5e67a027dfb0b8f16f4c7a734527fa18164c903f8f6677d9478875bd",
	checkpointCommon:      "d52e3bd6ef25b5dd8753cbf163ecf8053bbaa30a8559165b8531baf791485054",
	checkpointScript:      "75051e1977bf7a2fd1a89492055398793571bd0b42c71dc1d7bda6de6986f3e3",
	checkpointLauncher:    "577b85ce8fa4eb90aae8fa84b251ed828315baf5a20f5f249e346b74f49df622",
}

// AuditCheckpointBundle returns one warning line per checkpoint bundle file of the repository
// at rootDir that holds an earlier Praetor text of it, naming the release that shipped it
// (#239). Such a copy can fail where the current one works: before #149 the evaluator called
// os.O_DIRECTORY, which Python on Windows lacks. A plain adopt run refreshes it, beside a kept
// lefthook.yml too, unless another bundle file holds an edited copy: adoption keeps the bundle
// as one unit then, so the line names that file instead of adopt.
//
// A present common.py needs both helper modules. Report missing helpers even when a
// local edit prevents automatic refresh. A repository whose lefthook.yml extends the canonical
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
		if digests[checkpointCommon] != "" && digests[rel] == "" && slices.Contains(checkpointHelpers, rel) {
			lines = append(lines, fmt.Sprintf("[WARN] %s is missing beside %s; %s", rel, checkpointCommon, remedy))
		}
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
// Consistent LF and CRLF texts share a digest with the recorded texts. Mixed endings
// hash byte for byte, so an edited copy remains visible; only missing files have no entry.
func checkpointBundleDigests(ctx context.Context, rootDir string) (map[string]string, error) {
	digests := make(map[string]string, len(checkpointBundle))
	for i := 0; i < len(checkpointBundle) && i < maxCheckpointSources; i++ {
		rel := checkpointBundle[i]
		full, err := repoFile(rootDir, rel)
		if err != nil {
			return nil, err
		}
		data, exists, err := contextopt.ObserveSnapshot(ctx, full)
		if err != nil {
			return nil, fmt.Errorf("read checkpoint bundle file %s: %w", rel, err)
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
