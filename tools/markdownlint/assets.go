// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package markdownlint exposes the locked documentation-gate assets emitted by adoption.
// The managed asset family registry (internal/managedasset) declares them as the Markdown
// family; adoption, audit and the devcontainer bootstrap read them through it.
package markdownlint

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// Directory is the repository-relative home of the documentation gate.
	Directory = "tools/markdownlint"
	// SourceFile is the Go file carrying the go:embed directive over the assets.
	SourceFile = Directory + "/assets.go"
	// WorkflowFile is the repository-relative hosted documentation gate.
	WorkflowFile = ".github/workflows/praetor-docs.yml"
	// NodeVersionFile is the repository-relative file naming the Node release WorkflowFile runs on.
	// The repository owns it, so it is no asset of the family and audit does not lock its bytes.
	NodeVersionFile = ".node-version"
	// StatusContext is the exact required check emitted by WorkflowFile.
	StatusContext = "Documentation Governance"
	// MaxAssets bounds all asset iteration.
	MaxAssets = 5
)

// Workflow is the dedicated, required hosted documentation gate adoption writes to
// WorkflowFile, rendered for a repository whose default branch is main; adoption and audit
// render it for the repository's own default branch (managedasset.Family.ForBranch), which names
// the one branch a push runs it on. Its trigger and draft handling are the hosted gate shape
// (ghworkflow.HostedGateOn, HostedGateDraftStep, HostedGateStepIf in
// internal/ghworkflow/hostedgate.go), so a push to another branch or a tag starts no run (#815).
// Its job name is StatusContext; the job has no condition, so the branch ruleset requires it. On
// a draft the job fails by design without checking anything, saying the gate runs when the pull
// request is marked ready; the ready_for_review run then reports the context on the same head
// commit.
//
// After the Markdown check the job runs the figure engine's check and sources commands
// (docs/adr/0016-figures-for-adopters.md, operator decision 4), which the documentation facet
// writes beside this gate and which skip, saying why, in a repository without a figure; the job
// stays on Linux, where the Node set up for the Markdown gate runs them.
//
// Audit locks an adopter's copy to these bytes, so the text holds to the policies an adopter
// may enforce without being able to edit it: every action is pinned by full commit SHA with
// its release as a trailing comment, which repositories requiring SHA pinning demand and
// Renovate's github-actions manager keeps current (renovate.json reads this file too, so one
// update moves this text and the repository's own copy together, and the update fails
// internal/managedasset's TestShippedTextLedger until the outgoing text is in priorDigests);
// and the text passes yamllint --strict under its default rules: a document start, a quoted
// 'on' key that the truthy rule does not read as a boolean, and a line-length exemption for
// the two pin lines, which a 40-hex SHA plus its comment carries past 80 columns at step
// indentation.
//
// The lock is why the text names no Node release: a value in it would hold every adopter on the
// release this text was written for. setup-node reads NodeVersionFile instead, a file adoption
// seeds once and the repository owns, so an adopter's own bot moves the value and the bytes stay
// locked (internal/adopt/node_version.go).
const Workflow = `---
name: Praetor Documentation Governance

` + ghworkflow.HostedGateOn + ghworkflow.HostedGateConcurrency + `
permissions:
  contents: read

jobs:
  documentation:
    name: Documentation Governance
    runs-on: ubuntu-26.04
    timeout-minutes: 10
    steps:
` + ghworkflow.HostedGateDraftStep + `      - name: Checkout source` + ghworkflow.HostedGateStepIf + `
        # yamllint disable-line rule:line-length
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: Setup Node.js` + ghworkflow.HostedGateStepIf + `
        # yamllint disable-line rule:line-length
        uses: actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1  # v7.1.0
        with:
          node-version-file: .node-version
          cache: npm
          cache-dependency-path: tools/markdownlint/package-lock.json
      - name: Verify public Markdown` + ghworkflow.HostedGateStepIf + `
        env:
          BASE: ${{ github.event.pull_request.base.sha }}
        run: node tools/markdownlint/verify.mjs ${BASE:+--changed-since "$BASE"}
      - name: Verify figures` + ghworkflow.HostedGateStepIf + `
        run: |
          node tools/figures/build.mjs check
          node tools/figures/build.mjs sources
`

// priorDigests maps the SHA-256 of every text an earlier Praetor shipped at one of the
// family's managed paths, taken with LF line endings, to that path: the family's Prior
// (internal/managedasset). Adoption refreshes a file holding exactly one of these texts
// without --force. testdata/prior holds each text, and TestPriorDigestsReproduce recomputes
// every digest from it. internal/managedasset/testdata/shipped/markdown.sha256 records every
// text ever shipped, and TestShippedTextLedger fails until each outgoing text is listed here.
var priorDigests = map[string]string{
	// Before the canonical holder spelling (#2356).
	"14dca640b78da39e7dbbfcd388cf86736fe116d0ef7639383cab1a918537106a": Directory + "/verify.mjs",
	"73a69096db090123ba0285999d9fa6acb7154e2652011e52a4e2de1fd083fe07": Directory + "/no-private-scratch-links.mjs",
	"854dde1037c7065c232e7bb318322d1565eab78f79c84e283d2ee1c9c343834c": WorkflowFile, // before review events shared the PR concurrency group
	"64d422947ee8e3ec474fd2f9b11597cfe5d27aed5c826fdb0b92308bea49d09f": WorkflowFile, // before review events shared the PR concurrency group
	// Emitted sources before complete docstring coverage and explained suppressions.
	"73e9ab35cc5c4807c2bdb791602237e7312bc0b9fe0f1cc8633f07bd09f9f979": Directory + "/verify.mjs",
	"fb31a8195e6d0527fb908ec3a259e0171dba40fd237bf59197f739c6079763fb": Directory + "/no-private-scratch-links.mjs",
	"4df1894780cf41670c59b4b1eace88218168f7dbed8ee0f219156fc8af20c038": WorkflowFile, // the workflow before its concurrency group
	"cfb5618d1eab4e02b7a61ed884f629030266546aa6d583845ef3354eb6f12c3c": WorkflowFile, // the draft skip workflow before its concurrency group
	// The first documentation gate: ubuntu-latest, checkout and setup-node v4.
	"d4e893f5fee713d3a13d88277097a8b85adce9a886151a776fe24ee54bfe49fa": WorkflowFile,
	// The explicit ubuntu-26.04 runner, actions still on v4.
	"c474aa586d9e96f354027fc507543850bc7cf6e31fe927075604856649caff3a": WorkflowFile,
	// Actions on the v7 tags, before SHA pinning and the yamllint document start.
	"97d1fad8184587e73dfa25af2cc4e30cf9fa278abf5868fdc0dc27c7a222c95e": WorkflowFile,
	// The SHA-pinned gate before it ran the figure engine's check and sources commands.
	"938c1926d853a57149b0ede1cc6b9b7ce68eba62f6af30e8d0768458df98a62e": WorkflowFile,
	// The gate that ran on every push to every branch and tag and on every draft pull request
	// (#815).
	"05d50eae0edd1599f23468e570e0ebf0af3d2e7cc65bf126d4f7976b002b2a84": WorkflowFile,
	// The gate whose draft step ran under the runner's default shell, which is pwsh on a Windows
	// runner and cannot read the step's script.
	"0a2adf287a81d548a8ee2f32e28f92ffeba997a4c5189085538d8fdd0bff3d7a": WorkflowFile,
	// The gate before it ran on merge_group, so a merge queue never got its Documentation
	// Governance context (#893).
	"5a8932a0b5535c934f5eb00bf097e7f9cdcfe94053f82941aa2ff7a6bd4f7803": WorkflowFile,
	// The gate in the draft skip shape before it ran on merge_group (#893).
	"51b53cde08a626fc77eae5c4f1134cff81fc7038baeb7b4e673129d6629da0fe": WorkflowFile,
	// The hosted documentation gate on actions/setup-node v7.0.0 before the v7.1.0 update.
	"9b91f7cbcd861ea9844ad498ad727c2fcdce091f74d5a7f2a156ce0b7bbe6332": WorkflowFile,
	// The draft skip rendering of the gate on actions/setup-node v7.0.0 before the v7.1.0 update.
	"3ac7dc11439891197d4d6b1ce608328ef4d756fa909a2c83e767ecdd64cb7db9": WorkflowFile,
	// The markdownlint configuration before its yamllint document start.
	"67aad4771daac4e6db3c2f8b65dfbd93f72c4067c9187ec759014bbc71bbfd0d": Directory + "/markdownlint-cli2.yaml",
	// The first verify.mjs, before its self-test ran the scratch rule through a symlinked
	// ancestor.
	"8273fa87112eb15cc3382ba23ba894c542d2ae8352042eab253e9c8b503704f2": Directory + "/verify.mjs",
	// verify.mjs before it excluded vendored upstream Markdown from the style rules.
	"52cce450d5fd46647d2852919fb279122be22134c81353707a4f214f5f59c9c4": Directory + "/verify.mjs",
	// verify.mjs while the vendored interfig tree sat at the repository root, before it moved
	// under tools/figures.
	"a74e1e4f30edb5edb32d5e54b0d21d0d1d7dcfb1984293275ae6ddb6092c77de": Directory + "/verify.mjs",
	// verify.mjs with fixed 4,096-file and 1 MiB per-file bounds, no .standards.yaml style
	// exclusions, and markdownlint-cli2 run from the repository root, where it discovered
	// repository configuration files.
	"fa82c6380aaf001bab89f25c5dbdceecfa2c2ce59ffc4b3e2ad157693bc1b245": Directory + "/verify.mjs",
	// verify.mjs with one 125-line inventory self-test, before the HISS script scanner held it
	// to the HISS-04 function length.
	"cdf3f38807fb22c4a59c0e082fc3c94232cd4d691fa5a87df6cc49c1e2c7caba": Directory + "/verify.mjs",
	// verify.mjs checking markdownlint-cli2 0.23.3 after the advisory-free lock, before the HISS
	// script scanner held it to the HISS-04 function length.
	"4736fa57692bd9a585e4ecb94b00b1762e8fa53e8222bcd987c96878c31f79e1": Directory + "/verify.mjs",
	// package.json and package-lock.json before js-yaml and micromatch became direct
	// dependencies for the .standards.yaml documentation block.
	"9eec2a40bdaff8ec72019d859c7c4f5a969ddd3b816106eb9629c54de52f71f2": Directory + "/package.json",
	"7b2c98f403f05acb4cb6a9645ae2ef9dac9e824ec83eb6b19281e1fd55dda1c7": Directory + "/package-lock.json",
	// The first scratch-link rule, which compared process.argv[1] by spelling and skipped
	// main() under a symlinked temporary directory.
	"56d7c5a15f5622e6ecf4e6fc2877bb796fd0db4fb73c6f07a41bec637830242c": Directory + "/no-private-scratch-links.mjs",
	// The scratch-link rule with a fixed 4,096-file inventory and a fixed 262,144-event parse
	// bound, before either grew with the bounds a repository declares.
	"fec9b4f1b48f5847c91fb64e52483a51ae3c1cc4b2574af6eedce7210cad0d5f": Directory + "/no-private-scratch-links.mjs",
	// package.json, package-lock.json and verify.mjs on markdownlint-cli2 0.23.2 and js-yaml
	// 5.2.2, whose lock installed smol-toml 1.7.0 (GHSA-7w5x-hrqm-74c2), js-yaml 5.2.2
	// (GHSA-r3ph-w7gj-g6xm) and markdown-it 14.3.0 (GHSA-253c-mchw-3w2r).
	"1ef55cd03a7401bae13927bbca5d85ad601dd2ad4b8b931d79a3317551b83c2a": Directory + "/package.json",
	"abbe0b93eb99ce54d6cadc43ecb131a655d1aaf28009aa3804ad2ba97796b479": Directory + "/package-lock.json",
	// The scratch-link rule that read a srcdoc document by recursion, dropped a failed worker
	// stop with an empty .catch and carried functions over the HISS-04 length, before the HISS
	// script scanner read it.
	"93ee4469a98c4d44c19b74ca75b06391c2f360add39dd19b5120dbb7645520a9": Directory + "/no-private-scratch-links.mjs",
	// package.json and package-lock.json on markdownlint-cli2 0.23.3, js-yaml 5.4.1 and
	// micromark 4.0.2.
	"ae5668d6a66dfd57f83b298d09a82f5143b0894c0214a5db5e079cf54d6b92b3": Directory + "/package.json",
	"3be5e6c9037886cc39192da27e536b9dcefa3860074efed81d3dd9ea4e4a5d72": Directory + "/package-lock.json",
	// verify.mjs once the HISS script scanner read the documentation gate's scripts, before the
	// non-major dependency update.
	"b39f736a108e13579aa25249ef2ccb0fec28981f9fe86027f15793be6b2443e6": Directory + "/verify.mjs",
	// package.json, package-lock.json and verify.mjs that ran the markdownlint-cli2 0.23.3 binary
	// and matched style exclusions with micromatch 4.0.8, whose lock installed braces 3.0.3
	// (GHSA-vfj7-8cjw-p6xm, no fixed release; #736).
	"321e5210fc0ec943b369164932e87622811ebb0c7c49907343a25fd2d28d8ae5": Directory + "/package.json",
	"b1cb57bf987fe1f70a9e80e627fe2d3838bbab6dacc7150a1b66df6460364d2a": Directory + "/package-lock.json",
	"70a908977d34a88a789e3139209f3d501fe2493076f194527332487353ebf9b4": Directory + "/verify.mjs",
	// package.json, package-lock.json and verify.mjs on smol-toml 1.8.0 before the 1.9.0 update and lockfile
	// maintenance refresh (#645, #658).
	"1c9f14af6a030dc78bce47b521711a44d5c37af67dadd5d77358f104f4059cba": Directory + "/package.json",
	"2a11b6947b2513b654772a53c9249e0ed1322e9344666f0a42aaa1f72670d266": Directory + "/package-lock.json",
	"a3080c17ab3bb62974b1347950a1dc3feac795f758abfb416edf22854dcff45f": Directory + "/verify.mjs",
	// verify.mjs with a fixed 120 s budget per lint child, whose timeout named only the node
	// executable, before documentation.lint_timeout_seconds and the suspects report (#784).
	"5dfc7a8138b5020526fa481b315f4888789f831b11f054f4b6cddfd6572d1f16": Directory + "/verify.mjs",
	// package.json, package-lock.json and verify.mjs before the katex override, whose lock
	// installed katex 0.16.47 (GHSA-238p-pmpm-9mq7) through micromark-extension-math (#793).
	"5d769f012c60688714ef40fe3498174559d5e9eec7c527e5b6605a75b2571d24": Directory + "/package.json",
	"d94aec74aec5ae8fedb118122b74aaa3ba347ec7cf413cc3cee975f1e2eacd2a": Directory + "/package-lock.json",
	"b5da2d1072959fe473d2866919ae756f2ab81484175f583475118d490a81ef13": Directory + "/verify.mjs",
	// verify.mjs before it left the read-only context projection, AGENTS.readonly.md, out of the
	// style rules like the other compiled context files (#1135).
	"8e14d51b230823345ff9b480e762219197819c6ad373ffa6782d4cdabb493e26": Directory + "/verify.mjs",
	// package.json and package-lock.json on js-yaml 5.4.2 before the 5.4.3 update (#801).
	"1b8a7623acd0fe28e5a07c7f65c3a224a2157875d35bf8f6473735307dc64e1b": Directory + "/package.json",
	"a2bcd70b321d7a680d7ad7ba4c1448cd916e3bf5816ac06793f88c4598823e1f": Directory + "/package-lock.json",
	// verify.mjs before it read the manifest and every Markdown source through one open descriptor
	// (CodeQL file-system race) and dropped its useless escapes and redundant loop bound.
	"a0c5fb780b9d3961f822e10bf7fcd8b9290e760434018a894ad86634434837c3": Directory + "/verify.mjs",
	// The scratch-link rule before it read each source through one open descriptor (CodeQL
	// file-system race) and dropped its useless escapes.
	"3a106cfded4ad0e3072715dc5c9b454d637bf34d37eeb48d5e68a88662d6a9d0": Directory + "/no-private-scratch-links.mjs",
	// verify.mjs with an unused catch binding in readLintSource (ESLint no-unused-vars), shipped by #1252.
	"91bc63a7141e3962f9134e645fe6d09ef7262c21fb0dac18c98843f7061d82a2": Directory + "/verify.mjs",
	// package.json and package-lock.json on markdownlint 0.41.1, js-yaml 5.4.3, smol-toml 1.9.0 and
	// katex 0.19.0, before the markdown gate lock update (#801).
	"b2f28f69e4ec7599c47ba77576ed425f49612f78d0c2308ac62b67772d151ccb": Directory + "/package.json",
	"dc250eced16decfc99f38e830952d1e8679e2a2e68cd0faa7b893cd7aef8e795": Directory + "/package-lock.json",
	// The workflow (fail-closed and draft-skip) and verify.mjs before pull requests passed the base
	// commit SHA to --changed-since (Order: engine-hiss18-emitted-templates-20261027).
	"5dfc713c093fa90e2c36b042692da07df722535d95248ce4d094dc2ba53328f6": WorkflowFile,
	"a6ae93265f75c6a0d272f7619267dd42f3995517755c034025567e47edbe3ede": WorkflowFile,
	"3d65af5a190f353525bb909b540d2cbc1359da1e356e866afb0d7e85f56abed0": Directory + "/verify.mjs",
	// package.json and package-lock.json on markdownlint 0.42.0 with re2js 2.8.6, before the re2js
	// override for GHSA-gg6h-894w-4m9c (Order: engine-golangci-exceptions-expired-20261029).
	"a0fece446d91cb12a300a64b7662f8943619a81069aaddf15db9e75b6c34c604": Directory + "/package.json",
	"6d2cd064fea008d29c9b5febb88bb09bea28c74e670f4169d224a407f2d9cee8": Directory + "/package-lock.json",
	// The workflow (fail-closed and draft-skip) with a fixed node-version 24, which locked adopters
	// out of their own Node update (Order: engine-praetor-docs-node-pin-20261030).
	"60c9baed8113117c784c5633dbdad08e3b0d2333b2f7f307faf4a09157d1b4f9": WorkflowFile,
	"28bf795e95d50cedca2917344cc768a39dc6a8e389120a0eef115de48fc9b739": WorkflowFile,
	// package-lock.json with the re2js override, before the lockfile maintenance refresh of
	// @types/estree, ansi-regex and argparse (#658).
	"7c3ec9fd4db6bd4c962460a1fbc39bfb9398340d2317393b47d54dfc21b850ea": Directory + "/package-lock.json",
	// package.json and package-lock.json on katex 0.19.0, before the katex 0.19.1 update (#801).
	"3a0e0be3e0e217bd4aef508347d5fbe1ed89e65c3668a6da761af256c24bd107": Directory + "/package.json",
	"ff8d70bc3eda4814a2fd5a90b9e56720068f27a1fcfa082117da7f62d0f2c1b6": Directory + "/package-lock.json",
	// package.json and package-lock.json on markdownlint 0.42.0 and re2js 2.9.1, before
	// the markdownlint 0.42.1, re2js 2.10.0 and parse5 8.1.1 lock update.
	"154815f5ca6f8328f4d73a473ae27717042ea71c0e2faeadb81fe6f4e8aa1624": Directory + "/package.json",
	"d17327f29300200731db5c52e6b25bf776cd4c5ff618851eb40621fd19fb0cf7": Directory + "/package-lock.json",
	// package-lock.json before updates to @types/estree, ansi-regex, commander and vfile-message.
	"b7e28257db0c8e62f2cc201531dd960a8bfbc8ace79c886e429350d7960311df": Directory + "/package-lock.json",
	// verify.mjs before changedPathsSince used git diff -z and kept deleted paths.
	"9c1f237ab6c0103e9c1ec4825f2dcce5270cb11d1deb603672c3c1da40e7b6cc": Directory + "/verify.mjs",
	// Outgoing review-round text; fixture: verify.review-round1.mjs.txt.
	"87f7cc9faa643eef8a86740b5f57f25ca8d9f2d68b7ebc0394bb63c25f3cdef1": Directory + "/verify.mjs",
	// Outgoing review-round text; fixture: verify.review-round2.mjs.txt.
	"e76683cb6512305e74558ed38288570a653e1e093338cb3999428c0633c26971": Directory + "/verify.mjs",
}

var assetNames = [...]string{
	"package.json",
	"package-lock.json",
	"markdownlint-cli2.yaml",
	"verify.mjs",
	"no-private-scratch-links.mjs",
}

//go:embed package.json package-lock.json markdownlint-cli2.yaml verify.mjs no-private-scratch-links.mjs
var assets embed.FS

// FS returns the embedded asset tree. It is read-only; Read is the bounded accessor.
func FS() fs.FS {
	return assets
}

// Names returns the complete deterministic asset inventory.
func Names() []string {
	return slices.Clone(assetNames[:min(len(assetNames), MaxAssets)])
}

// PriorDigests returns a copy of the digests of every earlier text of a managed path.
func PriorDigests() map[string]string {
	return maps.Clone(priorDigests)
}

// Read returns one canonical asset without exposing mutable embedded storage.
func Read(name string) ([]byte, error) {
	return util.ReadEmbeddedAsset(assets, "markdownlint", Names(), name)
}

var (
	numericNodeVersionPattern = regexp.MustCompile(`^v?([0-9]+)(?:\.[0-9]+){0,2}$`)
	aliasNodeVersionPattern   = regexp.MustCompile(`^(?:lts/(?:\*|-[0-9]+|[a-z]+)|node|latest|current)$`)
	versionSegmentPattern     = regexp.MustCompile(`^[0-9]+$`)
)

// NodeVersion represents a numeric Node release or minimum floor (major, minor, patch).
type NodeVersion struct {
	Major int
	Minor int
	Patch int
}

// Compare returns -1 if v < other, 0 if v == other, and 1 if v > other.
func (v NodeVersion) Compare(other NodeVersion) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// String formats the version as major.minor.patch.
func (v NodeVersion) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// ParseNodeVersion parses X, X.Y or X.Y.Z with an optional leading v and outer whitespace.
func ParseNodeVersion(s string) (NodeVersion, error) {
	return parseNumericNodeVersion(strings.TrimPrefix(strings.TrimSpace(s), "v"))
}

// parseNumericNodeVersion requires one to three decimal segments without a tag or whitespace.
func parseNumericNodeVersion(s string) (NodeVersion, error) {
	parts := strings.SplitN(s, ".", 4)
	if len(parts) > 3 {
		return NodeVersion{}, fmt.Errorf("%q is not a valid Node version", s)
	}
	// strings.Split returns at least one part; an empty one fails the numeric check.
	var segments [3]int
	for i := 0; i < len(parts) && i < len(segments); i++ {
		if !versionSegmentPattern.MatchString(parts[i]) {
			return NodeVersion{}, fmt.Errorf("%q segment %q is not numeric", s, parts[i])
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return NodeVersion{}, fmt.Errorf("%q segment %q: %w", s, parts[i], err)
		}
		segments[i] = n
	}
	return NodeVersion{Major: segments[0], Minor: segments[1], Patch: segments[2]}, nil
}

// ParseNodeFloor returns the NodeVersion floor of an engines.node range of the form >=22.12.0.
// Any other form is an error, so a range this reader does not understand fails the check.
func ParseNodeFloor(engine string) (NodeVersion, error) {
	trimmed := strings.TrimSpace(engine)
	if !strings.HasPrefix(trimmed, ">=") {
		return NodeVersion{}, fmt.Errorf("engines.node %q is not a minimum like >=22.12.0", engine)
	}
	v, err := parseNumericNodeVersion(trimmed[2:])
	if err != nil {
		return NodeVersion{}, fmt.Errorf("engines.node %q: %w", engine, err)
	}
	return v, nil
}

// parseNodeFloor returns the major of an engines.node range of the form >=22.12.0. Any other form
// is an error, so a range this reader does not understand fails the check instead of passing it.
func parseNodeFloor(engine string) (int, error) {
	v, err := ParseNodeFloor(engine)
	if err != nil {
		return 0, fmt.Errorf("%s/package.json: %w", Directory, err)
	}
	return v.Major, nil
}

// nodeFloor returns the lowest Node major the gate's locked install declares it runs on.
func nodeFloor() (int, error) {
	data, err := Read("package.json")
	if err != nil {
		return 0, err
	}
	var manifest struct {
		Engines struct {
			Node string `json:"node"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return 0, fmt.Errorf("decode %s/package.json: %w", Directory, err)
	}
	return parseNodeFloor(manifest.Engines.Node)
}

// ReadsNodeVersionFile reports whether workflow, a copy of WorkflowFile, takes its Node release
// from NodeVersionFile. An earlier Praetor text names the release itself.
func ReadsNodeVersionFile(workflow []byte) bool {
	return bytes.Contains(workflow, []byte("node-version-file: "+NodeVersionFile))
}

// CheckNodeVersion returns the release data, the content of NodeVersionFile, names. It mirrors what
// setup-node 7.1.0 and Renovate's nodenv manager read through an allow-list: setup-node takes the
// first line holding a single token and falls back to the runner's Node on a blank file, Renovate
// takes the whole trimmed text as one version, so the two agree only on one token. A numeric
// release below the major of engines.node in package.json fails. An alias (lts/*, lts/iron, node,
// latest, current) resolves later and is not compared.
func CheckNodeVersion(data []byte) (string, error) {
	version := strings.TrimSpace(string(data))
	if version == "" {
		return "", errors.New("the file is blank, and actions/setup-node then falls back to the runner's Node with only a warning")
	}
	if aliasNodeVersionPattern.MatchString(version) {
		return version, nil
	}
	matches := numericNodeVersionPattern.FindStringSubmatch(version)
	if matches == nil {
		return "", fmt.Errorf("%q is not one Node release or alias", version)
	}
	major, err := strconv.Atoi(matches[1])
	if err != nil {
		return "", fmt.Errorf("the Node release %q: %w", version, err)
	}
	floor, err := nodeFloor()
	if err != nil {
		return "", err
	}
	if major < floor {
		return "", fmt.Errorf("the Node release %q is below major %d, the floor of engines.node in %s/package.json", version, floor, Directory)
	}
	return version, nil
}
