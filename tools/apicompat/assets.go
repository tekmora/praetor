// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package apicompat exposes the locked Go API compatibility gate the api:public-contract facet
// emits. The managed asset family registry (internal/managedasset) declares it as the API
// compatibility family; adoption, audit and the devcontainer bootstrap read it through it.
//
// The gate is one Go program, gate/main.go. Its build constraint (BuildTag) keeps it out of
// every ./... pattern, so an adopting module neither builds, tests, lints nor publishes the
// program as API, while "go run tools/apicompat/gate/main.go", which names the file, still
// builds it. A second file, gate/placeholder.go, holds the opposite constraint and a main that
// says how to run the gate, so the directory is a buildable package without the tag: a hook that
// vets or lints it by directory finds Go files instead of failing on a package whose files the
// constraint excludes (#842). The cost is that a ./... pattern now reaches the placeholder
// (a package main with no tests and no exported API), where it used to reach nothing there. Praetor lints and vets the program with the tag (Makefile lint,
// .golangci.yml) and tests it by building the embedded bytes (gate_test.go). Both files are
// kept clean under gofmt, gofumpt and go vet (scripts/test_emitted_hook_lint.py).
package apicompat

import (
	"embed"
	"io/fs"
	"maps"
	"slices"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// Directory is the repository-relative home of the gate.
	Directory = "tools/apicompat"
	// SourceFile is the Go file carrying the go:embed directive over the assets.
	SourceFile = Directory + "/assets.go"
	// GateFile is the gate program, relative to Directory.
	GateFile = "gate/main.go"
	// PlaceholderFile is the Go file that stands in for GateFile in a build without BuildTag.
	PlaceholderFile = "gate/placeholder.go"
	// BuildTag is the build constraint that keeps GateFile out of ./... patterns; PlaceholderFile
	// holds its negation.
	BuildTag = "apicompatgate"
	// WorkflowFile is the repository-relative hosted API compatibility gate.
	WorkflowFile = ".github/workflows/praetor-api.yml"
	// StatusContext is the exact required check emitted by WorkflowFile.
	StatusContext = "Go API Compatibility"
	// MaxAssets bounds all asset iteration.
	MaxAssets = 2
)

// Workflow is the hosted gate adoption writes to WorkflowFile, rendered for a repository whose
// default branch is main; adoption and audit render it for the repository's own default branch
// (managedasset.Family.ForBranch), which names the one branch a push runs it on. Its trigger and
// draft handling are the hosted gate shape (ghworkflow.HostedGateOn, HostedGateDraftStep,
// HostedGateStepIf in internal/ghworkflow/hostedgate.go), so a push to another branch or a tag
// starts no API comparison (#815). Its one job, named StatusContext, has no condition, so it
// reports on every pull request and the branch ruleset adoption renders from the workflows
// requires it. On a draft the job fails by design without comparing anything, saying the gate
// runs when the pull request is marked ready; the ready_for_review run then reports the context
// on the same head commit.
//
// A pull request compares its base commit with the merge commit the checkout action checks
// out, and a merge group the group's base commit with the group's head. A push names no base:
// it compares HEAD with the newest root release tag, and passes saying so while there is none.
// Any other event without a base fails by name, so no run compares against an empty one by
// accident. fetch-depth 0 fetches every commit and tag that comparison may name. setup-go
// pins stable so the gate runs on every runner without relying on a pre-installed toolchain
// or assuming a root go.mod exists. Because setup-go exports GOTOOLCHAIN=local unconditionally,
// the compare step sets GOTOOLCHAIN: auto in its environment so a module go or toolchain
// directive selects the toolchain (#1037). It also sets TMPDIR to the runner temp directory
// so Go 1.27.4's local -L check does not treat the job's own go-build archives as linker
// inputs when a module cgo passes -L with the system temp directory (#1907). This fixes root
// modules and patch-level nested modules requiring a newer toolchain; a nested module whose go
// language version is newer than the checker toolchain is not covered
// (docs/guides/api-compatibility.md).
// The job keeps module and build caches of its own, keyed by its job name, instead of
// setup-go's shared one (internal/forge/go_cache_checks.go).
// The literal timeout keeps Workflow an untyped string constant. TestWorkflowRunsTheGate
// checks it against baseJobMinutes. RenderWorkflow adds InstallTimeoutMinutes for packages.
// The job-timeout audit takes the slowest job duration d in minutes across the latest three
// successful workflow runs. The timeout must be at least 1.25 × d and at most max(30, 4 × d).
//
// Audit locks an adopter's copy to these bytes, so the text holds to the policies an adopter
// may enforce without being able to edit it: every action is pinned by full commit SHA with its
// release as a trailing comment, which Renovate's github-actions manager keeps current here and
// in the repository's own copy (renovate.json); and the text passes yamllint --strict under its
// default rules, with a line-length exemption for the lines a 40-hex SHA or a cache key carries
// past 80 columns.
const Workflow = `---
name: Praetor API Compatibility

` + ghworkflow.HostedGateOn + ghworkflow.HostedGateConcurrency + `
permissions:
  contents: read

jobs:
  api-compatibility:
    name: Go API Compatibility
    runs-on: ubuntu-26.04
    timeout-minutes: 30
    steps:
` + ghworkflow.HostedGateDraftStep + `      - name: Checkout source` + ghworkflow.HostedGateStepIf + `
        # yamllint disable-line rule:line-length
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: Setup Go` + ghworkflow.HostedGateStepIf + `
        # yamllint disable-line rule:line-length
        uses: actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e  # v7.0.0
        with:
          go-version: stable
          cache: false
      # yamllint disable rule:line-length
      - name: Restore Go module cache` + ghworkflow.HostedGateStepIf + `
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9  # v6.1.0
        with:
          path: ~/go/pkg/mod
          key: gomod-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('**/go.sum') }}
          restore-keys: |
            gomod-${{ runner.os }}-${{ runner.arch }}-
      - name: Restore Go build cache` + ghworkflow.HostedGateStepIf + `
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9  # v6.1.0
        with:
          path: ~/.cache/go-build
          key: gobuild-${{ runner.os }}-${{ runner.arch }}-api-compatibility-${{ hashFiles('**/go.sum') }}-${{ github.sha }}
          restore-keys: |
            gobuild-${{ runner.os }}-${{ runner.arch }}-api-compatibility-${{ hashFiles('**/go.sum') }}-
            gobuild-${{ runner.os }}-${{ runner.arch }}-api-compatibility-
      # yamllint enable rule:line-length
      - name: Compare the API of every Go module` + ghworkflow.HostedGateStepIf + `
        shell: bash
        env:
          BASE: ${{ github.event.pull_request.base.sha }}
          MERGE_GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GOTOOLCHAIN: auto
          TMPDIR: ${{ runner.temp }}
        run: |
          base="${BASE:-$MERGE_GROUP_BASE}"
          if [ -z "$base" ] && [ "$GITHUB_EVENT_NAME" != push ]; then
            echo "::error::The $GITHUB_EVENT_NAME event names no base" \
              "revision; the API was not compared."
            exit 1
          fi
          go run tools/apicompat/gate/main.go -base="$base"
`

// priorDigests maps the SHA-256 of every text an earlier Praetor shipped at one of the family's
// managed paths, taken with LF line endings, to that path: the family's Prior
// (internal/managedasset). Adoption refreshes a file holding exactly one of these texts without
// --force. testdata/prior holds each text (the gate program's start with api-gate-main, the
// placeholder's with api-gate-placeholder), and TestPriorDigests recomputes every digest from it.
// internal/managedasset/testdata/shipped/api-compatibility.sha256 records every text ever
// shipped, and TestShippedTextLedger fails until each outgoing text is listed here.
var priorDigests = map[string]string{
	// Before the canonical holder spelling (#2356).
	"de3123417e28ccaa6a30f652a21b5e5bd8a5555ce4142d00ceff85940060f41d": Directory + "/" + GateFile,
	"f3b6f29ad7b51bd08c4016c917404fc1f99500d63eb9f2e0211cd5a7089650cd": Directory + "/" + PlaceholderFile,
	// The 25-minute gate before the run deadline took precedence over module exceptions.
	"2b5315551609e6e9c8ab5766f3ea569d82d4c1f7c60f78d96a76d8e1d91f5dc0": Directory + "/" + GateFile,
	// The gate with a 55-minute deadline for the former 60-minute job.
	"6a3656c422cf9f6500a0671fe15c27253219e4fcc9d4a8d3678dbf476b1037ae": Directory + "/" + GateFile,
	"b1b8cda8e5e0f06c5f8d58e4df59fa7c567b599382da19854228466696b157a6": WorkflowFile, // before review events shared the PR concurrency group
	"0b93b127b9d26320e4e8566881fed76f6eeaf66724d42cb4c215d3a21b5ee59f": WorkflowFile, // before review events shared the PR concurrency group
	// Emitted sources before complete docstring coverage and explained suppressions.
	"15b167386b61a6d0a993ce661d49c3a4ce02d4cf2e244fdc0382420d05b2a8f5": Directory + "/" + GateFile,
	"c52e0e4e59a015a7907ed8042e1cca1d83c15d44c6c1fb6e78c06ec7893ec7cb": Directory + "/" + PlaceholderFile,
	"f68c08bc7e6001290ade191d6838d17c6458669a3511492692e971b67333ad83": WorkflowFile, // the workflow before its concurrency group
	"12d6d77464b18617aa0e1001a05c7850b76641c5205447e70f1b0e72ff630ebb": WorkflowFile, // the draft skip workflow before its concurrency group
	// The gate before it accepted identical type aliases across packages (engine-apicompat-alias-identical).
	"45566ecd8cbec806eea0ab14d60f01cf95d134b170ea09a6a52b8aa73d7e14ca": Directory + "/" + GateFile,
	// The gate before it collected aliases across tracked modules (#1411).
	"fe26bf523fce6ef124244e389bef93dd89395f3f52c00fbcd1c6fd6b6f42feee": Directory + "/" + GateFile,
	// The gate whose root-module alias scan also read nested modules' aliases (#1421).
	"93c21827f1d47ae68d719e51312f4ecf5e8a53a418da4d8770a1f60dea6cdc2b": Directory + "/" + GateFile,
	// The gate before two of its functions were split under the HISS-04 caps (#794).
	"d801cdffdbcc4c378ffcb87870d3c3b49a8428e59767325804311fa9d5d75f7f": Directory + "/" + GateFile,
	// The gate that passed every pre-v1 incompatible change under policy auto as a warning, marked or
	// not (#1317).
	"fd668d77af454da56c6299dfcc1e4f5f49f8d007465489af0ead0067e96fc07d": Directory + "/" + GateFile,
	// The first gate, which ran on every push to every branch and tag and on every draft pull
	// request (#815).
	"a123aa00616a9ee913dda943e288a64f8f3e3518b7777a4f8ed866c10c47f37e": WorkflowFile,
	// The gate before it was gofumpt-formatted and before its header comment said that pushes run
	// on the default branch only and a draft fails without running it (#842, #824).
	"0f1a48dcdccd12c57c7c8cc80dfd7718339272b66c546bf6f80a19336bb74554": Directory + "/" + GateFile,
	// The gate before it excused a module that cannot be built on an api-compatibility exception
	// of the manifest (#849).
	"c785a3669ba9e88b2f6306ff0733f109fef2fad27c426759eb63936fd82c666b": Directory + "/" + GateFile,
	// The gate whose draft step ran under the runner's default shell, which is pwsh on a Windows
	// runner and cannot read the step's script.
	"e4306dbb7b164e9ca3040668b4a2b63b9092b8f35645b348252fb6d55f062f29": WorkflowFile,
	// The gate that installed the checker as module@version, whose x/tools cannot read Go 1.27.2
	// export data (#1049).
	"10c868a450275a43abc625176bd27cdf5e148f509f8704019940ca01076ee5f8": Directory + "/" + GateFile,
	// The gate before it ran on merge_group, so a merge queue never got its Go API Compatibility
	// context (#893).
	"d64b71821e056174c3127244483c916a3baa646b6f37f419eac44102c8c30dbd": WorkflowFile,
	// The gate in the draft skip shape before it ran on merge_group (#893).
	"2c9bafc92efe6d114d15881f3659020624a2e37920aab9628196a06d30b9816e": WorkflowFile,
	// The gate before the compare step set GOTOOLCHAIN: auto to override setup-go's
	// GOTOOLCHAIN=local (#1037).
	"f7e57ed83e70886bb6a37906d040d4e6352c71d79e3da67215d0243f6ad02a4c": WorkflowFile,
	// The draft skip rendering of the gate before the compare step set GOTOOLCHAIN: auto.
	"63c91ef6890b046db5a87ad1ec222e4db8a680f4350350b60e5db2934f74f35a": WorkflowFile,
	// The gate whose checker build module required golang.org/x/tools v0.51.0 (#1197).
	"0be401a70257a7ed289899f211b9f8e6a3b6bf9eede7a56fd02631e9e7638d88": Directory + "/" + GateFile,
	// The gate before it retried module downloads before comparing API (engine-praetor-api-modfetch-retry-20261022).
	"b6585e9dad8f57a95c6f2dafa468c70ef531bd42137eba822bd8a5ac3afe00a9": Directory + "/" + GateFile,
	// The gate before it bounded download retries by the job deadline and skipped test-only requirements.
	"a7f11ff7dcf942b9f512e40e66461a49c71f85849dc193eb5b8a293ac8e774cd": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round1.go.txt.
	"869763a8882cc4f0b42ca124e65f437c1fa053216c34d55ae0a782eb80bf6674": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round2-part1.go.txt.
	"e47317524a826cc53a10d79d5585593257550d81a49720deaa8cef15cba9751b": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round3.go.txt.
	"74db35a4f67178bb615b0e676cea658c528889e28f5538d9219734f5d8ff66ed": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round4.go.txt.
	"6c71ce27ceac0d9f6fb438574490ef74a5b31c4bcc35dc48c269d78748e4ffcc": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round5.go.txt.
	"9127c94ae1aa6b1aeee2f1b42ae0408e68e471adf927ab6aa43282a41f17283f": Directory + "/" + GateFile,
	// Outgoing review-round text; fixture: api-gate-main-review-round6.go.txt.
	"a57af7537bc9c1e3b6b6be6be839c991b26562c1daafbaedbad334d9f88d3507": Directory + "/" + GateFile,
	// The workflow before the compare step set TMPDIR to the runner temp directory (#1907).
	"2e42c9c296492a39b5657e364b9bffc589731aaa96f676d3c320d1650896c3d9": WorkflowFile,
	// The draft skip rendering before the compare step set TMPDIR to the runner temp (#1907).
	"7adb370198f73023178d900ad25735b5959691f7260b89224e55a2c3e0b399a9": WorkflowFile,
	// The standard and draft skip workflows with a 60-minute job timeout.
	"eac9e468a3d39856bd1150977195458b9c5578662a9c7ae3b43c5ee1e56763c7": WorkflowFile,
	"deb24884572be4e7607813569a8ca971aaa6919e1980f278b39e5b4d4a07868f": WorkflowFile,
	// The standard and draft skip workflows that read the base of a pull request only, so that a
	// merge queue run compared against the newest release tag.
	"9296452b929449882bab8d6abc81ecff863e48194e0c1670f654e939bb007c02": WorkflowFile,
	"e42687b0e9eecbdd50b6443c67ec8529227d2d4414c1f87ac519182952eada46": WorkflowFile,
}

var assetNames = [...]string{GateFile, PlaceholderFile}

//go:embed gate/main.go gate/placeholder.go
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
	return util.ReadEmbeddedAsset(assets, "apicompat", Names(), name)
}
