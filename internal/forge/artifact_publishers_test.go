// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// publishersOf measures a repository with one workflow, ci.yml, whose text is given, and further empty files.
func publishersOf(t *testing.T, workflow string, files ...string) ([]string, error) {
	t.Helper()
	root := t.TempDir()
	if workflow != "" {
		writeForgeTestFile(t, root, ".github/workflows/ci.yml", workflow)
	}
	for _, rel := range files {
		writeForgeTestFile(t, root, rel, "")
	}
	return MeasureArtifactPublishers(t.Context(), root)
}

// oneJob is a workflow with one job: head stands at the top level, and job are the lines of the job behind its runner.
func oneJob(head, job string) string {
	return "on: push\n" + head + "jobs:\n  check:\n    runs-on: self-hosted\n" + job
}

// calledWith is a job that calls a workflow of another repository with these secrets, and buildWith the steps of an image build with these outputs.
func calledWith(secrets string) string {
	return "on: push\n" + readOnly + "jobs:\n  check:\n    uses: acme/a/.github/workflows/b.yml@v1\n    secrets: " + secrets + "\n"
}

func buildWith(outputs string) string {
	return "    steps:\n      - uses: docker/build-push-action@v7\n        with:\n          push: false\n          outputs: " + outputs + "\n"
}

const (
	readOnly = "permissions:\n  contents: read\n"
	runMake  = "    steps:\n      - run: make check\n"
)

// Positive: workflows that have nothing to publish with, a job without a permissions key among them as long as nothing is given its token.
func TestMeasureArtifactPublishers_NothingToPublishWith(t *testing.T) {
	for name, workflow := range map[string]string{
		"no workflow":                     "",
		"read-only":                       oneJob(readOnly, runMake),
		"read-all":                        oneJob("permissions: read-all\n", runMake),
		"no scope":                        oneJob("permissions: {}\n", "    steps:\n      - uses: acme/scan@v1\n"),
		"harmless writes":                 oneJob(readOnly, "    permissions:\n      issues: write\n      security-events: write\n"+runMake),
		"limited token":                   oneJob(readOnly, "    steps:\n      - run: gh api /rate_limit\n        env:\n          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"),
		"no key, scripts":                 oneJob("", "    if: ${{ github.event_name != 'x' }}\n    steps:\n      - uses: actions/checkout@v7\n        with: {persist-credentials: false}\n      - run: echo \"${{ github.ref }}\"\n"),
		"prose on secrets":                oneJob(readOnly, "    steps:\n      - name: Scan for secrets\n        run: echo 'no secrets.X here' ${{ 'secrets.Y' }}\n"),
		"a build only":                    oneJob(readOnly, "    steps:\n      - uses: docker/build-push-action@v7\n        with:\n          push: false\n"),
		"never runs, bare":                oneJob(readOnly, "    if: |\n      false\n    permissions: write-all\n"+runMake),
		"never runs":                      oneJob(readOnly, "    if: false\n    permissions: write-all\n    steps:\n      - run: docker push x\n"),
		"a skipped step with a secret":    oneJob(readOnly, runMake+"      - if: false\n        run: x ${{ secrets.NPM }}\n"),
		"a skipped safe action":           oneJob("", runMake+"      - if: ${{ false }}\n        uses: actions/setup-go@v6\n"),
		"a skipped checkout":              oneJob("", runMake+"      - if: |\n          false\n        uses: actions/checkout@v7\n"),
		"the token by its index":          oneJob(readOnly, "    steps:\n      - run: x ${{ secrets['GITHUB_TOKEN'] }} ${{ secrets[ 'github_token' ] }}\n"),
		"secrets a caller may pass":       "on:\n  workflow_call:\n    secrets:\n      NPM: {required: false}\n" + strings.TrimPrefix(oneJob(readOnly, runMake), "on: push\n"),
		"a called workflow":               calledWith("{}"),
		"a called workflow, an empty key": calledWith(""),
		"a build into a folder":           oneJob(readOnly, buildWith("type=local,dest=/tmp/build")),
		"a build into files":              oneJob(readOnly, buildWith("|\n            type=tar,dest=a.tar\n\n            type=local,mode=delete,platform-split=false,dest=out")),
		"printed":                         oneJob(readOnly, "    steps:\n      - run: echo docker push x\n"),
	} {
		if reasons, err := publishersOf(t, workflow); err != nil || len(reasons) != 0 {
			t.Errorf("%s: %q, %v", name, reasons, err)
		}
	}
}

// Negative: each right, secret, step and name that could publish, and each form the reader cannot decide.
func TestMeasureArtifactPublishers_CouldPublish(t *testing.T) {
	step := func(lines string) string { return oneJob(readOnly, "    steps:\n      - "+lines+"\n") }
	for want, workflow := range map[string]string{
		"permissions contents: write":             oneJob("permissions:\n  contents: write\n", runMake),
		"permissions packages: write":             oneJob(readOnly, "    permissions: {packages: write}\n"+runMake),
		"permissions id-token: write":             oneJob("", "    permissions: &p\n      id-token: write\n"+runMake),
		"permissions new-scope: write":            oneJob("permissions: {new-scope: write}\n", runMake),
		"permissions contents: ${{ vars.LEVEL }}": oneJob("permissions: {contents: \"${{ vars.LEVEL }}\"}\n", runMake),
		"the action acme/scan gets it":            oneJob("", "    steps:\n      - uses: acme/scan@v1\n"),
		"the workflow acme/a/.github":             "on: push\njobs:\n  check:\n    uses: acme/a/.github/workflows/b.yml@v1\n",
		"permissions write-all":                   oneJob("permissions: write-all\n", runMake),
		"job check: permissions write-all":        oneJob(readOnly, "    permissions: write-all\n"+runMake),
		"permissions ${{ fromJSON(vars.P) }}":     oneJob("permissions: ${{ fromJSON(vars.P) }}\n", runMake),
		"permissions contents: write-it":          oneJob("x-level: &read write-it\npermissions: {contents: *read}\n", runMake),
		"permissions packages: write-too":         oneJob("x-scope: &issues packages\npermissions:\n  *issues : write-too\n", runMake),
		"actions/checkout keeps it":               oneJob("", "    steps:\n      - uses: actions/checkout@v7\n      - run: git push origin v1\n"),
		"keeps it for the scripts behind it":      oneJob("", "    steps:\n      - uses: Actions/Checkout@v7\n        with: {persist-credentials: \"false\"}\n"+"      - run: x\n"),
		"ci.yml, job late: a secret":              "on: push\n" + readOnly + "x-name: &j late\njobs:\n  *j :\n    runs-on: x\n    steps:\n      - run: x ${{ secrets.NPM }}\n",
		"check: permissions contents: write-late": oneJob(readOnly, "    if: |\n      ${{ false }}\n    permissions: {contents: write-late}\n"+runMake),
		// Another spelling of false stays a publisher: NeverRuns takes the literal alone.
		"check: permissions contents: write-other":      oneJob(readOnly, "    if: False\n    permissions: {contents: write-other}\n"+runMake),
		"check: permissions contents: write-blank":      oneJob(readOnly, "    if: \"${{ false }} \"\n    permissions: {contents: write-blank}\n"+runMake),
		"an expression reads it":                        oneJob("env:\n  T: ${{ github.token }}\n", runMake),
		"limits its token, and an expression":           oneJob("", "    steps:\n      - run: x ${{ toJSON(github) }}\n"),
		"a secret other than GITHUB_TOKEN":              step("run: make\n        env: {T: \"${{ secrets.NPM }}\"}"),
		"check: a secret other":                         "on: push\n" + readOnly + "jobs:\n  check:\n    uses: ./.github/workflows/b.yml\n    secrets: inherit\n",
		"job check: a secret other than GITHUB":         "on: push\n" + readOnly + "jobs:\n  check:\n    uses: acme/a/.github/workflows/b.yml@v1\n    secrets:\n      T: ${{ secrets.NPM }}\n",
		"check: a secret other than GITHUB_":            oneJob(readOnly, runMake+"      - if: False\n        run: x ${{ secrets.NPM }}\n"),
		": a secret other than GITHUB_TOKEN":            oneJob(readOnly, "    steps:\n      - if: false\n        run: &x make ${{ secrets.NPM }}\n      - run: *x\n"),
		"limits its token, and the action acme/skipped": oneJob("", runMake+"      - if: false\n        uses: acme/skipped@v1\n"),
		"job check: a secret other than GIT":            oneJob(readOnly, runMake+"      - if: false\n        uses: acme/scan@v1\n        with: {key: \"${{ secrets.NPM }}\"}\n"),
		"job check: a secret other than G":              step("run: make ${{ secrets['GITHUB_TOKEN_2'] }}"),
		"job check: a secret other":                     step("run: make ${{ secrets[format('GITHUB_{0}', 'TOKEN')] }}"),
		"ci.yml, job check: a secret":                   step("run: make ${{ secrets['X'] }}"),
		"job check: a secret other than":                step("run: make ${{ unclosed"),
		"a step publishes a release":                    step("run: gh release create v1"),
		"the action docker/login-action":                step("uses: docker/login-action@v4"),
		"the action docker/build-push-action":           step("uses: docker/build-push-action@v7\n        with:\n          push: true"),
		"a step runs docker push":                       step("run: docker --config /x push registry.test/a"),
		"a step runs docker build --push":               step("run: docker buildx build --push ."),
		"a step runs npm publish":                       step("run: cd x && npm publish"),
		"starts on a release":                           strings.Replace(oneJob(readOnly, runMake), "on: push", "on: {release: {types: [published]}}", 1),
		"ci.yml is called a release":                    "name: Publish it\n" + oneJob(readOnly, runMake),
		"job check: its name is that of":                oneJob(readOnly, "    name: release build\n"+runMake),
		"job pre-release: its name is that of":          strings.Replace(oneJob(readOnly, runMake), "  check:", "  pre-release:", 1),
	} {
		reasons, err := publishersOf(t, workflow)
		if err != nil || !strings.Contains(strings.Join(reasons, "\n"), want) {
			t.Errorf("%s: %q, %v", want, reasons, err)
		}
	}
}

// Negative: whatever a job gives a called workflow counts, the token under another name and a text written out among it, and so does each output of
// an image build that is not known to write files alone.
func TestMeasureArtifactPublishers_HandedOutAndBuilt(t *testing.T) {
	for _, secrets := range []string{"inherit", "{T: \"${{ secrets.GITHUB_TOKEN }}\"}", "{T: written-out}", "{T: }", "\"${{ fromJSON('{}') }}\""} {
		reasons, err := publishersOf(t, calledWith(secrets))
		if err != nil || len(reasons) != 1 || !strings.Contains(reasons[0], "given to a called workflow") {
			t.Errorf("secrets: %s: %q, %v", secrets, reasons, err)
		}
	}
	for _, outputs := range []string{"type=registry", "type=image,push=true", "type=local,dest=a,type=registry", "type=local,TYPE=registry,dest=a", "out",
		"type=local,dest=${{ github.ref }}", "'\"type=registry\"'", "type=local,name=x", "|\n            type=local,dest=a\n            type=registry,name=x"} {
		reasons, err := publishersOf(t, oneJob(readOnly, buildWith(outputs)))
		if err != nil || len(reasons) != 1 || !strings.Contains(reasons[0], "docker/build-push-action publishes") {
			t.Errorf("outputs: %s: %q, %v", outputs, reasons, err)
		}
	}
}

// Boundary: a release configuration or another CI system is a reason of its own. A document that is no workflow, and a nil context, are errors.
func TestMeasureArtifactPublishers_FilesAndErrors(t *testing.T) {
	for _, rel := range []string{".goreleaser.yaml", ".gitlab-ci.yml", ".forgejo/workflows/ci.yml", ".tekton/run.yaml", "codemagic.yaml",
		".teamcity/settings.kts", "buildspec.yml"} {
		if reasons, err := publishersOf(t, "", rel); err != nil || len(reasons) != 1 || !strings.HasPrefix(rel, strings.Fields(reasons[0])[0]) {
			t.Errorf("%s: %q, %v", rel, reasons, err)
		}
	}
	if _, err := publishersOf(t, "jobs: [unclosed\n"); err == nil || !strings.Contains(err.Error(), "ci.yml") {
		t.Errorf("a broken document: %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := MeasureArtifactPublishers(ended, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("a context that has ended: %v", err)
	}
	//nolint:staticcheck // SA1012: a nil context is the refused input under test.
	if _, err := MeasureArtifactPublishers(nil, t.TempDir()); err == nil {
		t.Error("a nil context passed")
	}
}

// Every CI workflow that adoption writes has nothing to publish with: otherwise a repository without artifacts would fail the gate for the
// engine's own file (Bun did, for the setup action that got a token without a limit).
func TestMeasureArtifactPublishers_RenderedTemplates(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "templates", "testdata", "rendered", "*", "*.yml", "*.yml"))
	if err != nil || len(files) < 15 {
		t.Fatalf("%d rendered workflows, %v", len(files), err)
	}
	for _, file := range files {
		text, err := os.ReadFile(file) // #nosec G304 -- a fixture of this repository
		if err != nil {
			t.Fatal(err)
		}
		if reasons, err := publishersOf(t, string(text)); err != nil || len(reasons) != 0 {
			t.Errorf("%s: %q, %v", file, reasons, err)
		}
	}
}
