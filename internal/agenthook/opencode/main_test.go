// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os/exec"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestOpenCodeForgePlugin runs the emitted V1 callback with an in-memory Bun subprocess double.
func TestOpenCodeForgePlugin(t *testing.T) {
	source, err := plugin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("Node.js unavailable for OpenCode callback replay")
	}
	const replay = `
import assert from "node:assert/strict";
const hook = (await PraetorForge({ directory: "/project" }))["tool.execute.before"];
let calls = 0;
globalThis.Bun = { spawn(options) {
  calls++;
  assert.deepEqual(options.cmd, ["praetorctl", "hook", "opencode", "pre-tool"]);
  assert.equal(options.cwd, "/project");
  assert.equal(options.timeout, 15000);
  const stderr = { text: async () => {
    const payload = await options.stdin.json();
    assert.equal(payload.tool_name, "forgejo_issue_write");
    assert.deepEqual(payload.tool_input.labels, ["hold"]);
    return "use the freeze ledger";
  }};
  return { exited: Promise.resolve(calls === 1 ? 2 : 0), stderr };
}};
const invoke = tool => hook({ tool }, { args: { labels: ["hold"] } });
await invoke("forgejo_get_label");
await invoke("bash");
assert.equal(calls, 0);
await assert.rejects(invoke("forgejo_issue_write"), /use the freeze ledger/);
await invoke("forgejo_issue_write");
assert.equal(calls, 2);
`
	if _, err := util.RunCommand(testsupport.DeadlineContext(t), "", "node", "--input-type=module", "--eval", source+replay); err != nil {
		t.Fatal(err)
	}
}
