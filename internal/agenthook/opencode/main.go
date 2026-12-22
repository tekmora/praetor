// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

// Command opencode renders the standalone OpenCode V1 forge plugin on stdout.
package main

import (
	"fmt"
	"os"

	"github.com/cordanaLLM/praetor/internal/agenthook"
)

// main emits only a plugin backed by a registered pre-tool evaluator.
func main() {
	source, err := plugin()
	if err == nil {
		_, err = os.Stdout.WriteString(source)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// plugin takes the matcher, native event and timeout from the same row as adoption.
func plugin() (string, error) {
	row, err := agenthook.ParseArguments("opencode", string(agenthook.EventPreTool))
	if err != nil {
		return "", fmt.Errorf("resolve OpenCode forge hook: %w", err)
	}
	return fmt.Sprintf(template, row.Matcher, row.NativeEvent, row.Client, row.Event, row.Timeout.Milliseconds()), nil
}

// OpenCode V1 https://opencode.ai/docs/build/plugins/migrate-v1/
// Bun subprocess timeout and streams https://bun.sh/docs/runtime/child-process
const template = `// SPDX-License-Identifier: EUPL-1.2
const writes = new RegExp(%q);
export const PraetorForge = async ({ directory }) => ({
  %q: async ({ tool }, { args }) => {
    if (!writes.test(tool)) return;
    const child = Bun.spawn({
      cmd: ["praetorctl", "hook", %q, %q],
      cwd: directory,
      timeout: %d,
      stdin: new Response(JSON.stringify({ tool_name: tool, tool_input: args, cwd: directory })),
      stdout: "ignore",
      stderr: "pipe",
    });
    const [exit, reason] = await Promise.all([child.exited, child.stderr.text()]);
    if (exit !== 0) throw new Error(reason.trim() || "Praetor forge hook failed (" + exit + ")");
  },
});
`
