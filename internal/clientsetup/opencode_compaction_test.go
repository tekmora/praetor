package clientsetup

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestOpenCodePluginRunsTheCompactionHandlers runs the rendered plugin under Node with
// stand-ins: the handlers call the engine as documented, the tasks stay in every request
// until the next compaction, and a failing engine never fails a compaction call.
func TestOpenCodePluginRunsTheCompactionHandlers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not on PATH; the rendered plugin cannot run on this leg")
	}
	plugin, err := RenderOpenCodeClockPlugin("praetorctl")
	if err != nil {
		t.Fatal(err)
	}
	harness, err := os.ReadFile(filepath.Join("testdata", "opencode-plugin-harness.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range map[string][]byte{"plugin.mjs": plugin, "harness.mjs": harness} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	output, err := util.RunCommand(ctx, dir, node, "harness.mjs")
	if err != nil || !strings.Contains(output, "plugin harness ok") {
		t.Fatalf("%v\n%s", err, output)
	}
}
