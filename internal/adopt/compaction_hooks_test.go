package adopt

import (
	"context"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/classify"
	"github.com/cordanaLLM/praetor/internal/clientjson"
)

// TestReconcileAgentHooks_Positive_RegistersCompactionRows: adoption writes every compaction
// row of the registration table into the client's hook file, and a second run adds nothing.
func TestReconcileAgentHooks_Positive_RegistersCompactionRows(t *testing.T) {
	s := hookSession(t, false)
	if err := reconcileAgentHooks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, client := range []string{"claude", "codex", "gemini"} {
		file, ok := agenthook.NativeHookFile(client)
		if !ok {
			t.Fatalf("%s has no hook file", client)
		}
		raw := mustRead(t, hookPath(s, file.Path))
		for _, row := range agenthook.Registrations(client) {
			if !agenthook.CompactionEvent(string(row.Event)) {
				continue
			}
			requireHandler(t, []byte(raw), row.NativeEvent, row.Matcher, row.Command(), float64(row.Timeout/file.TimeoutUnit))
			rows++
		}
		again, err := planHookTarget(context.Background(), s.repoPath, client, file)
		if err != nil || again.plan.Changed || len(again.plan.Duplicates) != 0 {
			t.Errorf("%s: a second run would change the file: %+v %v", client, again.plan, err)
		}
	}
	if rows != 8 {
		t.Fatalf("%d compaction rows, want 3 for claude, 3 for codex and 2 for gemini", rows)
	}
}

// TestReconcileAgentHooks_RejectsSessionStartGroupOverflow: 256 startup groups in SessionStart
// refuse appending a 257th compact group before writing, while joining an existing 256th
// compact group succeeds and re-adopts.
func TestReconcileAgentHooks_RejectsSessionStartGroupOverflow(t *testing.T) {
	full := `{"hooks": {"SessionStart": [` +
		strings.TrimSuffix(strings.Repeat(`{"matcher": "startup", "hooks": []},`, clientjson.MaxHookGroups), ",") + `]}}`
	refused := hookSession(t, false)
	mustWrite(t, hookPath(refused, claudeHookFile), full)
	err := reconcileAgentHooks(t.Context(), refused)
	if err == nil || !strings.Contains(err.Error(), "hooks.SessionStart exceeds 256 matcher groups") {
		t.Fatalf("err = %v, want SessionStart group overflow refusal", err)
	}
	if got := mustRead(t, hookPath(refused, claudeHookFile)); got != full {
		t.Fatalf("overflow rewrote %s", claudeHookFile)
	}

	joinable := `{"hooks": {"SessionStart": [` +
		strings.Repeat(`{"matcher": "startup", "hooks": []},`, clientjson.MaxHookGroups-1) +
		`{"matcher": "compact", "hooks": [{"type": "command", "command": "audit.sh"}]}]}}`
	joined := hookSession(t, false)
	mustWrite(t, hookPath(joined, claudeHookFile), joinable)
	if err := reconcileAgentHooks(t.Context(), joined); err != nil {
		t.Fatalf("join existing 256th compact group: %v", err)
	}
	rerun := &adoptSession{repoPath: joined.repoPath, opts: joined.opts,
		report: newAdoptionReport(joined.repoPath, joined.opts, classify.Result{Archetype: "app-service"})}
	if err := reconcileAgentHooks(t.Context(), rerun); err != nil {
		t.Fatalf("rerun over 256 groups: %v", err)
	}
}
