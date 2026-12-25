package clientsetup

import (
	"context"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agenthook"
)

// compactionParts maps the parts of a compaction capability to the registration events that
// serve them.
func compactionEvents(client Client) map[agenthook.Event]bool {
	name := strings.TrimSuffix(string(client), "-v1")
	events := map[agenthook.Event]bool{}
	for _, row := range agenthook.Registrations(name) {
		if agenthook.CompactionEvent(string(row.Event)) {
			events[row.Event] = true
		}
	}
	return events
}

// checkCompaction: a client with an unenforced part states why, and its report agrees with
// the registration table.
func checkCompaction(t *testing.T, client Client, got CompactionCapability) {
	t.Helper()
	parts := []string{got.Checkpoint, got.Instructions, got.Restore, got.SummaryBudget, got.StartFill}
	unenforced := 0
	for _, part := range parts {
		if part == compactionUnenforced {
			unenforced++
		} else if part != compactionDefined {
			t.Errorf("%s: part %q", client, part)
		}
	}
	if unenforced > 0 && got.Reason == "" {
		t.Errorf("%s: %d unenforced parts without a reason", client, unenforced)
	}
	checkCompactionRows(t, client, got)
}

func checkCompactionRows(t *testing.T, client Client, got CompactionCapability) {
	t.Helper()
	events := compactionEvents(client)
	before := events[agenthook.EventPreCompact]
	if (got.State == compactionDefined) != before || (got.Checkpoint == compactionDefined) != before {
		t.Errorf("%s: state %q, checkpoint %q, rows %v", client, got.State, got.Checkpoint, events)
	}
	if got.SummaryBudget == compactionDefined && !events[agenthook.EventPostCompact] {
		t.Errorf("%s: summary budget without a post-compact row", client)
	}
}

// TestCapabilitiesNameEveryClientWithoutACompactionPart: every adapter has a row.
func TestCapabilitiesNameEveryClientWithoutACompactionPart(t *testing.T) {
	report, err := Capabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range report.Clients {
		checkCompaction(t, item.Client, item.Compaction)
	}
	for _, client := range []Client{Claude, Codex, Gemini, OpenCodeV1} {
		if got := compactionCapability(client).Reason; !strings.Contains(got, "once in a normal run") || !strings.Contains(got, "three tries at most") {
			t.Errorf("%s: reason %q lacks how often the line goes out", client, got)
		}
	}
	for client, want := range map[Client]string{Claude: "once in a normal run", Codex: "trusts", Gemini: "manual /compress", OpenCodeV1: "no command installs it",
		AGY: "no compaction event", Cline: "no compaction hook", Continue: "not verified", Kilo: "not verified", ClaudeLocal: "under claude"} {
		if got := compactionCapability(client).Reason; (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: reason %q, want %q", client, got, want)
		}
	}
	if got := compactionCapability(Client("unknown")); got.State != "unsupported" || got.Checkpoint != compactionUnenforced {
		t.Errorf("an unknown client: %+v", got)
	}
}

// TestOpenCodePluginCarriesTheCompactionHandlers: the rendered plugin calls the three events
// and never throws out of a compaction call.
func TestOpenCodePluginCarriesTheCompactionHandlers(t *testing.T) {
	content, err := RenderOpenCodeClockPlugin("praetorctl")
	if err != nil {
		t.Fatal(err)
	}
	plugin := string(content)
	for _, want := range []string{
		`"experimental.session.compacting"`, `compaction("pre-compact"`, `output.context.push(text)`,
		`event.type !== "session.compacted"`, `compaction("post-compact"`, `compaction("compact-restore"`,
		`compacted.has(sessionID)`, `text !== null`, `compacted.delete(sessionID)`,
		`item.info.summary === true`, `compact_summary`, `client.session.get(`, `found.data?.parentID`,
	} {
		if !strings.Contains(plugin, want) {
			t.Errorf("plugin missing %q", want)
		}
	}
	helper := plugin[strings.Index(plugin, "const compaction = async"):strings.Index(plugin, "const appendText")]
	if strings.Contains(helper, "throw") || !strings.Contains(helper, "catch (error)") {
		t.Errorf("the compaction helper can fail its client:\n%s", helper)
	}
}
