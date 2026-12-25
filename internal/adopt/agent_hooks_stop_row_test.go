package adopt

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/agenthook"
)

// stopRowClients returns the clients whose hook file adoption writes and whose registration
// table holds a stop row, with that row: the clients the guides' stop-time check could reach.
func stopRowClients(t *testing.T) map[string]agenthook.Registration {
	t.Helper()
	selected, _, err := agentcontext.SelectedClients(nil)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]agenthook.Registration{}
	for _, client := range selected {
		if _, ok := agenthook.NativeHookFile(client); !ok {
			continue
		}
		for _, row := range agenthook.Registrations(client) {
			if row.Event == agenthook.EventStop {
				found[client] = row
			}
		}
	}
	return found
}

// TestPreToolHooks_Boundary_AdoptionRegistersNoStopRow pins the sentence both controller-checkout
// guides carry, "adoption registers pre-tool rows only": for every client whose hook file
// adoption writes and whose table has a stop row, the handlers adoption plans (preToolHooks)
// are all pre-tool rows, and none of them is the stop row. The stop-time prose-question check
// therefore runs only where the stop row is registered some other way.
func TestPreToolHooks_Boundary_AdoptionRegistersNoStopRow(t *testing.T) {
	clients := stopRowClients(t)
	if len(clients) == 0 {
		t.Fatal("no client has both a hook file adoption writes and a stop row: the guide sentence has nothing to describe")
	}
	for client, stop := range clients {
		file, _ := agenthook.NativeHookFile(client)
		hooks := preToolHooks(client, file)
		if len(hooks) == 0 {
			t.Errorf("%s: adoption plans no handler at all", client)
		}
		for _, hook := range hooks {
			if hook.Command == stop.Command() || hook.Event == stop.NativeEvent || !strings.HasSuffix(hook.Command, " "+string(agenthook.EventPreTool)) {
				t.Errorf("%s: adoption plans %+v, want pre-tool rows only (stop row %q)", client, hook, stop.Command())
			}
		}
	}
}
