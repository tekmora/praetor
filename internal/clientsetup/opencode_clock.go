package clientsetup

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var ErrLaneHiddenHookPath = errors.New("hook path is hidden from lane sandboxes")

// RenderOpenCodeClockPlugin renders the OpenCode V1 plugin: the clock on every model request
// and the compaction events (docs/guides/agent-hooks.md#compaction).
// OpenCode 1.18.7's plugin SDK runs experimental.chat.messages.transform before
// model requests and passes the live message array; Bun 1.4.3 spawn accepts argv
// arrays and Response stdin (https://opencode.ai/docs/plugins/,
// https://bun.sh/docs/runtime/child-process, checked 2026-10-16).
func RenderOpenCodeClockPlugin(executable string) ([]byte, error) {
	if executable == "" {
		return nil, errors.New("hook executable is empty")
	}
	if hiddenLanePath(executable) {
		return nil, fmt.Errorf("%w: %s", ErrLaneHiddenHookPath, executable)
	}
	encoded, err := json.Marshal(executable)
	if err != nil {
		return nil, fmt.Errorf("encode hook executable: %w", err)
	}
	return []byte(strings.ReplaceAll(opencodeClockTemplate, "{{EXECUTABLE}}", string(encoded))), nil
}

func hiddenLanePath(value string) bool {
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".workingdir" {
			return true
		}
	}
	return false
}

const opencodeClockTemplate = `// OpenCode 1.18.7 plugin API: https://opencode.ai/docs/plugins/ and
// https://github.com/anomalyco/opencode/blob/dev/packages/plugin/src/index.ts
// experimental.chat.messages.transform; SDK source checked 2026-10-16.
// experimental.session.compacting, the session.compacted event and client.session.messages:
// anomalyco/opencode v1.18.7, checked 2026-12-25. client.session.get and the parentID of a
// child session (a fork has none): anomalyco/opencode dev, checked 2026-12-25.

const executable = {{EXECUTABLE}};
const clockLine = /^clock: .* \(from the system clock; use this, never estimate\)$/m;

const callHook = async (event, payload) => {
  const process = Bun.spawn({
    cmd: [executable, "hook", "opencode", event],
    stdin: new Response(JSON.stringify(payload)),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    process.stdout.text(), process.stderr.text(), process.exited,
  ]);
  return { stdout, stderr, exitCode };
};

// A compaction call states its failure and never fails OpenCode; null marks a failed call.
const compaction = async (event, payload) => {
  try {
    const { stdout, stderr, exitCode } = await callHook(event, payload);
    if (stderr) console.error(stderr.trim());
    if (exitCode !== 0) return null;
    if (!stdout.trim()) return event === "compact-restore" ? null : "";
    const parsed = JSON.parse(stdout);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    if (event === "compact-restore" && parsed.restoreSkipped === true && Object.keys(parsed).length === 1) return "";
    if (parsed.additionalContext === undefined) return event === "compact-restore" ? null : "";
    if (event === "compact-restore" && !String(parsed.additionalContext ?? "").trim()) return null;
    return typeof parsed.additionalContext === "string" ? parsed.additionalContext : null;
  } catch (error) {
    console.error("praetor compaction hook " + event + " failed: " + error);
    return null;
  }
};

// A child session is a subagent's: opencode gives it the parent's id, and its compaction is
// not the session's, so no hook runs for it. A session that cannot be read counts as a main
// one, and that is stated.
const childSession = async (client, sessionID) => {
  let problem;
  try {
    const found = await client.session.get({ path: { id: sessionID } });
    if (!found.error) return Boolean(found.data?.parentID);
    problem = JSON.stringify(found.error);
  } catch (error) {
    problem = String(error);
  }
  console.error("praetor compaction session not read, counted as a main one: " + problem);
  return false;
};

// Only the newest message is changed; prior messages remain untouched.
const appendText = (latest, addition, replaced) => {
  const textPart = latest.parts.findLast((part) => part.type === "text");
  if (textPart) {
    const kept = replaced ? textPart.text.replace(replaced, "") : textPart.text;
    textPart.text = kept.trimEnd() + "\n" + addition;
  } else {
    latest.parts.push({
      id: crypto.randomUUID(),
      sessionID: latest.info.sessionID,
      messageID: latest.info.id,
      type: "text",
      text: addition,
    });
  }
};

export const PraetorClock = async ({ client, directory } = {}) => {
  // Sessions compacted since their last model request, and the tasks each compacted session
  // carries with the message they sit on. A request's text is not stored, so every request
  // until the next compaction gets them again.
  const compacted = new Map();
  const restores = new Map();
  const checkpoints = new Map();
  const generationOf = (id) => compacted.get(id)?.generation ?? restores.get(id)?.generation;
  // The pending object identifies one compaction, even if a later one arrives
  // before the engine or the session lookup returns.
  const begin = (sessionID, checkpoint) => {
    const pending = { checkpoint, generation: Symbol(), child: childSession(client, sessionID) };
    compacted.set(sessionID, pending);
    restores.delete(sessionID);
    return pending;
  };
  const summaryOf = async (sessionID) => {
    const listed = await client.session.messages({ path: { id: sessionID } });
    const message = (listed.data ?? []).findLast(
      (item) => item.info.role === "assistant" && item.info.summary === true,
    );
    if (!message) return "";
    return message.parts.filter((part) => part.type === "text").map((part) => part.text).join("");
  };
  return {
    "experimental.session.compacting": async (input, output) => {
      if (await childSession(client, input.sessionID)) return;
      const checkpoint = crypto.randomUUID();
      checkpoints.set(input.sessionID, checkpoint);
      const text = await compaction("pre-compact", {
        session_id: input.sessionID, cwd: directory, compaction_id: checkpoint,
      });
      if (text) output.context.push(text);
    },
    event: async ({ event }) => {
      if (event.type !== "session.compacted") return;
      const sessionID = event.properties.sessionID;
      const pending = begin(sessionID, checkpoints.get(sessionID));
      checkpoints.delete(sessionID);
      if (await pending.child) {
        if (compacted.get(sessionID) === pending) compacted.delete(sessionID);
        return;
      }
      if (compacted.get(sessionID) !== pending) return;
      const payload = { session_id: sessionID, cwd: directory, compaction_id: pending.checkpoint };
      try {
        payload.compact_summary = await summaryOf(sessionID);
      } catch (error) {
        console.error("praetor compaction summary not read: " + error);
      }
      if (generationOf(sessionID) !== pending.generation) return;
      await compaction("post-compact", payload);
    },
    "experimental.chat.messages.transform": async (_input, output) => {
      const messages = output.messages;
      const latest = messages.at(-1);
      if (!latest) return;
      const sessionID = latest.info.sessionID;
      const generation = generationOf(sessionID);
      const event = latest.info.role === "user" ? "prompt" : "post-tool";
      const { stdout, stderr, exitCode } = await callHook(event, {});
      if (exitCode !== 0) throw new Error("praetor clock hook failed (" + exitCode + "): " + stderr);
      const response = JSON.parse(stdout);
      if (typeof response.additionalContext !== "string" || response.additionalContext === "") {
        throw new Error("praetor clock hook returned no additionalContext");
      }
      appendText(latest, response.additionalContext, clockLine);
      if (generationOf(sessionID) !== generation) return;
      // On plugin restart the assistant summary is the durable evidence of a
      // compaction. Ordinary sessions incur no extra engine or SDK calls.
      if (!compacted.has(sessionID) && !restores.has(sessionID) && messages.some(
        ({ info }) => info.sessionID === sessionID && info.role === "assistant" && info.summary === true,
      )) begin(sessionID);
      const pending = compacted.get(sessionID);
      if (pending) {
        if (await pending.child || compacted.get(sessionID) !== pending) return;
        pending.request ??= compaction("compact-restore", {
          session_id: sessionID, cwd: directory, compaction_id: pending.checkpoint,
        });
        const request = pending.request;
        const text = await request;
        if (compacted.get(sessionID) === pending && pending.request === request && text !== null) {
          compacted.delete(sessionID);
          restores.set(sessionID, { text, anchor: latest.info.id, generation: pending.generation });
        } else if (pending.request === request && text === null) {
          delete pending.request;
        }
      }
      const restore = restores.get(sessionID);
      if (restore?.text && (!pending || restore.generation === pending.generation)) {
        const anchor = messages.find((message) => message.info.id === restore.anchor) ?? latest;
        appendText(anchor, restore.text, restore.text);
      }
    },
  };
};
`
