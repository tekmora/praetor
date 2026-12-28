// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

// Runs the rendered OpenCode plugin (./plugin.mjs) with stand-ins for Bun, the SDK client and
// the engine, and checks what each handler hands the engine and the model.
import assert from "node:assert/strict";

const calls = [];
let fail = false;
let restoreOutput;
let failEvent = "";
const replies = {
  "pre-compact": "RULES",
  "compact-restore": "TASKS",
  prompt: "clock: 1 (from the system clock; use this, never estimate)",
  "post-tool": "clock: 2 (from the system clock; use this, never estimate)",
};
const failedCall = (event) => fail || event === failEvent;
const answer = async (event, stdin) => {
  calls.push({ event, payload: await stdin.json() });
  if (event === "compact-restore" && restoreOutput !== undefined) return restoreOutput;
  const text = replies[event];
  return text && !failedCall(event) ? JSON.stringify({ additionalContext: text }) : "";
};
globalThis.Bun = {
  spawn: ({ cmd, stdin }) => {
    const event = cmd[3];
    const failed = failedCall(event);
    const out = answer(event, stdin);
    const stream = (value) => ({ text: async () => value });
    return { stdout: stream(out), stderr: stream(failed ? "boom" : ""), exited: Promise.resolve(failed ? 1 : 0) };
  },
};
console.error = () => {};

const { PraetorClock } = await import("./plugin.mjs");
const summary = (id) => [
  { info: { role: "assistant", summary: true }, parts: [{ type: "text", text: "old" }] },
  { info: { role: "assistant", summary: true }, parts: [{ type: "text", text: "SUMMARY " + id }, { type: "tool" }] },
  { info: { role: "user" }, parts: [] },
];
// A child session carries its parent's id; "unread" stands for a session the client cannot read.
const session = {
  messages: async ({ path }) => ({ data: summary(path.id) }),
  get: async ({ path }) => {
    if (path.id === "unread") return { error: { name: "NotFoundError" } };
    return { data: { id: path.id, parentID: path.id === "child" ? "s1" : undefined } };
  },
};
const client = { session };
const hooks = await PraetorClock({ client, directory: "/repo" });
const message = (id, text) => ({ info: { role: "user", sessionID: "s1", id }, parts: [{ type: "text", text }] });
const transform = async (messages) => hooks["experimental.chat.messages.transform"]({}, { messages });
const tasks = (entry) => entry.parts[0].text.split("TASKS").length - 1;

const output = { context: [] };
await hooks["experimental.session.compacting"]({ sessionID: "s1" }, output);
assert.deepEqual(output.context, ["RULES"]);
const checkpoint = calls.at(-1).payload.compaction_id;
assert.ok(checkpoint);
assert.deepEqual(calls.at(-1), {
  event: "pre-compact", payload: { session_id: "s1", cwd: "/repo", compaction_id: checkpoint },
});

await hooks.event({ event: { type: "session.idle", properties: { sessionID: "s1" } } });
assert.equal(calls.length, 1);
await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "s1" } } });
assert.deepEqual(calls.at(-1), {
  event: "post-compact",
  payload: { session_id: "s1", cwd: "/repo", compaction_id: checkpoint, compact_summary: "SUMMARY s1" },
});

// The first request after the compaction carries the tasks.
const first = message("m1", "one");
await transform([first]);
assert.equal(calls.at(-1).payload.compaction_id, checkpoint);
assert.equal(tasks(first), 1, "first request");
// Every later request carries them too, on the same message, once, from one engine call.
const again = message("m1", "one");
const second = message("m2", "two");
await transform([again, second]);
assert.equal(tasks(again), 1, "a later request");
assert.equal(tasks(second), 0, "the tasks stay on one message");
await transform([again, second]);
assert.equal(tasks(again), 1, "a request over the same objects");
assert.equal(calls.filter((call) => call.event === "compact-restore").length, 1);
// A message list without that message still carries them.
const only = message("m3", "three");
await transform([only]);
assert.equal(tasks(only), 1, "the anchor is gone");

// A failing compact-restore keeps the restore pending until the engine recovers; an empty
// skip drops old tasks but leaves the current generation eligible for recovery.
fail = true;
const empty = { context: [] };
await hooks["experimental.session.compacting"]({ sessionID: "s1" }, empty);
assert.deepEqual(empty.context, []);
await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "s1" } } });
fail = false;
failEvent = "compact-restore";
const broken = message("m-broken", "while engine fails");
await transform([broken]);
assert.equal(tasks(broken), 0, "failed restore attaches nothing");
failEvent = "";
for (const malformed of ["{broken", "null", '{"additionalContext": 1}', "[]", '["oops"]']) {
  restoreOutput = malformed;
  const before = calls.length;
  await transform([message("invalid", "invalid response")]);
  assert.ok(calls.slice(before).some((call) => call.event === "compact-restore"), "retry after malformed output");
}
restoreOutput = undefined;
const recovered = message("m-recovered", "after recovery");
await transform([recovered]);
assert.equal(tasks(recovered), 1, "later request retries and restores tasks");
const restoreCalls = calls.filter((call) => call.event === "compact-restore").length;
await transform([recovered, message("m-next", "next")]);
assert.equal(calls.filter((call) => call.event === "compact-restore").length, restoreCalls, "pending cleared after recovery");

await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "s1" } } });
replies["compact-restore"] = "";
const after = message("m3", "three");
await transform([after]);
assert.equal(tasks(after), 0, "old tasks dropped");
const afterEmptyCalls = calls.filter((call) => call.event === "compact-restore").length;
replies["compact-restore"] = "TASKS";
const retried = message("m4", "four");
await transform([retried]);
assert.equal(calls.filter((call) => call.event === "compact-restore").length, afterEmptyCalls + 1, "retry skipped restore");
assert.equal(tasks(retried), 1, "tasks return once the skipped hook recovers");
await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "s1" } } });
restoreOutput = '{"restoreSkipped":true}';
await transform([message("final", "permanent skip")]);
const terminal = calls.filter((call) => call.event === "compact-restore").length;
restoreOutput = undefined;
const later = message("later", "still skipped");
await transform([later]);
assert.equal(tasks(later), 0, "permanent skip attached stale tasks");
assert.equal(calls.filter((call) => call.event === "compact-restore").length, terminal, "permanent skip retried");
// A child session is a subagent's: no hook runs for it.
const before = calls.length;
const child = { context: [] };
await hooks["experimental.session.compacting"]({ sessionID: "child" }, child);
await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "child" } } });
assert.deepEqual(child.context, []);
assert.equal(calls.length, before, "a child session runs no compaction hook");
// A session that cannot be read counts as a main one.
await hooks.event({ event: { type: "session.compacted", properties: { sessionID: "unread" } } });
assert.equal(calls.at(-1).event, "post-compact");
// A fresh plugin can recover a compacted session from its own summary alone.
replies["compact-restore"] = "TASKS";
const fresh = await PraetorClock({ client, directory: "/repo" });
const summaryRow = (sessionID) => ({
  info: { role: "assistant", summary: true, sessionID, id: "summary-1" },
  parts: [{ type: "text", text: "Summary" }],
});
const restarted = (messages) => fresh["experimental.chat.messages.transform"]({}, { messages });
const unrelated = message("other", "no summary");
await restarted([summaryRow("other-session"), unrelated]);
assert.equal(tasks(unrelated), 0);
const recent = message("recent", "after restart");
await restarted([summaryRow("s1"), recent]);
assert.equal(tasks(recent), 1, "summary restores tasks after restart");
const childEntry = message("child-id", "child");
childEntry.info.sessionID = "child";
await restarted([summaryRow("child"), childEntry]);
assert.equal(tasks(childEntry), 0, "a child summary does not restore tasks");

// Let the first response arrive only after another compaction replaced its tasks.
const boundary = () => hooks.event({ event: { type: "session.compacted", properties: { sessionID: "s1" } } });
await boundary();
let unlock, started;
const start = new Promise((resolve) => { started = resolve; });
const wait = new Promise((resolve) => { unlock = resolve; });
const spawn = Bun.spawn;
Bun.spawn = (opts) => {
  const proc = spawn(opts);
  if (opts.cmd[3] === "compact-restore") {
    Bun.spawn = spawn;
    const output = proc.stdout;
    proc.stdout = { text: async () => { started(); await wait; return output.text(); } };
  }
  return proc;
};
const stale = message("stale", "previous");
const delayed = transform([stale]);
await start;
await boundary();
replies["compact-restore"] = "CURRENT TASKS";
const current = message("current", "current");
await transform([current]);
unlock();
await delayed;
assert.equal(tasks(stale), 0, "old request receives neither generation");
assert.match(current.parts[0].text, /CURRENT TASKS/);
const next = message("next", "next");
await transform([next]);
assert.match(next.parts[0].text, /CURRENT TASKS/, "late reply cannot overwrite current tasks");

// A clock request started before a boundary must not take tasks from the next generation.
let releaseClock, clockStarted;
const clockWaiting = new Promise((resolve) => { clockStarted = resolve; });
const resumeClock = new Promise((resolve) => { releaseClock = resolve; });
Bun.spawn = (opts) => {
  const proc = spawn(opts);
  if (opts.cmd[3] === "prompt") {
    Bun.spawn = spawn;
    const output = proc.stdout;
    proc.stdout = { text: async () => { clockStarted(); await resumeClock; return output.text(); } };
  }
  return proc;
};
const staleClock = message("stale-clock", "before");
const previous = transform([staleClock]);
await clockWaiting;
await boundary();
const nextClock = message("new-clock", "after");
await transform([nextClock]);
assert.equal(tasks(nextClock), 1);
releaseClock();
await previous;
assert.equal(tasks(staleClock), 0);

// A simultaneous restore does not supersede a compaction's summary.
const messages = session.messages;
let signalStart, finishRead;
const reading = new Promise((resolve) => { signalStart = resolve; });
const held = new Promise((resolve) => { finishRead = resolve; });
session.messages = async () => {
  session.messages = messages;
  signalStart();
  await held;
  return { data: summary("overlap") };
};
const sameGeneration = boundary();
await reading;
const overlap = message("overlap", "after compaction");
await transform([overlap]);
assert.equal(tasks(overlap), 1);
finishRead();
await sameGeneration;
assert.equal(calls.at(-1).payload.compact_summary, "SUMMARY overlap");

// A slow summary lookup must not publish after a newer compaction takes over.
let markWaiting, resumeLookup;
const waiting = new Promise((resolve) => { markWaiting = resolve; });
const resume = new Promise((resolve) => { resumeLookup = resolve; });
session.messages = async () => {
  session.messages = messages;
  markWaiting();
  await resume;
  return { data: summary("superseded") };
};
const firstSummary = boundary();
await waiting;
await boundary();
const posted = calls.filter((call) => call.event === "post-compact").length;
resumeLookup();
await firstSummary;
assert.equal(calls.filter((call) => call.event === "post-compact").length, posted, "stale summary not posted");
console.log("plugin harness ok");
