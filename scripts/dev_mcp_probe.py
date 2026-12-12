"""Behavioral wire probes. Only disposable fixtures are mutated."""

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from dev_mcp_rpc import RPCClient
from dev_mcp_wishes import wish_checks

OUTPUTS = ("CLAUDE.md", ".cursor/rules/hiss-invariants.mdc",
           ".github/copilot-instructions.md", ".windsurfrules",
           ".gemini/GEMINI.md", ".codex/rules.md")
SENTINEL = "DEV_MCP_PREFLIGHT_SENTINEL"


def require(condition, message):
    if not condition:
        raise RuntimeError("MCP preflight failed: " + message)


def tool_text(response, *, error=False):
    require("error" not in response, f"unexpected JSON-RPC error: {response}")
    result = response.get("result", {})
    require(bool(result.get("isError")) == error,
            f"expected tool error={error}, received {result}")
    return "\n".join(item.get("text", "") for item in result.get("content", [])
                     if item.get("type") == "text")


def context_projections(client):
    """Read projection loading contracts from the engine's existing client registry."""
    report = json.loads(tool_text(client.call("standards_client_capabilities", {})))
    projections = report["context_projections"]
    require(0 < len(projections) <= 64, "empty or oversized projection registry")
    return projections


def compiled_context(root, projections):
    """Require policy in canonical text and either a valid pointer or full projection."""
    source = root / "AGENTS.md"
    require(source.is_file() and SENTINEL in source.read_text(),
            "compile_context lost canonical content in AGENTS.md")
    for index in range(min(len(projections), 64)):
        projection = projections[index]
        relative = projection["path"]
        target = root / relative
        require(target.is_file(), f"compile_context did not write {relative}")
        text = target.read_text()
        if projection["full_content"]:
            valid = SENTINEL in text
        else:
            valid = bool(projection["pointer_text"].strip()) and text.strip() == projection["pointer_text"].strip()
        require(valid, f"compile_context wrote neither canonical content nor a valid pointer to {relative}")


def invalid_context_checks(root, projections):
    """Plant both false-success shapes; restore each fixture even when a check fails."""
    for relative in (projections[0]["path"], "AGENTS.md"):
        target = root / relative
        original = target.read_bytes()
        try:
            target.write_text("invalid compiled context\n")
            try:
                compiled_context(root, projections)
            except RuntimeError:
                continue
            raise RuntimeError("MCP preflight failed: accepted invalid compiled context in " + relative)
        finally:
            target.write_bytes(original)
    return ["missing canonical content and invalid projection rejected"]


def fixture_checks(client, root):
    """Prove observable reads, writes, readback, and rejection of false successes."""
    source = root / "AGENTS.md"
    source.write_text("# Agent instructions\n\nPreserve " + SENTINEL + ".\n")
    (root / "fixture.go").write_text("package fixture\nfunc DevMCPMarker() {}\n")
    text = tool_text(client.call("standards_inspect_symbols", {"path": "fixture.go"}))
    require("DevMCPMarker" in text, "inspection did not read the fixture symbol")
    projections = context_projections(client)
    tool_text(client.call("standards_compile_context", {}))
    compiled_context(root, projections)
    negatives = invalid_context_checks(root, projections)
    tool_text(client.call("standards_compile_context", {"verify_only": True}))
    claude_path = root / "CLAUDE.md"
    original_bytes = claude_path.read_bytes()
    authored_bytes = b"drift\n"
    try:
        claude_path.write_bytes(authored_bytes)
        tool_text(client.call("standards_compile_context", {"verify_only": True}), error=True)
        require(claude_path.read_bytes() == authored_bytes, "verify_only changed content")
        compile_error = tool_text(client.call("standards_compile_context", {}), error=True)
        require(
            "refusing to overwrite authored vendor context" in compile_error and "CLAUDE.md" in compile_error,
            "compile did not refuse to overwrite authored vendor context",
        )
        require(claude_path.read_bytes() == authored_bytes, "compile changed authored content")
    finally:
        claude_path.write_bytes(original_bytes)
    tool_text(client.call("standards_inspect_symbols", {"path": 42}), error=True)
    tool_text(client.call("standards_inspect_symbols", {"path": "../"}), error=True)
    return negatives + ["fixture symbol read", "registry-declared compiled outputs read back",
            "context verify accepts sync and rejects drift without writes",
            "invalid argument and outside-root path rejected"]


def failure_checks(client, root):
    unknown = client.call("dev_mcp_nonexistent_tool", {})
    require("error" in unknown, "unknown tool returned a success envelope")
    memory = root / ".workingdir/memory/distilled.json"
    memory.parent.mkdir(parents=True)
    memory.write_text("{invalid json\n")
    result = tool_text(client.call("standards_memory_recall", {"query": "fixture"}), error=True)
    require("memory recall failed" in result, "malformed cache did not reach strict recall")
    (root / ".standards.yaml").write_text(
        'version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\n')
    (root / ".standards.lock").write_text("{invalid json\n")
    result = tool_text(client.call("standards_audit", {}), error=True)
    require("lock" in result.lower(), "malformed lock was not the audit failure")
    return ["unknown tool rejected", "corrupt cache rejected", "malformed lock rejected"]


def client_capability_checks(client):
    report = json.loads(tool_text(client.call("standards_client_capabilities", {})))
    require(report["schema_version"] == 1 and report["runtime_verified"] is False,
            "client inventory claimed runtime activation")
    clients = report["clients"]
    names = [entry["client"] for entry in clients]
    require(names == sorted(set(names)) and 0 < len(names) <= 64,
            "client inventory is empty, duplicated, unsorted or unbounded")
    require(all(entry["lifecycle"]["activation"] == "unverified" for entry in clients),
            "client definitions claimed native lifecycle activation")
    tool_text(client.call("standards_client_capabilities", {"install": True}), error=True)
    return ["shared client capabilities distinguish definitions from activation"]


def transcript_checks(client, root):
    event = {"step_index": 1, "source": "MODEL", "type": "MESSAGE", "status": "DONE",
             "created_at": "2026-09-12T12:00:00Z", "content": "fixture observed event",
             "thinking": "fixture excluded thinking"}
    source = root / "transcript_full.jsonl"
    source.write_text((json.dumps(event) + "\n") * 2)
    args = {"source_path": source.name, "cache_dir": "events", "max_records": 1}
    first = json.loads(tool_text(client.call("standards_transcript_ingest", args)))["report"]
    require(first["stored"] == 1 and not first["complete"] and first["remaining"] == 1,
            "transcript ingestion did not expose the remaining page")
    cursor = first["next_cursor"]
    invalid = dict(args, cursor=cursor, cache_dir="other-events")
    tool_text(client.call("standards_transcript_ingest", invalid), error=True)
    second = json.loads(tool_text(client.call("standards_transcript_ingest", dict(args, cursor=cursor))))["report"]
    require(second["complete"] and second["stored"] == 1, "transcript continuation lost records")
    replay = json.loads(tool_text(client.call("standards_transcript_ingest", args)))["report"]
    require(replay["stored"] == 0 and replay["already_present"] == 1,
            "transcript replay did not deduplicate")
    records = list((root / "events").glob("*.json"))
    require(len(records) == 2, "transcript records missing or duplicated on disk")
    for path in records:
        observed = json.loads(path.read_text())
        require(observed["source_sha256"] == first["source"]["sha256"]
                and "thinking" not in observed, "transcript provenance or payload filter failed")
    return ["transcript pages persisted and read back", "transcript replay deduplicated",
            "transcript cursor rejected for another cache"]


def claude_transcript_checks(client, root):
    record = {"type": "assistant", "uuid": "message-id", "sessionId": "session-id",
              "timestamp": "2026-09-12T12:00:00Z", "message": {"role": "assistant",
              "content": [{"type": "thinking", "thinking": "EXCLUDED_CLAUDE_THINKING"},
                          {"type": "text", "text": "CLAUDE_OBSERVED_PAYLOAD"}]}}
    source = root / "claude-session.jsonl"
    source.write_text(json.dumps(record) + "\n")
    args = {"source_path": source.name, "cache_dir": "claude-events"}
    tool_text(client.call("standards_transcript_ingest", args), error=True)
    args["format"] = "claude-code-jsonl-v1"
    first = json.loads(tool_text(client.call("standards_transcript_ingest", args)))["report"]
    require(first["complete"] and first["stored"] == 1 and first["thinking_blocks"] == 1,
            "Claude adapter did not preserve the supported message")
    replay = json.loads(tool_text(client.call("standards_transcript_ingest", args)))["report"]
    require(replay["stored"] == 0 and replay["already_present"] == 1,
            "Claude replay did not deduplicate")
    files = list((root / "claude-events").glob("*.json"))
    require(len(files) == 1, "Claude cache record count changed")
    data = files[0].read_text()
    observed = json.loads(data)
    require(observed["content"] == "CLAUDE_OBSERVED_PAYLOAD" and "EXCLUDED_CLAUDE_THINKING" not in data
            and observed["source_format"] == args["format"] and observed["record_uuid"] == record["uuid"]
            and observed["source_sha256"] == first["source"]["sha256"],
            "Claude provenance or thinking exclusion failed")
    require("CLAUDE_OBSERVED_PAYLOAD" not in json.dumps(first), "Claude report leaked payload")
    record["message"]["content"] = [{"type": "unsupported-future-block"}]
    source.write_text(json.dumps(record) + "\n")
    args["cache_dir"] = "claude-invalid-events"
    tool_text(client.call("standards_transcript_ingest", args), error=True)
    require(not (root / args["cache_dir"]).exists(), "invalid Claude source wrote a cache")
    return ["Claude explicit format and cache readback", "Claude replay deduplicated",
            "Claude unsupported blocks rejected before writes"]


def context_checks(client, root):
    """Verify reduction and fail-closed bounds through the actual read-only tool."""
    sources = ["AGENTS.md", *OUTPUTS]
    before = {name: (root / name).read_bytes() for name in sources}
    report = json.loads(tool_text(client.call("standards_context_analyze", {"sources": sources})))
    require(len(report["documents"]) == 1 and report["saved_bytes"] > 0,
            "context analyzer did not identify current compiler projections")
    require(report["review_required"] and SENTINEL not in json.dumps(report),
            "context analysis leaked payload or claimed automatic activation")
    require(all((root / name).read_bytes() == data for name, data in before.items()),
            "read-only context analysis changed sources")
    (root / "CLAUDE.md").write_bytes(before["CLAUDE.md"] + b"\nKeep this additional rule.\n")
    drift = json.loads(tool_text(client.call("standards_context_analyze", {"sources": sources})))
    require(len(drift["documents"]) == 2, "context analyzer discarded changed policy")
    for args in ({"sources": []}, {"sources": ["../AGENTS.md"]},
                 {"sources": ["AGENTS.md"], "output_dir": "never-write"}):
        tool_text(client.call("standards_context_analyze", args), error=True)
    bounded = [f"context-source-{index}.md" for index in range(64)]
    for name in bounded:
        (root / name).write_text("private duplicate fixture\n" * 100)
    exact = json.loads(tool_text(client.call("standards_context_analyze", {"sources": bounded})))
    require(len(exact["sources"]) == 64 and len(exact["documents"]) == 1,
            "exact source bound was not fully analyzed")
    tool_text(client.call("standards_context_analyze", {"sources": bounded + ["extra.md"]}), error=True)
    (root / bounded[0]).write_bytes(b"x" * (1 << 20))
    tool_text(client.call("standards_context_analyze", {"sources": bounded[:1]}))
    (root / bounded[0]).write_bytes(b"x" * ((1 << 20) + 1))
    tool_text(client.call("standards_context_analyze", {"sources": bounded[:1]}), error=True)
    return ["context compiler projections reduced without writes or payload disclosure",
            "context drift retained", "context invalid and outside paths rejected",
            "context 64-source boundary enforced", "context 1 MiB boundary enforced"]


def planning_probe_draft():
    """Return one generic caller-asserted structural planning fixture."""
    source_hash = "a" * 64
    acceptance = {"positive": ["Valid input compiles."],
                  "negative": ["Invalid input fails."],
                  "boundary": ["The input byte limit is enforced."]}
    return {"schema_version": 2, "id": "probe-draft",
            "project": {"id": "probe-project", "title": "Probe",
                        "repository": "example/probe", "revision": "fixture"},
            "sources": [{"id": "source-1", "kind": "research",
                         "locator": "private://probe", "revision": "v1",
                         "sha256": source_hash, "provenance": "caller_asserted",
                         "verified": False}],
            "requirements": [{"id": "requirement-1", "detail": "Retain the requirement.",
                              "disposition": "proposed", "source_refs": [{
                                  "source_id": "source-1", "source_sha256": source_hash,
                                  "quote": "Probe requirement."}]}],
            "milestones": [{"id": "milestone-1", "title": "Planning probe",
                            "outcome": "A reviewable private draft exists.",
                            "depends_on": [], "acceptance": acceptance}],
            "steps": [{"id": "step-1", "title": "Compile probe",
                       "detail": "Compile and review the structural proposal.",
                       "kind": "implementation", "status": "proposed",
                       "requirement_ids": ["requirement-1"],
                       "milestone_id": "milestone-1", "depends_on": [],
                       "actions": ["Compile the draft.", "Review the outputs."],
                       "expected_outputs": [{"id": "output-1",
                                             "description": "Private planning pack."}],
                       "acceptance": acceptance,
                       "experiment": {"evidence_status": "established", "null": "",
                                      "kill_criterion": "", "margin": "",
                                      "protected_outcomes": [], "disposition": ""},
                       "link": {"todo_id": "todo-1", "roadmap_id": "roadmap-1",
                                "milestone_id": "milestone-1"}}]}


def planning_checks(client, root):
    """Compile one structural draft through both real tools and read artifacts back."""
    draft = planning_probe_draft()
    path = root / "planning-draft.json"
    path.write_text(json.dumps(draft))
    validated = json.loads(tool_text(client.call(
        "standards_planning_validate", {"input_path": path.name})))
    require(validated["status"] == "structurally_valid"
            and validated["review_required"] and not validated["artifacts_written"],
            "planning validation claimed more than structural metadata")
    require("private://probe" not in json.dumps(validated),
            "planning validation leaked the caller draft")
    (root / ".workingdir").mkdir(exist_ok=True)
    args = {"input_path": path.name, "output_dir": ".workingdir/probe-plan"}
    prepared = json.loads(tool_text(client.call("standards_planning_prepare", args)))
    require(prepared["digest"] == validated["digest"] and prepared["artifacts_written"],
            "planning validate and prepare results diverged")
    artifact_dir = root / args["output_dir"]
    expected = {"plan.json", "TODO.md", "ROADMAP.md", "MILESTONES.md"}
    require(set(prepared["artifacts"]) == expected
            and all((artifact_dir / name).is_file() for name in expected),
            "planning artifacts were not persisted")
    require(json.loads((artifact_dir / "plan.json").read_text())["id"] == draft["id"],
            "canonical planning JSON did not read back")
    tool_text(client.call("standards_planning_prepare", args), error=True)
    tool_text(client.call("standards_planning_validate",
                          {"input_path": path.name, "mode": "apply"}), error=True)
    tool_text(client.call("standards_planning_prepare",
                          {"input_path": path.name, "output_dir": "public-plan"}), error=True)
    tool_text(client.call("standards_planning_validate",
                          {"input_path": "../outside-planning.json"}), error=True)
    legacy_path = root / "planning-draft-v1.json"
    legacy_path.write_text(json.dumps(dict(draft, schema_version=1)))
    refusal = tool_text(client.call("standards_planning_validate",
                                   {"input_path": legacy_path.name}), error=True)
    require("schema_version 1 was refused" in refusal,
            "planning schema_version 1 did not return the version refusal")
    return ["planning validation stayed metadata-only and unverified",
            "planning prepare artifacts persisted and read back",
            "planning schema_version 1 refused",
            "planning unsafe arguments paths and collisions rejected"]


def suite_checks(client, root):
    folder = root / "suite-input"
    folder.mkdir()
    source = folder / "transcript_full.jsonl"
    record = {"step_index": 1, "source": "MODEL", "type": "MESSAGE", "status": "DONE",
              "created_at": "2026-09-12T12:00:00Z", "content": "private suite payload"}
    original = ((json.dumps(record) + "\n") * 2).encode()
    source.write_bytes(original)
    config = {"version": 1, "public_repositories": [], "transcripts": [
        {"id": "fixture", "source_path": str(source), "sha256": hashlib.sha256(original).hexdigest(),
         "format": "antigravity-jsonl-v1"}]}
    path = root / "suite.json"
    path.write_text(json.dumps(config))
    args = {"config_path": path.name, "artifact_dir": "suite-plan"}
    planned = json.loads(tool_text(client.call("standards_dogfood_suite", args)))["report"]
    require(planned["status"] == "planned" and not planned["verified"]
            and "ingestion" not in planned["cases"][0], "suite plan executed or claimed verification")
    args.update(stage="verify", artifact_dir="suite-verified")
    report = json.loads(tool_text(client.call("standards_dogfood_suite", args)))["report"]
    case = report["cases"][0]
    require(report["verified"] and case["ingestion"]["stored"] == 2
            and case["replay"]["stored"] == 0 and case["replay"]["already_present"] == 2,
            "suite did not finish and replay its actual cache")
    require(source.read_bytes() == original and "private suite payload" not in json.dumps(report),
            "suite changed or disclosed original payload")
    require(len(list((root / "suite-verified/case-01/events").glob("*.json"))) == 2,
            "suite cache was not persisted")
    config["transcripts"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(config))
    args["artifact_dir"] = "suite-failed"
    failed = json.loads(tool_text(client.call("standards_dogfood_suite", args), error=True))["report"]
    require(not failed["verified"] and failed["cases"][0]["status"] == "failed"
            and (root / "suite-failed/report.json").is_file(), "suite lost failed-case evidence")
    config["transcripts"][0]["source_path"] = str(root.parent / "outside.jsonl")
    path.write_text(json.dumps(config))
    args.update(stage="plan", artifact_dir="suite-outside")
    tool_text(client.call("standards_dogfood_suite", args), error=True)
    require(not (root / "suite-outside").exists(), "embedded path escaped suite confinement")
    config.update(transcripts=[], public_repositories=["https://github.com/spf13/cobra#" + "a" * 40])
    path.write_text(json.dumps(config))
    args.update(stage="verify", artifact_dir="suite-remote")
    tool_text(client.call("standards_dogfood_suite", args), error=True)
    require(not (root / "suite-remote").exists(), "suite bypassed server remote opt-in")
    return ["suite plan remains unverified", "suite complete ingestion and same-cache replay read back",
            "suite failures retain evidence", "suite embedded paths confined", "suite remote opt-in enforced"]


def schedule_checks(client, root):
    bundle = root / "schedule-bundle"
    audit_fixture(bundle)
    source = root / "suite-input/transcript_full.jsonl"
    suite = {"version": 1, "public_repositories": [], "transcripts": [
        {"id": "schedule-fixture", "source_path": str(source),
         "sha256": hashlib.sha256(source.read_bytes()).hexdigest(), "format": "antigravity-jsonl-v1"}]}
    suite_path = root / "schedule-suite.json"
    suite_path.write_text(json.dumps(suite))
    suite_path.chmod(0o600)
    runner = root / "schedule-runner"
    runner.write_bytes(b"status-only runner identity fixture")
    runner.chmod(0o700)
    config = {"version": 1, "suite_config": str(suite_path), "source_root": str(bundle),
              "state_dir": str(root / "schedule-state"), "allow_remote": False, "runner_binary": str(runner)}
    path = root / "schedule.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    args = {"config_path": path.name}
    report = json.loads(tool_text(client.call("standards_dogfood_schedule_status", args)))
    require(report["status"] == "due" and not report["verified"] and report["attempts"] == 0,
            "schedule status claimed verification")
    require(not (root / "schedule-state").exists(), "schedule status created state")
    config["state_dir"] = str(root.parent / "outside-state")
    path.write_text(json.dumps(config))
    tool_text(client.call("standards_dogfood_schedule_status", args), error=True)
    return ["schedule status stays read-only and unverified", "schedule embedded paths confined"]



def pin_repair_probe_source(root):
    """Commit the exact manifest consumed by the repair status boundary."""
    for command in (["git", "init", "-q"], ["git", "add", ".standards.yaml"],
                    ["git", "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit", "-q", "-m", "fixture"]):
        subprocess.run(command, cwd=root, check=True, capture_output=True, timeout=10)
    source_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True,
                                capture_output=True, text=True, timeout=10).stdout.strip()
    return source_sha, hashlib.sha256((root / ".standards.yaml").read_bytes()).hexdigest()


def write_repair_probe_routing(root):
    routing = root / "repair-routing.yaml"
    routing.write_text("version: 1\ntiers:\n  debug:\n    target_tasks: [ci_debugging]\n"
                       "    models:\n      - id: cheap\n        family: openai\n"
                       "        cost_per_m_in: 1\n        cost_per_m_out: 1\n"
                       "governance:\n  exhaustion_threshold_percent: 80\n")
    routing.chmod(0o600)
    return routing


def repair_status_checks(client, root):
    """Exercise actual retained failure admission without provider or state writes."""
    routing = write_repair_probe_routing(root)
    source_sha, manifest_sha = pin_repair_probe_source(root)
    config = {"version": 1, "source_root": str(root), "source_sha": source_sha,
              "state_dir": str(root / "repair-state"),
              "allowed_files": ["internal/util/fixture.go"], "test_packages": ["./internal/util"],
              "timeout_seconds": 30, "max_patch_bytes": 1024,
              "repair_policy": {"routing_config": str(routing), "task": "ci_debugging",
                                "input_tokens": 1000, "output_tokens": 500, "max_cost": 0.1,
                                "register": "internal", "register_source": "surfaces.agent",
                                "prompt_register": "internal", "prompt_register_source": "surfaces.prompts",
                                "register_manifest_sha256": manifest_sha},
              "provider": {"base_url": "https://gateway.example.invalid/v1",
                           "token_command": str(root / "nonexistent-helper"),
                           "token_command_sha256": "b" * 64, "model": "cheap",
                           "max_input_bytes": 65536, "max_output_tokens": 256}}
    path = root / "repair-execution.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    report_path = root / "suite-failed/report.json"
    original = report_path.read_bytes()
    args = {"config_path": path.name, "report_path": "suite-failed/report.json"}
    report = json.loads(tool_text(client.call("standards_dogfood_repair_status", args)))
    require(report["status"] == "ready" and not report["consumed"]
            and not report["candidate_verified"], "repair status claimed execution or ignored failure")
    require(not (root / "repair-state").exists() and report_path.read_bytes() == original,
            "repair status wrote state or changed the retained report")
    attempt = Path(report["attempt_dir"])
    attempt.mkdir(parents=True, mode=0o700)
    (root / "repair-state").chmod(0o700)
    lock = root / "repair-state/execution.lock"
    lock.write_bytes(b"")
    lock.chmod(0o600)
    begin = {"version": 1, "execution_key": report["execution_key"],
             "source_sha": report["source_sha"], "config_sha256": report["config_sha256"],
             "started_at": "2026-09-12T12:00:00Z"}
    terminal = dict(report, status="not_reproduced", consumed=True,
                    usage={"input_tokens": 1000, "output_tokens": 100})
    for name, value in (("started.json", begin), ("result.json", terminal)):
        target = attempt / name
        target.write_text(json.dumps(value))
        target.chmod(0o600)
    retained = (attempt / "result.json").read_bytes()
    consumed = json.loads(tool_text(client.call("standards_dogfood_repair_status", args)))
    require(consumed["status"] == "consumed" and consumed["consumed"]
            and consumed["jobs"][0]["status"] == "not_reproduced",
            "repair status lost the terminal outcome or re-admitted its key")
    require((attempt / "result.json").read_bytes() == retained,
            "repair status rewrote terminal evidence")
    config["provider"]["token_command"] = str(root.parent / "outside-helper")
    path.write_text(json.dumps(config))
    tool_text(client.call("standards_dogfood_repair_status", args), error=True)
    tool_text(client.call("standards_dogfood_repair_status", dict(args, run=True)), error=True)
    return ["repair status reads actual failed suite without credentials or execution",
            "repair terminal outcome read back without repeated execution",
            "repair status confines embedded paths and rejects dispatch arguments"]


def discovery_checks(client, root):
    """Exercise local capability discovery plan, observation, readback and replay."""
    policy = {"version": 1, "rules": [{
        "key": "hiss:csharp", "title": "C# scanner",
        "kind": "scanner_extension", "matches": [".cs"], "analyzer": "hiss"}]}
    (root / "discovery-policy.json").write_text(json.dumps(policy))
    (root / "App.cs").write_text("class App {}\n")
    args = {"path": ".", "policy_path": "discovery-policy.json", "artifact_dir": "discovery-plan"}
    planned = json.loads(tool_text(client.call("standards_dogfood_discover", args)))
    require(planned["status"] == "planned" and not planned["complete"] and not planned["verified"],
            "discovery plan executed or claimed verification")
    plan_file = root / "discovery-plan/report.json"
    require(plan_file.is_file(), "discovery plan report was not written")
    args.update(stage="observe", artifact_dir="discovery-observed")
    observed = json.loads(tool_text(client.call("standards_dogfood_discover", args)))
    require(observed["status"] == "observed" and observed["complete"] and not observed["verified"],
            "discovery observation did not complete as unverified")
    report = json.loads((root / "discovery-observed/report.json").read_text())
    require(report["cases"][0]["status"] == "observed" and report["candidates"],
            "unsupported C# observation did not produce a review candidate")
    (root / "App.cs").unlink()
    (root / "app.go").write_text("package fixture\n")
    args["artifact_dir"] = "discovery-replay"
    replay = json.loads(tool_text(client.call("standards_dogfood_discover", args)))
    replay_report = json.loads((root / "discovery-replay/report.json").read_text())
    require(replay["status"] == "observed" and not replay_report["candidates"],
            "changed extension replay retained a stale candidate")
    return ["discovery plan stayed unverified and read back", "local observation retained candidate evidence",
            "changed extension replay removed the candidate"]


# The ruleset forge.RenderRepositoryRuleset renders for the default branch protection and a
# repository without workflows, which the audit fixture is: the audit compares content, so a
# placeholder no longer passes it. The emitted adoption fixture holds that rendering and
# emittedHookRenderings in internal/adopt pins it to the renderer, so a renderer change fails
# go test before it reaches this probe; a second literal here went stale silently (#1825).
FIXTURE_RULESET_PATH = (Path(__file__).resolve().parent.parent
                        / "internal/adopt/testdata/emitted/.github/rulesets/main.json")


def audit_fixture(root):
    """Write a minimal adopted repository under root for the audit check; return its profile source."""
    source = "id: framework\nname: Framework\n"
    digest = "sha256:" + hashlib.sha256(source.encode()).hexdigest()
    aggregate = hashlib.sha256(("profile:framework=" + digest + "\n").encode()).hexdigest()
    lock = {"version": 1, "pinned_version": "v1.0.0", "digest": "sha256:" + aggregate,
            "profiles": [{"id": "framework", "version": "v1.0.0", "digest": digest}]}
    files = {
        ".standards.yaml": 'version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\n',
        ".standards.lock": json.dumps(lock),
        ".config/archetypes/framework.yaml": source,
        ".config/labels.yaml": "version: 1\nlabels:\n  - name: test\n    color: '000000'\n",
        ".github/rulesets/main.json": FIXTURE_RULESET_PATH.read_text(),
        ".standards-baseline.json": '{"version":1,"total_infractions":0,"infractions":[]}\n',
    }
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return source


def audit_checks(client, root):
    source = audit_fixture(root)
    tool_text(client.call("standards_compile_context", {}))
    tool_text(client.call("standards_audit", {}))
    archetype = root / ".config/archetypes/framework.yaml"
    archetype.write_text(source + "description: changed\n")
    result = tool_text(client.call("standards_audit", {}), error=True)
    require("digest" in result.lower(), "audit did not detect changed pinned content")
    archetype.write_text(source)
    baseline = root / ".standards-baseline.json"
    recorded = baseline.read_bytes()
    violation = root / "violation.go"
    violation.write_text("package fixture\nfunc Broken() { panic(1) }\n")
    result = tool_text(client.call("standards_audit", {}), error=True)
    require("HISS" in result, "audit did not run invariant analysis")
    violation.write_text("package fixture\nfunc Broken() {" + "if true {" * 1100
                         + "panic(1);" + "}" * 1100 + "}\n")
    result = tool_text(client.call("standards_audit", {}), error=True)
    require("scan truncated" in result, "incomplete AST analysis was not rejected")
    require(baseline.read_bytes() == recorded, "audit changed the recorded baseline")
    violation.unlink()
    ruleset = root / ".github/rulesets/main.json"
    recorded_ruleset = ruleset.read_bytes()
    ruleset.unlink()
    missing_res = tool_text(client.call("standards_audit", {}), error=True)
    require("branch protection ruleset" in missing_res.lower() and "missing" in missing_res.lower(),
            "audit did not reject missing branch ruleset")
    manifest_path = root / ".standards.yaml"
    orig_manifest = manifest_path.read_text()
    manifest_path.write_text(orig_manifest + "adoption:\n  decline:\n    - branch-ruleset\n")
    declined_res = tool_text(client.call("standards_audit", {}))
    require("declined by adoption.decline" in declined_res.lower(),
            "audit did not honor accepted branch-ruleset decline")
    manifest_path.write_text(orig_manifest)
    ruleset.write_bytes(recorded_ruleset)
    restored_res = tool_text(client.call("standards_audit", {}))
    require("[PASS] Branch protection & merge ruleset" in restored_res, "restored branch ruleset did not verify")
    return ["valid fixture audit", "changed pinned content rejected",
            "invariant violation rejected", "incomplete scan rejected without baseline writes",
            "branch ruleset decline accepted and verified", "restored branch ruleset verified"]


def probe(binary, root, metadata):
    from dev_mcp import check_identity, server_command
    with RPCClient(server_command(binary, root)) as client:
        check_identity(client, metadata)
        response = client.request("tools/list")
        require("error" not in response, "tools/list failed")
        tools = response.get("result", {}).get("tools", [])
        require(0 < len(tools) <= 100, "empty or oversized tool inventory")
        names = [tool["name"] for tool in tools]
        required = {"standards_inspect_symbols", "standards_compile_context",
                    "standards_memory_recall", "standards_audit", "standards_transcript_ingest",
                    "standards_context_analyze", "standards_dogfood_suite", "standards_dogfood_schedule_status",
                    "standards_dogfood_repair_status", "standards_wishes_status",
                    "standards_wishes_update", "standards_client_capabilities",
                    "standards_issue_claim", "standards_issue_status", "standards_issue_release"}
        required.update({"standards_planning_validate", "standards_planning_prepare"})
        require(required <= set(names), "required tools are absent")
        inspected = tool_text(client.call("standards_inspect_symbols",
                                         {"path": "cmd/standards-mcp/main.go"}))
        require("runTransport" in inspected, "checkout inspection did not read the actual entry point")
    with tempfile.TemporaryDirectory(prefix="praetor-mcp-fixture-") as directory:
        fixture = Path(directory)
        with RPCClient(server_command(binary, fixture)) as client:
            check_identity(client, metadata)
            checks = fixture_checks(client, fixture) + audit_checks(client, fixture)
            checks += context_checks(client, fixture)
            checks += planning_checks(client, fixture)
            checks += failure_checks(client, fixture)
            checks += transcript_checks(client, fixture)
            checks += claude_transcript_checks(client, fixture)
            checks += suite_checks(client, fixture)
            checks += discovery_checks(client, fixture)
            checks += schedule_checks(client, fixture)
            checks += repair_status_checks(client, fixture)
            checks += wish_checks(client, fixture, tool_text, require)
            checks += client_capability_checks(client)
    return {"passed": ["source identity", "tool discovery", "checkout symbol read"] + checks,
            "tools": names, "mutations": "temporary fixtures only"}
