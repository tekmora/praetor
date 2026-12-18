# Controller checkout and the question tool

One checkout of a fleet is the controller's: it is the only place a session may ask the
operator through its client's structured question tool (`AskUserQuestion` for Claude Code,
`request_user_input` for Codex, `ask_user` for Gemini CLI). A session in any other checkout
gets a refusal that names the channel to use instead, so a question is never left in a tab
nobody reads. This page covers the setting that declares the controller checkout, how the
engine hands it to each client, what the hook refuses, and which clients cannot carry it.

## Set it up

1. Declare the checkout in your workstation settings document (host data, so the workstation
   layer only; see [effective policy](effective-policy.md#operator-settings)):

   ```yaml
   hooks:
     controller_checkout: /absolute/path/to/the/controller/checkout
   ```

   Declare the root of the repository: the hook compares git repository roots (below). A path
   that holds no repository, or lies inside one, can never match, so the controller's own
   session would be refused too. The projection still runs, and `controller-env verify` and
   every workstation install name the finding in the `notice` member of the JSON result.

2. Install or refresh the workstation as usual: `praetorctl workstation install --source <engine checkout> --workstation-config <document>`,
   or the scheduled `workstation install --if-stale` run ([workstation update](workstation-update.md)). Each run
   renders the variable `PRAETOR_CONTROLLER_CHECKOUT` into the user-level settings of every
   client that documents an environment setting, and reports every other client with the
   reason it was left out (`controller_env` in the JSON result). After editing the document,
   run `workstation install --source <engine checkout> --workstation-config <document>` once:
   the scheduled run reads the document the install manifest recorded, pinned by its digest,
   and stops at a mismatch with that command as the repair
   ([refresh](workstation-update.md#refresh-a-lagging-install)).

3. Check it without installing: `praetorctl clients controller-env verify`. It exits non-zero
   and reports `drifted` when a client's settings lack the variable. `plan` and `apply` take
   a new `--out` directory like `clients permissions` does (`plan` writes the candidate and
   changes nothing; `apply` keeps an exact backup).

Nothing here is edited by hand: the projection is the only writer, it keeps every other key
of the settings file, and a second run changes no byte.

## What the hook does

`praetorctl hook <client> pre-tool` reads `PRAETOR_CONTROLLER_CHECKOUT` when a session calls the
client's question tool (`internal/agenthook/controller_checkout.go`, `evaluateControllerCheckout`):

| Variable | Session's repository root | Result |
| --- | --- | --- |
| set | the same location as the variable (both resolved through symlinks, then compared by file identity: folders whose names differ only in case are two checkouts where the file system keeps case apart, such as Linux or a case-sensitive macOS volume, and one where it folds case, such as Windows or the default macOS volume) | allowed |
| set | any other root, no repository, or an unresolvable root | refused |
| set | the value is not an absolute path | refused |
| unset | any | allowed; where the checkout holds `.config/fleet-topology.yaml` (the fleet marker, `config.FleetTopologyFile`) the allow carries a notice naming the missing variable |

A refusal names no path and carries no error text from the file system: a declaration or root
that cannot be resolved (a symlink loop, a failed lookup) gives the fixed reason
`checkout comparison failed` or `repository root unresolved`. It names the destination from
`PRAETOR_SESSION_ASK_HINT` when that is set (cleaned and capped as for
[worker sessions](agent-hooks.md#worker-session-question-refusal)), else sends the question as
an ASK or DECISION line to the controller:

```text
[BLOCKED BY HISS] question tool <tool> refused: checkout differs from PRAETOR_CONTROLLER_CHECKOUT; send questions as ASK or DECISION lines to controller
```

The `stop` event follows the same comparison (`confineSessionRole`, same file), in governed
repositories only: the stop row skips a repository without `.standards.yaml`, so a non-worker
session in an ungoverned repository gets no stop-time channel message (the question-tool refusal
above still applies there, because it runs before the governed-root skip). The check reads the
final message the client hands its stop hook, so it reaches Claude Code, Codex and Gemini CLI
only. The Antigravity stop payload carries no message text, so in a governed checkout its
prose-question check is a stated skip (`agy stop payload carries no final message, prose
questions not judged`); the same stop row still denies on unresolved review threads of the
session's own pull requests (`internal/agenthook/stop_reviews.go`), and in an ungoverned
checkout it skips the whole row (`workspace not governed`). The check also runs only where the
client's stop row is registered, and adoption registers pre-tool rows only
(`internal/adopt/agent_hooks.go`), so a client without a registered stop row gets no stop-time
check at all. A closing prose question from one of the three, in a governed checkout other than
the controller's, is denied once with the same channel and not the question tool, which that
checkout refuses:

```text
[BLOCKED BY HISS] checkout differs from PRAETOR_CONTROLLER_CHECKOUT: final message asks operator in prose; send questions as ASK or DECISION lines to controller, or restate without question mark
```

The controller root and an unset variable keep the steering toward the question tool, and the
check stays block-once (`internal/agenthook/stop_question.go`).

A worker session (`PRAETOR_SESSION_ROLE=worker`) keeps its own refusal first. Every other tool
call is unaffected, and a session whose variable is unset keeps its tool exactly as before.
The check runs in the pre-tool row that already selects the question tool, so it needs no new
registration, and it also applies outside a governed repository.

## Which clients carry the variable

Verified on 2026-12-18 against each client's documentation, source or installed `--help`. Only a
user-level setting that the client's hook processes inherit counts.

| Client | Carries it | Finding | Source |
| --- | --- | --- | --- |
| Claude Code | yes, hook inheritance inferred | `~/.claude/settings.json` (moved by `CLAUDE_CONFIG_DIR`), member `env`. The settings reference section `env` says: "Set environment variables for every session and for the subprocesses Claude Code starts from it" (its summary table words it shorter: "for every session and its subprocesses"). No Claude page says a hook command sees the variable; the env vars reference lists hooks among "the subprocesses Claude Code starts" (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`), so that a hook inherits it is an inference, not exercised under the real client | [settings reference, env](https://code.claude.com/docs/en/settings-reference.md); [env vars](https://code.claude.com/docs/en/env-vars.md); Claude Code 2.1.352 |
| Codex | no | `config.toml` has no key that sets the Codex process environment. `shell_environment_policy.set` reaches the subprocesses of model shell tools only, and a command hook has no `env` field and runs with the environment snapshot of the Codex process | [config reference](https://learn.chatgpt.com/docs/config-file/config-reference); `codex-rs/protocol/src/hooks.rs`, `codex-rs/hooks/src/registry.rs` and `engine/command_runner.rs` on `main`; codex-cli 0.169.1 not exercised |
| Gemini CLI | no | The settings schema has no user-level environment member (`env` exists on MCP servers and in a repository hook registration only). The `.env` file in the `.gemini` folder of the home directory is read only when no nearer `.env` file (project or `.gemini` folder) exists and the workspace is trusted, and it is a dotenv file, not a settings member | `packages/cli/src/config/settingsSchema.ts`, `settings.ts` (`findEnvFile`), `packages/core/src/hooks/hookRunner.ts` on `main`; not installed here |
| Antigravity | no | `settings.json` documents no environment key, and hooks never load from it | [settings](https://antigravity.google/docs/settings); agy 1.6.0 |
| opencode | no | The config schema has no top-level environment key; `env` exists only on provider, MCP, LSP and formatter entries | [config schema](https://opencode.ai/config.json); not installed here |
| Cline, Continue, Kilo | not assessed | the engine registers no question-tool hook for them | `internal/agenthook/registrations.go` |

A client that does not carry the variable keeps the unset behavior above: its question tool
stays allowed. For Codex and Gemini CLI, which do register the question-tool hook, export
`PRAETOR_CONTROLLER_CHECKOUT` in the environment that launches the client (a launcher or
service unit); the engine does not write it for them because no documented settings file
reaches their hooks. The table is data (`ControllerEnvSupports` in
`internal/clientsetup/controller_env.go`): when a client documents such a setting, add its row
and merge function there, and the projection, the report and `controller-env verify` pick it up.

## Reference

- Setting: `hooks.controller_checkout`, a clean absolute path, workstation layer only,
  empty (the default) declares none and writes nothing (`internal/config/operator_schema.go`).
- Writer: `clientsetup.PlanControllerEnv` merges strict JSON through the same `clientjson`
  surgery as the MCP projection: other members and variables keep their bytes, an equal value
  returns the original bytes, a different value of this variable is replaced, JSONC and
  duplicate keys are refused, and a candidate over the 1 MiB input limit is refused, so a
  second plan over a candidate always returns the same bytes (`internal/clientsetup/controller_env.go`).
- Publication: the snapshot, backup, compare-and-swap replacement and readback of
  `clients apply`; a changed file keeps its backup below `<install manifest directory>/controller-env/<UTC time>/<client>/`,
  and a run that changes nothing leaves nothing behind (`cmd/standardsctl/client_controller_env.go`).
  `--out` must be a new directory that is not the client's settings file, does not hold it and
  does not lie inside it, judged by the one overlap check of every client publication
  (`separatedClientPublicationPaths`): on locations resolved through symlinks, then by file
  identity (`util.OverlapsOnDisk`), so a bind mount of the settings folder counts, an absent
  settings file named in another letter case counts as the settings file, and so does one named
  through another Windows volume name (a drive made by `subst`, a mapped network drive), because
  a different volume name is no proof of separation. An overlap is refused
  before anything is created, so no folder appears at the settings path.
  The read contract of `clients apply` holds: a settings file that is a symlink or not UTF-8
  text is never read into a plan or replaced. The same holds for the folder that holds it
  (`~/.claude` as a symlink). The exit code depends on the cause. A symlink is a stated
  refusal: `clients controller-env` reports the client as `failed` with a non-zero exit, while
  a workstation install or refresh lists it as `refused`, with the manual step of its case in
  the row's `detail` (`symlinkedSettings` tests the settings file and the folder that holds
  it, no component above them), and keeps the exit code of the install: a host that keeps its
  settings behind a symlink is a stated decision, not a failing schedule. For a symlinked
  settings file, set the variable in the `env` member of the file the symlink points to, or
  replace the symlink with a regular file holding that content. For a symlinked folder (`~/.claude`),
  set it in `settings.json` inside the folder the symlink points to, or replace the symlink with a
  regular folder holding `settings.json`; a regular file in the place of the folder would leave no
  `settings.json` behind. A file
  that is not UTF-8 text is a failed read on every path: the row is `failed` with the read
  error in `detail` (`observe settings: source must be UTF-8 text without NUL bytes`), the
  report still prints, and `clients controller-env`, a workstation install and a refresh all
  exit non-zero, because a damaged file is not a decision.
- Known gap: the hook runs only where its rows are registered. Adoption registers the
  question-tool row per repository ([agent hooks](agent-hooks.md#worker-session-question-refusal)), so
  a checkout that has not adopted it keeps the tool. Because adoption registers pre-tool rows only,
  the stop row, and with it the stop-time prose-question check, runs only where the stop row is
  registered some other way, as the hook files of this repository do for Claude Code, Codex and
  Gemini CLI.
- Tests: `TestControllerCheckout_Negative_OtherRootRefused`, `TestControllerCheckout_Positive_ControllerRootAllowed`,
  `TestControllerCheckout_Boundary_UnsetChangesNothing`, `TestControllerCheckout_Boundary_FleetMarkerNamesMissingVariable`,
  `TestControllerCheckout_Negative_UnresolvableRefusalNamesNoPath`, `TestDeclarationNotice`,
  `TestSameCheckout`, `TestSameCheckout_Positive_SymlinkAliasIsTheSameCheckout`,
  `TestSameCheckout_Boundary_CaseFollowsTheFileSystem`, `TestControllerCheckout_Negative_CaseDistinctCheckoutIsAnotherCheckout`
  (`internal/agenthook/controller_checkout_test.go`);
  `TestControllerCheckout_Negative_StopOutsideNamesChannelNotTool`, `TestControllerCheckout_Positive_StopAtControllerRootOrUnsetKeepsSteering`,
  `TestControllerCheckout_Boundary_StopInUngovernedRepositoryIsNotJudged`
  (`internal/agenthook/controller_checkout_stop_test.go`);
  `TestPlanControllerEnv_Positive_WritesVariableAndKeepsForeignKeys`, `TestPlanControllerEnv_Positive_SecondRunIsByteIdentical`,
  `TestPlanControllerEnv_Negative_UnsupportedClientsNameTheirFinding`, `TestPlanControllerEnv_Boundary_CandidateStaysWithinInputLimit`
  (`internal/clientsetup/controller_env_test.go`);
  `TestClientControllerEnv_Positive_PlanApplyVerify`, `TestWorkstationRefresh_Positive_ReconcilesControllerEnvironment`,
  `TestClientControllerEnv_Negative_OutOverlappingSettingsIsRefusedBeforeCreation`, `TestLazyControllerEnvOut_Negative_OverlapIsRefusedBeforeCreation`,
  `TestClientControllerEnv_Negative_SymlinkedSettingsStayRefused`, `TestWorkstationInstall_Negative_SymlinkedSettingsAreStatedNotFailed`,
  `TestReportWorkstationInstall_Boundary_ExpiredInstallDeadlineStillReconciles`, `TestControllerEnv_Boundary_DeclaredPathWithoutRepositoryRootIsNamed`
  (`cmd/standardsctl/client_controller_env_test.go`).
