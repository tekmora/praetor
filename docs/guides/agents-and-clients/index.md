# Agents, clients and model routing

These guides cover how coding agents and their clients are wired to a governed repository:
lifecycle hooks, client and editor configuration, the context and transcript tools, and how
work is routed to a model.

Read [Agent lifecycle coverage](../agent-lifecycle.md) first: it separates the shared
repository policy from the client-specific adapters the other pages configure.

- [Agent lifecycle coverage](../agent-lifecycle.md): the shared Lefthook jobs and
  `AGENTS.md` context versus each client's native lifecycle adapter.
- [Context cache bands](../context-cache-bands.md): the head, config and tail markers in
  `AGENTS.md` that keep the compiled files a stable prompt prefix, and `--verify-stable`.
- [Agent hooks](../agent-hooks.md): the single `praetorctl hook <client> <event>` entrypoint
  and the native hook coverage of each client.
- [Issue claims](../issue-claims.md): `praetorctl issue claim`, `status` and `release` report
  which session works an issue and at which stage; the dispatch gate refuses an issue another
  live session holds.
- [Shared client configuration](../client-bootstrap.md): `praetorctl clients` projects the
  MCP server registry into client settings.
- [Client schemas](../client-schemas.md): the pinned upstream schemas every rendered client
  config and hook fixture is checked against, the types generated from them and the formats
  that have none.
- [Configurable backend connections](../client-connections.md): `praetorctl clients connect`
  applies one private deployment profile to that registry.
- [Repository-aware editor generation](../editor-capabilities.md): `praetorctl editors
  generate` and `verify`, and the repository capabilities both resolve.
- [Local context review candidates](../../context-optimizer.md): `standardsctl
  context-optimize` proposes smaller rules, skills and memory files for review.
- [Local transcript ingestion](../transcript-ingestion.md): `praetorctl harvest transcript`
  caches Antigravity and Claude Code transcript events privately.
- [Declared-task model routing](../../standards/model-routing-and-fanout.md): offline model
  selection with `praetorctl models route` from `.config/models/routing.yaml`.
- [Tribunus data sync](../../tribunus/data-sync.md): the data the Tribunus graph router
  needs before it can route work to a model.

## Keep tracked context within the selected clients

The `agent_clients` list in `.standards.yaml` selects which client files Praetor generates and verifies. To maintain a client file yourself, exclude its client from the list and commit the authored file. The editor-selection audit checks the indexed file for Praetor’s generated notice. If a generated file belongs to an excluded client, remove it from Git or select that client again. An explicit empty list selects no clients. Omitting the list selects every supported client.

Ordinary compilation preserves an authored file at a selected output path and reports a conflict. Explicit adoption can fold that file into the canonical instructions before generating its projection. Adoption reports a stale indexed projection for an excluded client as an action requiring review. A client’s size cap applies to selected projections. See [editor capabilities](../editor-capabilities.md#selecting-agent-clients).


The separate `editors` list selects IDE settings and does not select agent-context files.
