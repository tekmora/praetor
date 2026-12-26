# Architectural Decision Records (ADRs)

This directory documents all significant architectural and design decisions governing `cordanaLLM/praetor`. Each decision record captures the context, options considered, decisions taken, and lasting consequences for fleet engineering.

---

## Decision Lattice Index

| ADR ID | Title | Status | Date |
| :--- | :--- | :--- | :--- |
| **[ADR-0001](0001-universal-context-transpiler.md)** | Universal Multi-Agent Context Transpiler | **Superseded** by [ADR-0012](0012-current-delivery-runner-and-pipeline-state.md) | 2026-09-01 |
| **[ADR-0002](0002-highest-standard-wins-lattice.md)** | Highest-Standard-Wins Fleet Governance Lattice | **Accepted** | 2026-09-02 |
| **[ADR-0003](0003-canonical-engine-and-reverse-dogfooding-topology.md)** | Canonical Engine & Reverse-Dogfooding Topology | **Superseded** by [ADR-0012](0012-current-delivery-runner-and-pipeline-state.md) | 2026-09-03 |
| **[ADR-0004](0004-prefetch-dogfood-gating-pipeline.md)** | Ephemeral Worktree Gating & Ed25519 Exit-0 Receipts | **Superseded** by [ADR-0012](0012-current-delivery-runner-and-pipeline-state.md) | 2026-09-04 |
| **[ADR-0005](0005-cloudnative-oci-distroless-containers.md)** | Cloud-Native OCI Distroless Containerization | **Superseded** by [ADR-0012](0012-current-delivery-runner-and-pipeline-state.md) | 2026-09-05 |
| **[ADR-0006](0006-hierarchical-multi-tier-runner-matrix.md)** | Hierarchical Multi-Tier Runner Matrix | **Superseded** by [ADR-0012](0012-current-delivery-runner-and-pipeline-state.md) | 2026-09-06 |
| **[ADR-0007](0007-universal-frameworks-org-and-demand-deduplication.md)** | Universal Frameworks Hub & Demand Deduplication | **Superseded** by [ADR-0014](0014-operator-neutral-defaults.md) | 2026-09-07 |
| **[ADR-0008](0008-spec-driven-provider-integration.md)** | Spec-Driven Provider Integration | **Superseded** by [ADR-0018](0018-forge-drivers-repaired-in-place.md) | 2026-09-12 |
| **[ADR-0009](0009-structural-unification.md)** | Structural Unification Before Further Fix Waves | **Accepted** | 2026-09-12 |
| **[ADR-0010](0010-text-register-per-task.md)** | Text Register per Audience and Task Class | **Accepted** | 2026-09-17 |
| **[ADR-0011](0011-agent-client-wrapping-and-operational-rollout.md)** | One Hook Entrypoint, Plugin-First Client Wrapping, and a Governed Operational Rollout | **Accepted** | 2026-09-27 |
| **[ADR-0012](0012-current-delivery-runner-and-pipeline-state.md)** | Context Compilation, Gating, Delivery and Runner Routing as They Stand | **Accepted**; decision 4 **Superseded** by [ADR-0013](0013-container-image-and-helm-chart-delivery.md) | 2026-09-26 |
| **[ADR-0013](0013-container-image-and-helm-chart-delivery.md)** | Container Image and Helm Chart Delivery | **Accepted** | 2026-09-26 |
| **[ADR-0014](0014-operator-neutral-defaults.md)** | Operator-Neutral Defaults: Deployment Data Becomes Operator Configuration | **Accepted** | 2026-09-27 |
| **[ADR-0015](0015-interactive-figures-from-vendored-interfig.md)** | Interactive Documentation Figures from Vendored interfig | **Accepted**; amended by [ADR-0016](0016-figures-for-adopters.md) | 2026-09-27 |
| **[ADR-0016](0016-figures-for-adopters.md)** | Interactive Figures for Adopters Through a Managed Engine Family | **Accepted**; amended by [ADR-0018](0018-forge-drivers-repaired-in-place.md); section 2 **Superseded** by [ADR-0021](0021-figure-player-as-release-asset.md) | 2026-09-27 |
| **[ADR-0017](0017-generated-artefacts-in-pull-requests.md)** | Generated Artefacts in Pull Requests | **Accepted** | 2026-10-01 |
| **[ADR-0018](0018-forge-drivers-repaired-in-place.md)** | Forge Drivers Repaired in Place Instead of a Spec-Driven Provider Engine | **Accepted** | 2026-10-18 |
| **[ADR-0019](0019-released-surfaces-verified-from-shipped-artefacts.md)** | Released Surfaces Verified from Shipped Artefacts | **Accepted** | 2026-10-21 |
| **[ADR-0020](0020-forge-app-installation-tokens.md)** | Forge App Installation Tokens | **Proposed** | 2026-10-21 |
| **[ADR-0021](0021-figure-player-as-release-asset.md)** | Figure Player Bundle as an Engine Release Asset | **Accepted** | 2026-10-18 |
| **[ADR-0023](0023-dated-arrival-of-new-rules.md)** | Rules That Arrive With a Pin Update Are Dated in the Adopter | **Accepted** | 2026-12-26 |

---

## Lifecycle & Governance

1. **Immutable Numbering**: ADR identifiers are strictly monotonically increasing (`0001`, `0002`, ...).
2. **Deterministic Statuses**: Records transition through `Draft` $\rightarrow$ `Proposed` $\rightarrow$ `Accepted` $\rightarrow$ `Superseded`.
3. **Receipt Binding**: Any PR modifying or proposing an ADR requires an Ed25519 Exit-0 receipt signed by `standardsctl gate`.
4. **Immutable once Accepted**: an Accepted record's body is never edited. A decision that changed, or a claim that stopped being true, is corrected by a new record that supersedes it; the older record changes only its Status line, to `Superseded by ADR-NNNN` (ADR-0012 supersedes ADR-0001, 0003, 0004, 0005 and 0006 this way). One exception (ADR-0014 §7): replacing an operator-private identifier (a repository, organisation, host, path or account) with a neutral placeholder does not change a decision and is allowed in an Accepted or Superseded body, provided each redaction is listed with its date in a `Redactions` note at the end of the record. The rule is also stated in `.agents/skills/adr-scaffold/SKILL.md`.
