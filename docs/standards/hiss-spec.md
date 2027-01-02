# The High-Integrity Systems Standard (HISS)

The definitive formal specification for deterministic software engineering and autonomous agent governance in every repository Praetor governs.

The High-Integrity Systems Standard (HISS) defines 21 invariants across four governing families.
The invariants below are policy requirements. Their implemented coverage and
remaining proof gaps are recorded in the [HISS refinement audit](../research/hiss-rule-refinement.md);
a passing scanner does not establish every invariant for every language.

```figure
hiss-taxonomy
```

---

## 1. Mathematical Formalism & Core Invariants

### HISS-01: Acyclic Control Flow (Banned Recursion)

Call graphs must form a Directed Acyclic Graph (DAG):
$$G = (V, E), \quad \forall v \in V, \, (v, v) \notin E^*$$
Direct and mutual recursion are strictly prohibited in production runtimes. All iterative algorithms must use bounded stacks or explicit iteration.

### HISS-02: Bounded Loops & Mandatory I/O Timeouts

Every loop construct must possess a compile-time statically verifiable scalar upper bound:
$$\forall \text{loop} \, L, \quad \exists N_{\max} \in \mathbb{N} \quad \text{s.t.} \quad \text{iterations}(L) \le N_{\max}$$
Unbounded `for {}` or `while (true)` loops without static counter termination are rejected. All network and filesystem I/O operations must accept and enforce explicit `context.Context` deadlines.

A Go context without a deadline is accepted in four exact shapes that perform no unbounded I/O
with it; the [rule matching reference](hiss-rule-matching.md#go-hiss-02-context-deadlines-and-the-shapes-it-accepts)
lists the evidence and the near misses each one still reports:

- **Lifecycle-owned:** a `context.WithCancel` context used in the start function of a framework
  hook whose stop function cancels it (`fx.Hook` `OnStart` and `OnStop`), as `main.main` owns the
  process lifetime. The cancel function may be stored in a variable or a field before the stop
  function calls it.
- **Sinks:** the `log/slog` functions and `*slog.Logger` methods that take a context only for its
  values, and a `select` whose cases only send to or receive from channels.
- **Callee-bounded:** a function of the same module that derives `WithTimeout` or `WithDeadline`
  from the context before any other use, followed up to four calls deep.
- **Ignored by a third-party constructor:** an allow-listed function, such as the OTLP gRPC
  exporter constructors, at the versions whose source was read, as the module's `go.mod` states.

A new shape is proposed in an issue that names the exact shape, its evidence at a named version,
and a near miss the rule must keep reporting; it lands as one table entry with a negative and a
positive fixture.

### HISS-03: Zero Frame Malloc (Deterministic Memory)

Hot simulation loops and rendering ticks (e.g. 60Hz/120Hz pipelines) must maintain zero dynamic heap allocations:
$$\Delta \text{HeapAlloc}_{\text{tick}} = 0$$
Memory must be pre-allocated during subsystem initialization. Any dynamic heap allocation detected during a frame loop causes immediate test failure.

### HISS-04: Complexity Bounds & Modular Sizing

Functions must remain strictly bounded in complexity and scope:

| Metric | Upper Bound | Enforcement Tool |
| :--- | :--- | :--- |
| **McCabe Cyclomatic Complexity** | $\le 10$ | `gocyclo` / `clippy` / `semgrep` |
| **Cognitive Complexity** | $\le 15$ | `gocognit` / `sonar` |
| **Function Length** | $\le 60$ LOC | AST Scanner |
| **Executable Statements** | $\le 50$ Statements | Compiler AST |

**Function Length** is measured over the body: from the line carrying the opening brace to the line carrying the closing brace, both counted. The signature is not part of the measurement, so a definition written `int f(void)` / `{` on two lines is exactly as long as the same definition written `int f(void) {` on one, and a signature wrapped across a long parameter list -- the ordinary shape of a GPU kernel -- adds nothing to the count. A brace-delimited scanner may still recognise a function from its signature line, which is how it names one whose brace is elsewhere; recognition and measurement are separate. Reformatting must never move a function across the cap.

### HISS-05: Variable Scoping

Identifiers must be declared in the smallest lexical scope that serves them:

- Narrow lexical scoping prevents accidental variable shadowing and state leakage.
- Variables should be declared immediately before their first use.
- Status: advisory until an executable AST scope analyzer is attached.

### HISS-06: Bounded Concurrency

Worker pools, concurrent routines, and parallel fan-out must declare an explicit scalar upper bound:

- Goroutine pools and thread spawning must specify a maximum concurrency capacity.
- Unbounded queue workers or unbounded concurrency patterns are banned.
- Status: advisory; race-detector tests verify absence of data races but do not verify pool bounds.

---

## 2. Memory Safety, Error Handling & Static Verification

### HISS-07: Checked Errors & Zero Unwrap

Production software must never panic or unwrap:

- Total ban on Rust `.unwrap()` and `.expect()` in non-test code.
- Total ban on unchecked Go error returns (`_ = doSomething()`).
- All error flows must handle the error or wrap it with domain context.
- Abort policy: library code returns an error instead of ending the process. The scanner reports
  Go `panic` and `os.Exit`; Rust `panic!`, `todo!`, `unimplemented!`, `unreachable!`,
  `process::exit` and `process::abort`; and Python `sys.exit`. Tests and binary entry points may
  abort: Go `main.main`, a top-level Rust `fn main`, and the Python `if __name__ == "__main__":`
  block or top-level `def main`. The assert family and exit wrappers such as `log.Fatal` are
  recorded as gaps in [`.config/hiss/coverage.yaml`](https://github.com/cordanaLLM/praetor/blob/main/.config/hiss/coverage.yaml), not
  enforced.
- Go `panic(http.ErrAbortHandler)` is allowed anywhere: `net/http` documents it as the way a
  handler aborts its response, and the server recovers it. Only the exact `net/http` sentinel
  counts; [rule matching](hiss-rule-matching.md#go-the-nethttp-abort-sentinel) lists the shapes.

### HISS-08: Static Determinism & Banned Functions

Dynamic runtime code evaluation is strictly banned:

- Total ban on `eval()`, `exec()`, and dynamic string compilation.
- Total ban on insecure C runtime functions (`gets`, `strcpy`, `sprintf`).
- A process signal needs a target bounded above 1 (`killpg`, `kill(-pid)`, Go `syscall.Kill`, `unix.Kill`, Node `process.kill(-pid)`). Signal calls to a process group or process must verify the target exceeds 1 or is guarded earlier in the scope.
  - Python guard shape: `if not isinstance(pgid, int) or isinstance(pgid, bool) or pgid <= 1 or pgid == os.getpgrp(): <refuse>`
  - Go guard shape: `if pid <= 1 || pid == os.Getpid() || pid == syscall.Getpgrp() { <refuse> }`
  - JavaScript / TypeScript guard shape: `if (child.pid <= 1) <refuse>`

### HISS-09: Reference Safety & Mandatory Safety Proofs

Unsafe pointer arithmetic and memory dereferencing require explicit rationale:

- Any `unsafe` block must be preceded by an explanatory `// SAFETY:` comment proving invariants.
- In Rust the comment may stand directly above the statement holding the block, and an `unsafe fn`
  declaration documents its callers' contract in a rustdoc `# Safety` section or a `// SAFETY:`
  comment.
  [Rule matching](hiss-rule-matching.md#rust-where-a-safety-proof-attaches) lists the accepted shapes.
- Missing `// SAFETY:` comments trigger immediate AST check rejection.

### HISS-10: 5-Layer Zero-Warnings Cascade

Warnings are treated as fatal errors across all operational layers:

1. **IDE Layer**: Real-time language server diagnostics (`standards-lsp`).
2. **Pre-Commit**: Fast local Git hooks (`lefthook`).
3. **Pre-Push**: Local test suite and branch audit.
4. **CI Layer**: Multi-platform status checks.
5. **Pre-Apply**: Admission controllers and deployment webhooks.

- `praetorctl audit` and the MCP `standards_audit` read the CI layer's build lanes: every
  workflow command that compiles C, C++, Rust or Go code must carry its toolchain's
  warnings-as-errors form (`-Werror`, `/WX`, `CMAKE_COMPILE_WARNING_AS_ERROR`, `meson setup
  --werror`, `-D warnings` or a `[lints]` deny for Cargo, a `go vet` step and, with cgo files,
  `CGO_CFLAGS: -Werror`), and a lane without it fails the audit
  ([Build-warnings gate](../guides/build-warnings.md)). The gate reads workflow files, the root
  `Cargo.toml`'s `[lints]` and which sources the repository holds; what a make target, script or
  other build file runs is not read.
- A lane that cannot use the form yet is declared in the manifest's exceptions list (rule
  `HISS-10`, the workflow, a reason and an expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days)); an expired entry fails
  like a missing one.

---

## 3. Supply Chain, Fleet Governance & Testing

### HISS-11: Hermetic Supply Chain

Every dependency manifest must be cryptographically pinned:

- Pinned lockfiles mandatory (`go.sum`, `Cargo.lock`, `pnpm-lock.yaml`).
- Zero floating tags (e.g. `:latest`) in container deployments.
- `praetorctl audit` and the MCP `standards_audit` scan `Dockerfile` / `Containerfile` `FROM`,
  compose, Kubernetes and Helm `image:`, GitHub Actions `jobs.<id>.container`,
  `jobs.<id>.container.image`, `jobs.<id>.services.<name>.image` and `jobs.<id>.steps[].uses`
  starting with `docker://` (`internal/ghworkflow.Parse`), `devcontainer.json` `image`, and fully
  qualified container image string literals in source files (`internal/supplychain.ScanImageRefs`),
  failing on any resolvable reference lacking an `@sha256:` digest pin unless recorded in
  `.standards-baseline.json` (`rule_id: "HISS-11"`, via `praetorctl baseline --record-image-refs --reason "<why>"` or recorded
  once at adoption) or excused by a live `HISS-11` entry in `.standards.yaml`. References whose
  registry host is `invalid` or ends in `.invalid` (RFC 2606) are ignored, and so are source literals
  of the form `localhost/<repo>:<tag>`, the name of an image built on the machine, and the picture of
  a link preview: `image: PICTURE` on a line of its own at `extra.link_preview` of a `mkdocs.yml` or `mkdocs.yaml`, where PICTURE is an
  address or a path without a space or a colon and ends in `.avif`, `.gif`, `.jpg`, `.jpeg`, `.png`, `.svg` or `.webp`; unresolvable references
  (template expressions, build arguments, shell variables, `@NAME@` substitution tokens, or an
  unparseable workflow) and links that leave the repository, which are never followed, are reported
  via `[INFO]` with their count and sample locations and are not judged as blocking violations.
- SLSA provenance at the declared `supply_chain.slsa_level` and Sigstore Cosign signatures on all
  released binaries.
- `praetorctl audit` and the MCP `standards_audit` measure the SLSA Build level, cosign signing
  and SBOM generation the release workflows can produce, and fail when the policy declares more
  ([How the audit measures the SLSA level](../guides/releasing.md#how-the-audit-measures-the-slsa-level)).
  The measurement reads workflow files only; published attestations are not checked.
- A gap the release workflows cannot close yet is declared in the manifest's exceptions list (rule
  `HISS-11`, the workflow the measurement read, a reason and an expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days)): the
  audit prints it with the declared and measured values and passes until the entry expires, and
  an expired entry fails like a missing one
  ([Declaring a gap](../guides/releasing.md#declaring-a-gap)).

### HISS-12: Secret Leak Prevention

Zero credentials in Git history:

- Automated secret detection (`make secrets` / `praetorctl security secrets`) scans full repository history inside `verify-all`.
- History scans must inspect merge commits using `--log-opts="--ignore-missing --full-history --branches --tags --remotes=origin -m <commit of HEAD> --"` because default `git log -p` omits patches for merge commits (all that the repository's own branches, tags, `origin` remote refs and `HEAD` reach; refs of any other remote are no starting point, so a commit that only they reach belongs to that repository's own scan, unless `HEAD` stands on it). A `HEAD` without a commit is left out; where git cannot resolve `HEAD`, the scan ends without a verdict.
- API keys, private certificates, and credentials must never be committed.
- The scaffolded `.gitleaks.toml` extends the gitleaks defaults, which name GitHub and GitLab tokens, with rules for the forge token shapes the defaults lack: a Gitea or Forgejo access token (40 lowercase hex) assigned to a name that says so, sent in an `Authorization: token` header, or written as the password of an https URL (`templates/native/.gitleaks.toml.tmpl`, `TestScaffoldedGitleaksConfigDetectsForgeTokens`). The generic rule's entropy threshold misses a low-entropy token, and a 40-hex git object id stays quiet.
- Secret scan exemptions must be declared in `.standards.yaml` with `rule: HISS-12`, target `path`, `tool` (the gitleaks rule id, e.g. `generic-api-key`), optional finding `fingerprint`, mandatory ISO-8601 `expires` date, and rationale in `reason`.
- A HISS-12 `path` may name a file that exists only in history (a secret removed from the tree but not from the log). The audit's exceptions check does not require it in the tree: the secret gate judges the entry against the scanned history and fails an entry no finding uses (`cmd/standardsctl/audit_exceptions.go`, `TestAuditExceptionTargets_SecretsHistoryPath`).
- An expired exemption excuses nothing; an exemption that excuses no findings fails the gate ("excuses no finding: remove it"). Undated exemption files such as `.gitleaksignore` are prohibited.

### HISS-13: Monotonic Debt Ratchet

Total recorded infractions never grow against the committed baseline:

- An increase in technical debt requires a deliberately recorded rationale.
- Evaluated against `.standards-baseline.json` by `praetorctl baseline --verify` (read-only), `praetorctl audit` and the gate's HISS stage.
- A recorded infraction is identified by its rule, its file and the function that holds it (or, outside a function, the text of its line), never by its line number, so code that only moves stays baselined ([A baseline entry survives a line shift](../guides/adoption-verification.md#a-baseline-entry-survives-a-line-shift)).
- A rejection still fails when a check added after the baseline was recorded finds debt in unchanged code, but it attributes those findings to the check, not to the change, and names the deliberate re-record ([A HISS rejection names the violations](../guides/adoption-verification.md#a-hiss-rejection-names-the-violations)).

### HISS-14: Append-Only ABI & Migration Footers

Public application binary interfaces must evolve safely:

- Public APIs are append-only.
- Any breaking change requires a conventional commit breaking indicator (`!`) and a mandatory `Migration:` footer documenting upgrade instructions.

### HISS-15: 3D Test Discipline

All public methods require three-dimensional test coverage:

1. **Positive Tests**: Assert correct results under valid operational inputs.
2. **Negative Tests**: Assert correct error returns under invalid inputs.
3. **Boundary Tests**: Assert correct handling at numeric, string, and buffer limits ($0, 1, N_{\max}$).
4. **Clean Rule**: Any file modified in a pull request must have all historical debt resolved.

### HISS-16: Agentic Fleet Governance & Server-Side Enforcement

Agent instructions originate from a single canonical source (`AGENTS.md`):

- All vendor harnesses (`CLAUDE.md`, Cursor rules, Copilot) are compiled via `standardsctl compile-context`.
- Every line outside a `## <Vendor>` heading is shared by all targets. A `## <Vendor>` section (`Claude Code`, `Cursor`, `GitHub Copilot`, `Windsurf`, `Gemini`, `Codex`) compiles into that target alone and is removed from the other five, so one agent's guidance never reaches another.
- Authoritative verification executes inside non-root ephemeral sandboxes with cgroup limits and default-deny egress.
- The "## Text Register" block in AGENTS.md is generated from the `register:` section of `.standards.yaml` by `standardsctl compile-context` and verified by `--verify`; hand edits between its markers are reported as drift. Repository conventions such as a changelog fragment lane render only where `register.conventions` states them or the repository keeps a `changelog.d/` directory that holds a file ([Text register](../guides/text-register.md#repository-conventions)).

---

## 4. Agent Operations & Replayable Evidence

### HISS-17: State Ledger Discipline

Every agent turn maintains the local `.workingdir` ledger rather than re-deriving state from scratch:

- Turn start reads `praetorctl state status` (a bounded summary) and the open tasks in `.workingdir/OPEN.md`; the whole `.workingdir/STATE.md` is never read at turn start.
- In-flight work is tracked via `standardsctl state task add` / `complete` / `archive`, never held only in an agent's own working memory.
- Turn end runs `standardsctl state sync .`, which records working-tree status, dirty count, open tasks and a cryptographic state hash into `STATE.md`.
- The whole `.workingdir` directory is private and Git-ignored; reviewed, sanitized material is published under `docs/` instead.

### HISS-18: Diff-Aware CI Efficiency

CI pipelines evaluate the git diff before choosing which gates to run:

- `standardsctl ci filter` classifies a change and exports the gates it requires.
- A docs-only or session-state-only change skips the heavy race detector and security suites; every other change keeps full invariant coverage.
- The filter fails closed. A file kind no classifier recognises (an extensionless script, a Dockerfile, a template) counts as configuration and runs tests, linters and security. A dependency or build manifest (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `pom.xml`, a `Makefile`, `tsconfig*.json`, `CMakeLists.txt`, and the pip `requirements*` and `constraints*` files ending in `.txt` or `.in`) is configuration, not documentation, even under `docs/` (`TestBuildManifestTextIsConfiguration`, `TestDependencyManifestUnderDocsIsConfiguration`). An unresolvable base ref or an unreadable manifest runs the full matrix. Every file `compile-context` writes counts as agent text and runs the HISS-16 context check. Agent text also selects the documentation gates (`run_docs`), because the Markdown gate and the credits gate read it (`TestCreditsGateInputsSelectTheCreditsGate`; `internal/cifilter/filter.go`, `internal/cifilter/cifilter_test.go`).
- Code is every extension the HISS scanner reads (`hiss.SupportsExtension`: C, C++ with `.h`, `.hpp` and `.hh` headers, Objective-C++ `.mm` read by the C/C++ rules, CUDA, HIP, Go, Python, Rust, JavaScript, TypeScript, Svelte and shell scripts with `.sh` or `.bash`; `.m` is listed as unscanned objective-c where a marker shows the repository is Objective-C), plus Java, Dart, Protocol Buffers, Zig and shading-language sources: GLSL (`.glsl` and the glslang stage suffixes such as `.vert`, `.frag`, `.comp`), HLSL, WGSL and Metal. A code change runs tests, linters and security without context sync. Files under a `test/`, `tests/` or `benches/` directory at any depth, such as a Cargo crate's `tests/`, are tests; the directory names no file kind, so a script or fixture there still fails closed (`internal/cifilter/kinds_test.go`). A file the scanner claims only from its contents (an extensionless script, a systemd unit, an Ansible playbook) is not code here: a diff classifier reads paths, not bytes, so it keeps failing closed or classifying as configuration (`TestUnclassifiedFileKindsRunHeavyGates`).
- `overrides.ci` in `.standards.yaml` governs the filter. Setting `diff_aware_filtering: false` runs the full matrix for every change; setting `skip_heavy_gates_on_docs_or_state: false` runs it for docs-only and state-only changes. A manifest without the block keeps both on; a declared block reads an omitted key as `false`. `ci filter --config` names another manifest (`internal/config/config.go` `EffectiveCI`, `internal/cifilter/changed_files_test.go`).
- Platform Neutrality pull requests select affected steps and Go packages through the hook selector; protected-branch pushes and manual dispatch retain the full three-platform run. Every scoped skip states its reason and the log counts changed paths ([Platform Neutrality scope](../guides/workflow-triggers.md#platform-neutrality-pull-request-scope)).
- A gate that is skipped by classification is distinct from a gate that fails: the filter's decision is itself part of the recorded evidence.
- `praetorctl audit` and the MCP `standards_audit` read the repository's own workflow triggers and report, as `[WARN]` lines naming the file and line, a `push` that runs on every branch, a pull request job that runs its work on a draft, and a job that skips a draft with a job-level condition or through a need held back on the draft. The accepted shape is the hosted gates' (`internal/ghworkflow/hostedgate.go`). Findings warn rather than fail because this rule's failure action rejects nothing. A workflow that must run everywhere is declared in the exceptions list (rule `HISS-18`, its path, a reason and an expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days)) ([Workflow trigger audit](../guides/workflow-triggers.md)).

### HISS-19: Reuse Before Writing

One behavior has exactly one implementation:

- Before writing a function, config loader, parser or command, the repository is searched for the capability first; an existing implementation is extended or called rather than reimplemented.
- Configuration formats are held to the same rule: a second config system beside an existing loader is the same defect, because the two silently drift apart.
- `praetorctl dedupe scan .` enforces this with function-level clone and utility-sprawl detection, run by `make dedupe` inside `verify-all`. Any clone *or* sprawl finding fails the scan: a finding the verdict does not carry is a finding nobody resolves. In an adopted repository the sprawl check requires one git helper per repository and names that helper; inside the engine it names the audited internal/util helpers.
- The native AST scan reads Go only. Polyglot code clone detection across other languages (C, C++, CUDA, Python, Rust, shell, YAML workflows, and other non-Go sources) is delegated to the pinned clone detector `jscpd` 5.4.2 (`tools/jscpd/package.json`). The detector binary is resolved from `PRAETOR_JSCPD_BIN` when set, else `jscpd` on `PATH`, verified under a 10s context timeout to output exactly `jscpd 5.4.2`; if unavailable or mismatched when foreign files are present, the foreign scan is skipped with the reason recorded in `ForeignSkipped` and the gate fails closed (`Passed: false`, CLI exits nonzero for both human text and `--json`; order `engine-dedupe-jscpd-skip-fails-closed-20261027`). Install pinned jscpd via `npm ci --prefix tools/jscpd --ignore-scripts --no-audit --no-fund` or run `make dedupe`, which provisions pinned jscpd automatically. Cross-root clone detection is supported via `--across DIR` (repeatable), passing all roots to one `jscpd` run and retaining groups spanning multiple roots plus groups in the main root. Languages scanned by `jscpd` enter `ForeignScanned`; `Not Scanned` (`Unscanned`) names only non-generated foreign languages the foreign scan did not read (for example when `jscpd` was skipped), and `partial: Go sources only` remains set only while `Applicable` is true and `Unscanned` is non-empty. Unexcused foreign duplicate groups are listed under `Foreign Duplicate Blocks` and fail the scan like native clone groups (`Passed: false`, CLI exits nonzero); excepted groups move to `ForeignExcepted` and do not alter `CleanlinessScore`; a group, native or foreign, that lies only in engine text moves to `Managed` or `ForeignManaged` and is fixed in the engine (next item). Contiguous clone spans within a file are merged so one contiguous span counts as one copy, while distinct repeat occurrences remain separate locations. Each foreign group's `hash` incorporates the language, the SHA-256 digest of each duplicated `fragment`, the root-normalized names of its files, and for each file the number of copies and of their lines, but no line numbers. So an edit above a copy keeps the hash, unless it parts two copies that stood right below each other, and main-root groups keep it with or without `--across` roots, while a changed text, another file and one copy more in the same file give a new one (`TestForeignExceptionHoldsForItsCopiesAlone`). Groups with the same text in the same files are one group. Existing foreign clone groups carry group-scoped HISS-19 exceptions whose `fingerprint` prefixes the group's reported `hash`, name one participating file per entry, and declare a category expiry so a new duplicate in that file without a matching fingerprint still fails the gate (order `engine-dedupe-foreign-gated-161-20261122`), or entries of the generated `.dedupe-exceptions.json`, which also hold the number of places in the file ([generated foreign-copy exceptions](../guides/clang-tidy-coverage.md#generated-foreign-copy-exceptions)). `Applicable` and `CleanlinessScore` measure Go AST functions only (`Applicable: false`, `CleanlinessScore: 0` when no Go sources exist), whereas `Passed` and the CLI exit code still enforce the foreign duplicate and stale-exception verdict whenever `jscpd` scans foreign sources; only a repository with neither Go nor scanned or skipped foreign sources receives no verdict at all (`internal/dedupe/dedupe.go`, `cmd/standardsctl/dedupe.go`). `--json` prints the same report as JSON.
- The draft step that adoption writes into each job of a hosted gate (`ghworkflow.HostedGateDraftStep`) is left out of the foreign scan, by its exact text. Each job has to stop on a draft by itself, so a repository cannot fold the copies. Two copies of a changed step and every duplicate beside the step are reported as before (`TestForeignScan_GeneratedDraftStep`).
- Engine text is a file at a path adoption writes that holds, apart from one consistent line-ending style, a text the engine writes there now or one it records as written there before (`adopt.EngineTexts`, `ScanOptions.Managed`, `internal/adopt/engine_written_test.go`, `internal/adopt/engine_earlier_texts_test.go`). The report prints `earlier engine text` beside a location of the second kind. Without a manifest only the hook scripts count, and inside the engine no group is moved. Per kind of file:

  | Files | Earlier texts recorded | What ends a finding in a file holding an unknown text |
  | --- | --- | --- |
  | hook scripts: engine launcher, evasion interceptor, checkpoint bundle | yes | the file is the repository's own |
  | managed families: assets, `praetor-docs.yml`, `praetor-api.yml`, retired figure player files | yes | the file is the repository's own |
  | hosted REUSE gate `reuse.yml` | yes, for branch `main`; the current text for any default branch | the file is the repository's own |
  | flavor CI and security workflows, `ruff.toml`, `rustfmt.toml` | yes | the file is the repository's own |
  | every other flavor scaffold, such as `eslint.config.mjs`, `playwright.config.ts` and the UI specs | no | delete it, then run `praetorctl adopt` |
  | editor Lua files `.nvim.lua`, `lua/standards.lua` | no | delete it, then run `praetorctl adopt` |
  | secrets gate program under `tools/secrets/gate/` | no | delete it, then run `praetorctl adopt` |

  A failing group whose places are each engine text or a file at a path without records prints that command beside the latter. A file of a facet or profile the manifest no longer declares still counts. A scaffold counts in every rendering of every flavor (`flavor.RenderedTemplates`, `TemplateItem.Variants`), so one written before the repository declared its scanner tools, changed its package manager, lint package or Rust edition, or stopped matching that flavor still counts. `security.yml` counts with the manifest's HISS-12 exceptions rendered in and, as an earlier text, with exceptions the manifest no longer declares, as adoption rewrites them. A value no list can hold (owner, name, `ui.routes`, `ui.api_pattern`) counts only as it is now, and so do the editor Lua files, which are rendered from the workspace as it is now. One file of the repository, one changed byte, mixed line endings, a copy at another path, a managed path linked to a file outside the repository or a copy across repositories keeps the group a failure. A changed byte does not count inside the values adoption takes from outside the text: the HISS-12 exception entries of `security.yml`, the apt packages and module exceptions of `praetor-api.yml`, the push branch of `praetor-api.yml`, `praetor-docs.yml` and `reuse.yml`, and the commit and comment of the shared licence caller in `reuse.yml`. A file that differs only there stays engine text, marked `earlier engine text`. An expired exception over a moved group is reported as stale with its fingerprint (order `engine-dedupe-managed-assets-foreign-20261223`).
- The clone key renames a function's parameters, receiver, results and locals by first use before hashing (`cloneKey` in `internal/dedupe/dedupe.go`), so a copy whose locals were renamed still matches, while a body that reads a different local or field does not. Bodies under three statements or five printed lines are not hashed.
- `praetorctl dedupe cadence` makes a sweep due after 20 commits, or once 1,000 Go production lines or 10 Go production files have been added since the recorded sweep, whichever comes first (`--threshold`, `--added-lines`, `--added-files`; `CheckCadence` in `internal/dedupe/cadence.go`).
- Duplication that is genuinely unavoidable (such as toolchain-generated boilerplate that cannot be unified) is declared in the top-level `exceptions` list of `.standards.yaml` with rule `HISS-19`. The entry names one repository file by `path` (a glob is refused), a reason, and an expiry within the category interval (A: stated, at most 90 days; B: 3 days, C: 10 days, D: 120 days; uncategorized: 90 days) (`config.ExceptionRuleDedupe` in `internal/config/exceptions.go`):

  ```yaml
  exceptions:
    - rule: "HISS-19"
      path: "api/v1alpha1/zz_generated.deepcopy.go"
      reason: "controller-gen produces near-identical DeepCopyInto methods per type"
      expires: "2026-11-01"
  ```

  The `category` field takes precedence over a case-insensitive `category D` (or A, B, C) reason prefix. Caps run from `entered` when present, otherwise today; an earlier expiry is allowed. A requires its own explicit expiry without a further cap. See the [exception fields](../guides/clang-tidy-coverage.md#exceptions) and `TestValidateExceptionsCategoryCaps`.

  To excuse one clone group in that file, set `fingerprint` to an 8–64 hexadecimal character prefix of the group's reported `hash` (`dedupe scan --json`). Matching is case-insensitive and accepts odd-length prefixes. Foreign `jscpd` clone groups require `fingerprint` (`config.DedupeExceptionForForeign`); path-only or `lines`-only entries without `fingerprint` excuse native Go AST clone groups (`config.DedupeExceptionFor`) and never excuse foreign groups. To limit locations by line, set `lines: "START-END"`: positive, 1-based, inclusive bounds on the location's **start** line. The block need not end inside the range. Both scopes must match when both are present; omitting both preserves whole-path matching for native Go clones. For example, this entry excuses only starts on lines 10 through 16 in groups whose hash starts with `abcdef12`:

  ```yaml
  exceptions:
    - rule: "HISS-19"
      path: "tests/common/mod.rs"
      fingerprint: "abcdef12"
      lines: "10-16"
      reason: "shared fixture setup awaiting extraction"
      expires: "2026-11-01"
  ```

  A clone group is fully excused only when every location matches a live entry, including its scopes. Native groups are reported under `Excepted Duplicate Function Blocks`; foreign groups use `ForeignExcepted` (`foreign_excepted` in JSON). A group with any unexcused member still fails. An expired scoped entry excuses nothing and annotates only matching locations. An entry is used only when its path and scopes match a duplicate location, even when another location keeps the group reported; a scoped entry that matches nothing remains stale. For Go AST clones, an unscoped entry keeps whole-path behavior; for foreign `jscpd` clones, an entry without `fingerprint` matches nothing and is reported stale when the file's language was scanned. Distinct scopes may name the same file; identical entries are refused. `TestScanRepo_ScopedExceptions`, `TestDedupeExceptionForForeign_3D`, and `TestLoadManifestDedupeScopeSchemaRoundTrip` cover these contracts. The target must exist and be a regular repository file; generated files are excluded from both the native AST scan and the foreign `jscpd` scan when git resolves `linguist-generated` to set or true (for example via `.gitattributes`) or, for Go only, when the file bears the canonical `// Code generated ... DO NOT EDIT.` header. `internal/dedupe/generated_linguist.go` implements the attribute classification; `internal/dedupe/foreign.go` applies it to foreign files. `internal/dedupe/generated_linguist_test.go` covers both scanners in `TestScanRepo_Positive_LinguistGeneratedGoSkippedByNative` and `TestScanRepo_Positive_LinguistGeneratedPythonSkippedFromForeign`; `internal/dedupe/generated_test.go` covers Go header marking. A non-git directory scope has no git attributes, so Go header marking applies only. Directories skipped by the HISS scanner (such as build and target trees) stay excluded automatically.

  **Adopter migration (foreign clone gating):** Before upgrading to a Praetor release that gates foreign `jscpd` clone groups, run `praetorctl dedupe scan .` (or `praetorctl dedupe scan --json .`) against the adopter repository. For each reported group in `Foreign Duplicate Blocks` (`foreign_duplicates` in JSON), either extract the shared implementation so the clone disappears, mark genuinely generated files with `linguist-generated=true` in `.gitattributes`, or record one `rule: "HISS-19"` entry per participating file in `.standards.yaml` setting `path`, an 8–64 hex `fingerprint` prefix of the group's reported `hash`, `category` (with `entered` and `expires` within the category bound), and a specific `reason` (`fingerprint` is mandatory for foreign groups; path-only `HISS-19` entries cover Go AST clones only). Re-run `praetorctl dedupe scan .` to verify `Passed: true` and zero `Stale Exceptions`.
- Unexcused duplication is justified in the commit body, not left silent.

### HISS-20: Replayable Enforcement Evidence

A claim of coverage is reproducible, never merely asserted:

- Every enforcement claim in `.config/hiss/coverage.yaml` is replayed against a fixture corpus by `praetorctl hiss coverage --verify`, run inside `verify-all`.
- The check runs in both directions: a claim of enforcement must reproduce each of its positive fixtures, and a claim of absence must leave its gap fixtures undetected.
- Every file under `.config/hiss/testdata` must sit in a bucket (`positive`, `negative`, `gap`, or `measured`) of a rule and language cell declared in `.config/hiss/coverage.yaml`, and every directory above the buckets must name a declared rule, language or bucket. Unowned entries fail `praetorctl hiss coverage --verify`. For each unowned subtree, the report names up to 64 file paths, and one summary counts the files it omits (`internal/hisscoverage/verify.go`).
- A rule that silently *gains* coverage fails the gate exactly as one that silently loses it, so the catalog cannot drift in either direction undetected.
- An incomplete (`ScanReport.Incomplete`) or zero-file fixture scan for the declared language never certifies a positive, negative, gap, measured or delegated claim (`internal/hisscoverage/verify.go`); an intentional parse or recognition gap in `gap/` must carry a `hiss-fixture: unparsed: <reason>` or `hiss-fixture: unexamined: <reason>` header comment and fails once the scanner examines it cleanly.
- Each fixture bucket replays up to 256 regular files (`internal/hisscoverage/verify.go`); nested subdirectories are skipped without recursive replay or consuming the bound (a file inside one is unowned), and a bucket exceeding 256 regular files (or 4,096 directory entries) records a non-certifying incomplete-replay finding naming the bucket (`TestVerifyBucketPast256RegularFilesIsIncomplete`, `TestVerifyBucketDirectoriesDoNotConsumeFixtureBound`).
- The coverage catalog may only declare evidence for a rule the HISS rule catalog defines ([`internal/hisscatalog/catalog.go`](https://github.com/cordanaLLM/praetor/blob/main/internal/hisscatalog/catalog.go)); an unregistered identifier fails `Catalog.Validate` (`TestValidateRefusesUnregisteredRule`). A coverage entry takes its name from that catalog too, and `praetorctl hiss coverage` prints the catalog's name for every rule. `title:` may be omitted; a title that differs from the catalog's is a `[WARN]` line naming the catalog's current text, never a failure (`TestValidateWarnsOnADriftedTitle`, `TestRunHissCoverage_Negative_DriftedTitleWarnsWithTheCatalogText`), so a catalog retitle does not break a repository that repeats the earlier text. `praetorctl hiss coverage --sync-titles` lists each stale title as a dry run, and `--sync-titles --write` rewrites them in place, changing only each title's value (`SyncTitles` in `internal/hisscoverage/titles.go`; `TestRunHissCoverage_Positive_SyncTitlesFixesElevenDriftedTitles`). The HISS rule catalog also feeds `standards_explain_rule`, the generated wiki's HISS matrix and the invariant table of every adopted `AGENTS.md`, so all of them name the same 21 rules.

### HISS-21: Platform Neutrality

A repository's gates, hooks and generated templates run on Linux, macOS and Windows, or declare the platform they require and skip with a stated reason where it is absent:

- A gate has exactly two acceptable states: running, with its result standing as the platform's result; or skipped, with the reason printed and the alternate coverage source named.
- A check that silently does not run and reports success is prohibited — see the [Platform Neutrality invariant](hiss-21-platform-neutrality.md) for the incident history and enforcement detail.
- Enforced by the Platform Neutrality matrix in CI.
