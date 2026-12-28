# README presentation standard

The README presentation gate checks that an adopted repository's front page
(`README.md`) follows the shared presentation standard established in ADR-3366
and exemplified by VMAFx (order `engine-readme-presentation-check-20261022`,
node `DOC1`). The gate is `readmepresentation.Audit` in
`internal/readmepresentation/audit.go`, invoked by `praetorctl audit` and the
MCP `standards_audit` tool.

GitHub renders a README in a column approximately 830 pixels wide on desktop
browsers, and narrower on mobile viewports. The rules prevent mid-page badge
sprawl, oversized hero banners, unthemed diagrams, and disordered sections.

## Rules

| Rule ID | Subject | Requirement |
| :--- | :--- | :--- |
| `README-00` | Presence | `README.md` must be present at the repository root; absent file is refused. |
| `README-01` | Badges | Place exactly three `style=for-the-badge` images together after the opening sentence, in order of version or release, checks or build, and licence. Put additional badges in a labelled status or support section near the end. |
| `README-02` | Introduction | Give the project an H1 title and describe it in one plain sentence before the badges. A banner is optional. |
| `README-03` | Hero banner | Header banner image `height` attribute must be at most 120; `width="100%"` (or 100% width style) is refused. |
| `README-04` | Diagrams & figures | Every Mermaid code block must begin with a `%%{init:` directive configuring `'theme': 'base'` and `themeVariables`. Any local `.svg` figure below the header must have a `viewBox` width of at most 830 units; the hero banner is exempt. |
| `README-05` | Sections & governance | Duplicate `H2` headings are refused. The managed governance block (`<!-- praetor:readme-governance:start -->`) must remain in the final section. Present sections must follow keyword class order: get-started, architecture, guides, contribute, support, roadmap, upstream, governance. |

## First screen

Start with a Markdown `#` or HTML `<h1>` project title, even when you include
a banner. Write a single sentence ending in `.`, `!` or `?`. It can wrap across
source lines. Remove any bold tagline after the badges when migrating.

```markdown
# Widgets

Widgets builds command-line tools from a project manifest.

![Release](https://img.shields.io/badge/release-v1-blue?style=for-the-badge)
![Checks](https://img.shields.io/badge/checks-passing-green?style=for-the-badge)
![Licence](https://img.shields.io/badge/licence-MIT-blue?style=for-the-badge)
```

The checker counts Markdown images and HTML `<img>` elements individually,
including linked images and several badges on one line. Use descriptive alt
text such as `Version`, `CI` and `License`. Fenced examples and commented-out
images do not count.

Use an H2 such as `## Project status`, `## Support` or
`## Standards and governance` after the main content
for additional `style=for-the-badge` images. Roadmap, upstream, licence and
governance sections may follow. A short Name section may also follow. The next H2 ends the section.

Optional group comments such as `<!-- 2 CI/build -->` keep their order
within each block. The ranks are (1) release/version, (2) CI/build,
(3) security/scorecard, (4) standards, (5) licence and (6) support. You can
skip ranks. A comment cannot stand in for a badge.

## Section keyword order

When present, section `H2` headings must follow this ordering sequence:

1. `get-started`: `install`, `installation`, `get started`,
   `getting started`, `quick start`, `quickstart`
2. `architecture`: `architecture`, `at a glance`
3. `guides`: `guide`, `guides`, `reference`
4. `contribute`: `contribute`, `contributing`, `contribution`,
   `contributions`
5. `support`: `support`
6. `roadmap`: `roadmap`, `roadmap and releases`
7. `upstream`: `license`, `licence`, `upstream`
8. `governance`: `governance`, `standards and governance`

## Ratchet and enforcement

Findings convert into `internal/baseline` infractions (`README-00` through
`README-05` on `README.md`, `readmepresentation.ToBaseline`) and evaluate
through `baseline.EvaluateRatchet`. README presentation debt lives only in
`.readme-baseline.json`; `.standards-baseline.json` holds HISS debt and
`.gosec-baseline.json` holds security findings. Each file has its own recorded
count and monotonic ratchet. Recorded findings pass, new findings fail, and
resolved entries report as stale via `ratchet.StaleNotice()` (or fail
`--max-stale-baseline-entries` when the count exceeds the bound).

`praetorctl baseline --record`, `praetorctl baseline --verify`, and
`praetorctl adopt` scan README findings when `.readme-baseline.json` exists or
`gate.readme_presentation: true` is set. Recording creates the README file only
when findings exist or the file already exists. Printed counts name their own
file, so resolving README debt cannot mask a new HISS violation.

For a legacy `.standards-baseline.json` holding README entries, run
`praetorctl adopt` before audit or verification. Adoption moves those entries
to `.readme-baseline.json` on its record, keep and re-record paths, preserving
fingerprints, anchors and repository metadata. The HISS claimed total decreases
by the moved count, floored at zero; the README total equals its entry count.
`--dry-run` reports the planned move and writes neither file. A second run keeps
both files byte for byte. An existing README file alongside legacy README
entries is a conflict: adoption refuses and names both files for reconciliation.
Mixed or misplaced entries otherwise fail loading with the adoption remedy.
`cmd/standardsctl/readme_baseline_separation_test.go`
checks migration and adopt/audit/verify count parity.

For an adopted repository without `.readme-baseline.json` or an explicit
enforcement switch, `readmepresentation.Audit` prints findings (including
`README-00` when `README.md` is absent) on `[REPORT]` lines (`report: measured,
not enforced`, matching `HISS-04` in `internal/hiss/measurement.go`) without
failing the audit exit code. To enforce the gate without baseline entries, set
`gate.readme_presentation` in `.standards.yaml`:

```yaml
gate:
  readme_presentation: true
```
