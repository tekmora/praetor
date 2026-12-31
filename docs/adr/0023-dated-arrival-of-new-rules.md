# ADR-0023: Rules That Arrive With a Pin Update Are Dated in the Adopter

## Status

Accepted — 2026-12-26.

## Context

An update of the engine pin in an adopter moves the pin and nothing else. A rule that the new
engine added, and that needs a judgment, refuses the repository at once: hooks fail on every
commit until a person changes the settings. Two windows that existed for such rules were fixed
dates in engine code (`renovateEngineGraceUntil` in `internal/adopt/renovate_engine.go` and the
context projection window in `internal/agentcontext/legacy.go`). Both ended on 2026-12-01, so a
repository that updated later got no window at all.

## Decision

1. **One register.** `internal/rulearrival/arrivals.yaml` lists each rule that needs a judgment
   and can refuse an adopter at a pin update: a stable `id`, the `exceptions` rule, the window
   as a MEL category (B 3 days, C 10 days, D 120 days) and the wanted change in one sentence.
   A row for a rule older than the register also names the engine commit that added it. Unknown
   fields, repeated ids, categories without an interval and malformed commit ids are refused.
2. **The adopter's own day and file.** `praetorctl adopt` runs on the update branch. For a file
   that fails a registered rule newer than the previous engine pin, it writes an `exceptions`
   entry with `entered` set to the day of the run (UTC), `expires` set to `entered` plus the
   interval, `arrived` naming the row and `sha256` of the file, line endings normalised and the
   values an engine update rewrites blanked: a declared engine commit, and the commit and version
   comment of an engine `uses:` ref (`ghworkflow.WindowDigest`). The window covers what the
   former pin accepted, for the file as it was on the day of the update: once anything else in it
   changes it is void and the rule is in force, so nothing new gets in under it.
   No date in engine code or data applies, however late the update is. Every audit refuses,
   naming the arrival, an `entered` day later than today, an `expires` more than the interval
   after `entered`, a date it cannot read and a missing digest. A hand-written `arrived` entry
   has the same power as any other reviewed exception: it is bounded by these, not by the pin it
   followed.
3. **The previous pin.** It is the pin at the merge base of `HEAD` with the default branch,
   `origin`'s before the local one, or the value of `--from-engine`. A row with a commit is new
   when the previous pin does not contain that commit; a row without one, when the register at
   the previous pin lacks its id. A previous pin the engine checkout does not hold is refused by
   name.
4. **Written once.** Neither the date nor the digest of an entry is renewed. Adoption removes it
   when the gate finds nothing to date in the file.
5. **The audit.** A live arrival entry prints `[WARN] ... before <date>, after which this
   fails` for each finding it excuses, and passes. From the day after, the entry is expired and
   the gate fails; a file changed beyond its pin fails as void. A file that fails without an entry fails; when
   the pin moved since the default branch, or the checkout cannot show it, the failure names the
   adoption command, unless adoption may not date the file. Adoption dates it only when the
   former pin did not hold the rule yet.
6. **What the former pin accepted.** The former engine's own check decides it, never a second
   reading of the new one. For the first row, `test-timeout-verifiable`, the scan every engine
   ran before the row's commit is kept as its own function: each line naming `go test`, each
   `-timeout` on it that passes the bound or cannot be read. In a file an arrival entry names,
   its findings fail or need an ordinary entry, and adoption dates no file it refuses without
   one. Everything that scan accepted, a switched-off deadline included, is what the window
   covers. A file no arrival entry names is read as before the row: the former scan says nothing
   there. An ordinary entry excuses long timeouts, printed with its date, and no unverifiable
   call. One arrival and one ordinary entry may name one file, and an ordinary one with nothing
   left to excuse is stale.

A row is never removed or renamed, because an adopter's entry names it. A row whose category is
shortened refuses the entries written under the longer one, and the refusal says how to rewrite
them.

## Consequences

- A new rule that needs a judgment ships with its row, and with the former check it keeps. The replay
  `TestAuditUpgradeReplay_Positive_PinUpdatePassesWithoutHandEdit`
  (`cmd/standardsctl/audit_upgrade_replay_test.go`) updates a repository frozen at an earlier
  engine and turns red for a rule that adoption neither repairs nor dates, as far as that
  repository exercises it.
- The entry's scope is one rule and one file as it was. A later move of the engine pin keeps the
  window and its date; every other edit ends it, one made with the pin included.
- `arrived` is a new manifest key. An engine from before this record refuses a manifest that
  holds it, so only the pinned engine of a repository should write it.
- The window needs `--lock-source-root`, which also verifies the lock against that catalog. An
  adopter whose lock pins an earlier profile text with other values has to re-pin it with
  `praetorctl profile set` first, so for it the update takes two commands.
- A pin update that was merged without adoption reads the new pin as the previous one. The rule
  then fails at once, the audit names no command, and `--from-engine=<commit>` has to name the
  earlier engine by hand.
- A row's `release` is recorded and nothing reads it yet. Revisit at the first release, when
  adopters pin tags.
