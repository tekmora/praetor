// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
)

const (
	// reviewHoldReleaseScript locates only the newest PR run on the current head.
	// The jobs of the current attempt name the step that failed; older attempts
	// must not cause an unrelated failure to be rerun indefinitely.
	reviewHoldReleaseScript = reviewHoldLibrary +
		"HOLD_STEP='" + ReviewHoldStepName + "'\nHOLD_CHECK_STEP='" + ReviewCheckStepName + "'\n" +
		`RELEASE_TITLE='Review hold release read failed'
trap 'HOLD_TITLE="$RELEASE_TITLE"; review_error' ERR
# A failed run is held only when a hold step failed in this attempt. Its annotation proves nothing: a test that prints
# the same workflow command makes one, and an ordinary test failure was then rerun without end.
require_held_step() {
  local jobs held
  HOLD_CAUSE="job read failed: run $run_id attempt $attempt"
  jobs=$(review_pages "repos/$GITHUB_REPOSITORY/actions/runs/$run_id/attempts/$attempt/jobs" jobs)
  HOLD_CAUSE="invalid job steps: run $run_id attempt $attempt"
  held=$(jq --binary -r --arg hold "$HOLD_STEP" --arg check "$HOLD_CHECK_STEP" '
    [.[] | select(.conclusion == "failure") | .steps |
      if type == "array" then .[] else error("job without steps") end |
      select(.conclusion == "failure" and (.name == $hold or .name == $check))] | length > 0' "$jobs")
  if [[ "$held" != true ]]; then exit 0; fi
}
# The serial PR scans are subshells. Reserve the shared slot before contacting
# the forge, even if it refuses the request or the response is lost.
restart_run() {
  local error
  HOLD_CAUSE="rerun failed: $run_id"
  if [[ "$conclusion" == cancelled ]]; then : > "$REVIEW_TMP/recovery"; fi
  if error=$(gh run rerun "$run_id" --repo "$GITHUB_REPOSITORY" 2>&1); then
    printf 'Released PR %s: run %s attempt %s\n' "$PR_NUMBER" "$run_id" "$attempt" >> "$GITHUB_STEP_SUMMARY"
  elif [[ "$error" == *"created over a month ago"* ]]; then
    printf '::notice::PR %s: run %s needs new head (rerun window closed)\n' "$PR_NUMBER" "$run_id"
    printf 'PR %s: run %s needs new head\n' "$PR_NUMBER" "$run_id" >> "$GITHUB_STEP_SUMMARY"
  else
    HOLD_CAUSE="rerun failed: $run_id: $error"
    return 1
  fi
}
# Leave a day of margin below the forge's 30-day limit on the original run.
require_recent_run() {
  local age
  HOLD_CAUSE="missing or invalid created_at: run $run_id"
  age=$(jq --binary -er 'now - (.created_at | fromdateiso8601) | floor | select(. >= 0)' "$run")
  if ((age >= 29 * 86400)); then
    printf 'PR %s: run %s needs new head\n' "$PR_NUMBER" "$run_id" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
}
run_attempt() {
  jq --binary -er '.run_attempt | numbers | select(. > 0 and . == floor)' "$1"
}
require_current_attempt() {
  local current status current_attempt current_pr eligible
  # Revalidate immediately before mutation: another release/manual rerun or a
  # head update during the recount must not rerun an obsolete attempt.
  HOLD_CAUSE="run revalidation failed: $run_id"
  current="$REVIEW_TMP/current-run.json"
  gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id" > "$current"
  status=$(jq --binary -er '.status' "$current")
  if [[ "$status" != completed ]]; then exit 0; fi
  HOLD_CAUSE="missing or invalid run_attempt during revalidation: run $run_id"
  current_attempt=$(run_attempt "$current")
  if [[ "$current_attempt" != "$attempt" ]]; then exit 0; fi
  HOLD_CAUSE="head revalidation failed: $PR_NUMBER"
  current_pr="$REVIEW_TMP/current-pr.json"
  gh api "repos/$GITHUB_REPOSITORY/pulls/$PR_NUMBER" > "$current_pr"
  eligible=$(jq --binary --arg head "$HEAD_SHA" --arg result "$conclusion" '
    .head.sha == $head and .state == "open" and .draft == false and
    ($result != "cancelled" or .mergeable == true)' "$current_pr")
  if [[ "$eligible" != true ]]; then exit 0; fi
}
# Exit the PR subshell unless the latest matching attempt qualifies for review.
select_release_candidate() {
  local runs run
  HOLD_CAUSE="pull request metadata read failed: index $pr_index"
  PR_NUMBER=$(jq --binary -er --argjson i "$pr_index" '.[$i].number' "$prs")
  HEAD_SHA=$(jq --binary -er --argjson i "$pr_index" '.[$i].head.sha' "$prs")
  HEAD_REPO=$(jq --binary -r --argjson i "$pr_index" '.[$i].head.repo.full_name // ""' "$prs")
  HOLD_CAUSE="workflow run read failed: pull request $PR_NUMBER"
  runs=$(review_pages "repos/$GITHUB_REPOSITORY/actions/workflows/portability.yml/runs?event=pull_request&head_sha=$HEAD_SHA" workflow_runs)
  run="$REVIEW_TMP/run.json"
  # Rank all matching runs before checking exclusive ownership. A newer
  # ambiguous run must never expose an older held run to a targeted retry.
  jq --binary -c --arg head "$HEAD_SHA" --arg repo "$HEAD_REPO" --argjson number "$PR_NUMBER" --argjson targeted "$targeted" '
    [.[] | select(.head_sha == $head and .event == "pull_request") |
      select(any(.pull_requests[]; .number == $number) or
        (.pull_requests == [] and $repo != "" and .head_repository.full_name == $repo))] |
    (max_by(.run_number) | select(($targeted | not) or
      ((.pull_requests | length) == 1 and .pull_requests[0].number == $number))) // {}' "$runs" > "$run"
  # Busy runs keep their held steps. Every scheduled pass rescans open PRs,
  # so defer them until completion without cancelling another active leg.
  if [[ $(jq --binary -r '.status' "$run") != completed ]]; then exit 0; fi
  conclusion=$(jq --binary -r '.conclusion' "$run")
  if [[ "$conclusion" != failure && "$conclusion" != cancelled ]]; then exit 0; fi
  if [[ "$conclusion" == cancelled && "$recover" != true ]]; then exit 0; fi
  HOLD_CAUSE="missing or invalid workflow run id: pull request $PR_NUMBER"
  run_id=$(jq --binary -er '.id | numbers | select(. > 0 and . == floor)' "$run")
  HOLD_CAUSE="missing or invalid run_attempt: run $run_id"
  attempt=$(run_attempt "$run")
  if [[ "$conclusion" == failure ]]; then require_held_step; fi
  require_recent_run
}
# Keep errexit active inside each scan; a conditional function call disables it.
review_release_pr() (
  set -Ee
  # Only the parent owns cleanup of the directory shared by these serial scans.
  trap - EXIT
  trap 'HOLD_TITLE="$RELEASE_TITLE"; HOLD_CAUSE="pull request $PR_NUMBER: $HOLD_CAUSE"; review_error' ERR
  select_release_candidate
  # A cancelled run may never have started a job. Recover once, so a second
  # cancellation cannot cause every scheduled scan to restart the matrix.
  if [[ "$conclusion" == cancelled && "$attempt" != 1 ]]; then
    printf 'PR %s: cancelled run %s attempt %s needs a manual rerun\n' "$PR_NUMBER" "$run_id" "$attempt" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  if [[ "$conclusion" == cancelled && -e "$REVIEW_TMP/recovery" ]]; then exit 0; fi
  if [[ "${READ_ONLY:-false}" == true ]]; then
    notice="Read-only review: PR $PR_NUMBER run $run_id deferred to the next actions:write schedule scan (every 15 minutes)."
    printf '::notice::%s\n' "$notice"
    printf '%s\n' "$notice" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  review_count
  printf 'PR %s: %s\n' "$PR_NUMBER" "$HOLD_CAUSE" >> "$GITHUB_STEP_SUMMARY"
  if ((REVIEW_THREADS > 0 || REVIEW_PENDING > 0)); then exit 0; fi
  require_current_attempt
  restart_run
)
# A dispatch with no inputs keeps the manual full scan. A malformed
# target must never turn a single-pull request into that wider operation.
dispatch_pulls() {
  local target number sha
  HOLD_CAUSE='expected a pull request number and a full lowercase head SHA'
  target=$(jq --binary -er '
    (if has("inputs") then .inputs else {} end) |
    if type != "object" or (keys - ["pull_request_number", "expected_head_sha"] | length) != 0
    then error("invalid input object") else . end |
    (if has("pull_request_number") then .pull_request_number else "" end) as $number |
    (if has("expected_head_sha") then .expected_head_sha else "" end) as $head |
    if $number == "" and $head == "" then "all"
    elif ($number | test("^[1-9][0-9]{0,9}\\z")) and ($head | test("^[0-9a-f]{40}\\z"))
    then $number + ":" + $head else error("invalid target") end' "$GITHUB_EVENT_PATH")
  HOLD_CAUSE='open pull request read failed'
  if [[ "$target" == all ]]; then list_open_pulls; return; fi
  targeted=true
  number=${target%:*}
  sha=${target#*:}
  prs="$REVIEW_TMP/dispatch-pr.json"
  gh api "repos/$GITHUB_REPOSITORY/pulls/$number" |
    jq --binary -ce --argjson number "$number" --arg head "$sha" '
      if .number != $number or (.head.sha | type) != "string" then error("invalid pull response")
      else [. | select(.state == "open" and .draft == false and .head.sha == $head)] end' > "$prs"
}
list_open_pulls() {
  prs=$(review_pages "repos/$GITHUB_REPOSITORY/pulls?state=open&sort=created&direction=desc" '')
}
HOLD_CAUSE='open pull request read failed'
recover=false
targeted=false
case "$GITHUB_EVENT_NAME" in
  workflow_dispatch) dispatch_pulls ;;
  pull_request_review|pull_request_review_comment)
    recover=true
    prs="$REVIEW_TMP/event-pr.json"
    jq --binary -ce '[.pull_request | select(.number | type == "number")] | select(length == 1)' "$GITHUB_EVENT_PATH" > "$prs" ;;
  *)
    if [[ "$GITHUB_EVENT_NAME" == schedule ]]; then recover=true; fi
    list_open_pulls ;;
esac
pr_count=$(jq --binary 'length' "$prs")
read_failed=0
for ((pr_index=0; pr_index<pr_count && pr_index<2000; pr_index++)); do
  # The child owns its fatal trap; the parent records failure and keeps scanning.
  trap - ERR
  set +e
  review_release_pr
  pr_status=$?
  set -e
  trap 'HOLD_TITLE="$RELEASE_TITLE"; review_error' ERR
  if ((pr_status != 0)); then read_failed=1; fi
done
exit "$read_failed"
`
)

// ReviewHoldReleaseCondition restricts both jobs to the canonical repository
// and filters check_run and status events to relevant review bots.
// GitHub documents contains(): "This function is not case sensitive."
// https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#contains
func ReviewHoldReleaseCondition() string {
	bots := strings.Split(ReviewHoldBots, "|")
	var checkParts, statusParts []string
	for _, bot := range bots {
		checkParts = append(checkParts,
			"contains(github.event.check_run.name, '"+bot+"') || contains(github.event.check_run.app.slug, '"+bot+"')",
		)
		statusParts = append(statusParts,
			"contains(github.event.context, '"+bot+"') || contains(github.event.sender.login, '"+bot+"')",
		)
	}
	return "github.repository == (vars.PRAETOR_CANONICAL_REPOSITORY || 'tekmora/praetor') && " +
		"(github.event_name != 'check_run' || (" + strings.Join(checkParts, " || ") + ")) && " +
		"(github.event_name != 'status' || (github.event.state != 'pending' && (" + strings.Join(statusParts, " || ") + ")))"
}

// Prefer the actual workflow ref. Some forges only supply the event ref.
// Reviews normally run from refs/pull/<number>/merge, including same-repo PRs.
const (
	reviewEvent       = "(github.event_name == 'pull_request_review' || github.event_name == 'pull_request_review_comment')"
	defaultReleaseRef = "(github.event_name == 'schedule' || (github.event.repository.default_branch != '' && " +
		"(github.workflow_ref == format('{0}/.github/workflows/review-hold-release.yml@refs/heads/{1}', github.repository, github.event.repository.default_branch) || " +
		"(github.workflow_ref == '' && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)))))"
	releaseWritable = defaultReleaseRef + " && !(" + reviewEvent + " && github.event.pull_request.head.repo.full_name != github.repository)"
)

// reviewHoldReleaseHeader grants write access only to the serialized default-branch job.
var reviewHoldReleaseHeader = `# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
#
# SPDX-License-Identifier: EUPL-1.2
# Rendered by internal/ghworkflow.RenderReviewHoldReleaseWorkflow.
name: Review hold release
on:
  pull_request_review:
    types: [submitted, dismissed]
  pull_request_review_comment:
    types: [created, edited, deleted]
  check_run: {types: [completed]}
  status:
  schedule:
    - cron: '*/15 * * * *'
  workflow_dispatch:
    inputs:
      pull_request_number:
        description: Pull request number. Leave both fields empty to scan all open pulls.
        required: false
        type: string
      expected_head_sha:
        description: Full lowercase commit SHA for the selected pull request.
        required: false
        type: string
permissions: {actions: read, pull-requests: read, checks: read, statuses: read}
jobs:
  release:
    if: ` + ReviewHoldReleaseCondition() + ` && ` + releaseWritable + `
    permissions:
      actions: write
      pull-requests: read
      checks: read
      statuses: read
    concurrency:
      group: review-hold-release
      cancel-in-progress: false
    runs-on: ubuntu-26.04
    timeout-minutes: 15
    steps: &scan
      - name: Check review holds
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
`

// RenderReviewHoldReleaseWorkflow renders the trusted scheduler with the barrier's counter.
func RenderReviewHoldReleaseWorkflow() string {
	return reviewHoldReleaseHeader + indentReviewScript(reviewHoldReleaseScript) + `  inspect:
    if: ` + ReviewHoldReleaseCondition() + ` && ` + reviewEvent + ` && !(` + releaseWritable + `)
    concurrency:
      group: review-hold-inspect-${{ github.event.pull_request.number }}
      cancel-in-progress: false
    runs-on: ubuntu-26.04
    timeout-minutes: 15
    env:
      READ_ONLY: 'true'
    steps: *scan
`
}
