// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
)

const (
	// reviewHoldReleaseScript locates only the newest PR run on the current head.
	// Current-attempt jobs supply their check-run annotation IDs; older attempts
	// must not cause an unrelated failure to be rerun indefinitely.
	reviewHoldReleaseScript = reviewHoldLibrary + `RELEASE_TITLE='Review hold release read failed'
trap 'HOLD_TITLE="$RELEASE_TITLE"; review_error' ERR
# A failed run needs a hold on this attempt. Ignore ordinary test failures.
require_hold_annotation() {
  local jobs failed failed_count held job_index check_url check_id annotations
  HOLD_CAUSE="job read failed: run $run_id attempt $attempt"
  jobs=$(review_pages "repos/$GITHUB_REPOSITORY/actions/runs/$run_id/attempts/$attempt/jobs" jobs)
  failed="$REVIEW_TMP/failed.json"
  jq --binary -c '[.[] | select(.conclusion == "failure")]' "$jobs" > "$failed"
  failed_count=$(jq --binary 'length' "$failed")
  held=false
  for ((job_index=0; job_index<failed_count && job_index<2000; job_index++)); do
    check_url=$(jq --binary -er --argjson i "$job_index" '.[$i].check_run_url' "$failed")
    check_id="${check_url##*/}"
    [[ "$check_id" =~ ^[0-9]+$ ]]
    HOLD_CAUSE="annotation read failed: check $check_id"
    annotations=$(review_pages "repos/$GITHUB_REPOSITORY/check-runs/$check_id/annotations" '')
    if [[ $(jq --binary --arg title "$HOLD_TITLE" 'any(.[]; .title == $title and .annotation_level == "failure")' "$annotations") == true ]]; then
      held=true
    fi
  done
  if [[ "$held" != true ]]; then exit 0; fi
}
# Keep errexit active inside each scan; a conditional function call disables it.
review_release_pr() (
  set -Ee
  # Only the parent owns cleanup of the directory shared by these serial scans.
  trap - EXIT
  trap 'HOLD_TITLE="$RELEASE_TITLE"; HOLD_CAUSE="pull request $PR_NUMBER: $HOLD_CAUSE"; review_error' ERR
  HOLD_CAUSE="pull request metadata read failed: index $pr_index"
  PR_NUMBER=$(jq --binary -er --argjson i "$pr_index" '.[$i].number' "$prs")
  HEAD_SHA=$(jq --binary -er --argjson i "$pr_index" '.[$i].head.sha' "$prs")
  HEAD_REPO=$(jq --binary -r --argjson i "$pr_index" '.[$i].head.repo.full_name // ""' "$prs")
  HOLD_CAUSE="workflow run read failed: pull request $PR_NUMBER"
  runs=$(review_pages "repos/$GITHUB_REPOSITORY/actions/workflows/portability.yml/runs?event=pull_request&head_sha=$HEAD_SHA" workflow_runs)
  run="$REVIEW_TMP/run.json"
  jq --binary -c --arg head "$HEAD_SHA" --arg repo "$HEAD_REPO" --argjson number "$PR_NUMBER" '
    [.[] | select(.head_sha == $head and .event == "pull_request") |
      select(any(.pull_requests[]; .number == $number) or
        (.pull_requests == [] and $repo != "" and .head_repository.full_name == $repo))] |
    max_by(.run_number) // {}' "$runs" > "$run"
  # Busy runs keep their hold annotations. Every scheduled pass rescans open PRs,
  # so defer them until completion without cancelling another active leg.
  if [[ $(jq --binary -r '.status' "$run") != completed ]]; then exit 0; fi
  conclusion=$(jq --binary -r '.conclusion' "$run")
  if [[ "$conclusion" != failure && "$conclusion" != cancelled ]]; then exit 0; fi
  run_id=$(jq --binary -er '.id | numbers' "$run")
  attempt=$(jq --binary -er '.run_attempt | numbers' "$run")
  # A cancelled run may never have started a job. Recover once, so a second
  # cancellation cannot cause every scheduled scan to restart the matrix.
  if [[ "$conclusion" == cancelled && "$attempt" != 1 ]]; then
    printf 'PR %s: cancelled run %s attempt %s needs a manual rerun\n' "$PR_NUMBER" "$run_id" "$attempt" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  if [[ "$conclusion" == failure ]]; then require_hold_annotation; fi
  if [[ "${FORK_REVIEW:-false}" == true ]]; then
    notice="Read-only fork review: PR $PR_NUMBER run $run_id deferred to the next actions:write schedule scan (every 15 minutes)."
    printf '::notice::%s\n' "$notice"
    printf '%s\n' "$notice" >> "$GITHUB_STEP_SUMMARY"
    exit 0
  fi
  review_count
  printf 'PR %s: %s\n' "$PR_NUMBER" "$HOLD_CAUSE" >> "$GITHUB_STEP_SUMMARY"
  if ((REVIEW_THREADS > 0 || REVIEW_PENDING > 0)); then exit 0; fi
  # Revalidate immediately before mutation: another release/manual rerun or a
  # head update during the recount must not rerun an obsolete attempt.
  HOLD_CAUSE="run revalidation failed: $run_id"
  current="$REVIEW_TMP/current-run.json"
  gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run_id" > "$current"
  if [[ $(jq --binary -r '.status' "$current") != completed || $(jq --binary -r '.run_attempt' "$current") != "$attempt" ]]; then exit 0; fi
  HOLD_CAUSE="head revalidation failed: $PR_NUMBER"
  current_pr="$REVIEW_TMP/current-pr.json"
  gh api "repos/$GITHUB_REPOSITORY/pulls/$PR_NUMBER" > "$current_pr"
  eligible=$(jq --binary --arg head "$HEAD_SHA" '.head.sha == $head and .state == "open" and .draft != true' "$current_pr")
  if [[ "$eligible" != true ]]; then exit 0; fi
  HOLD_CAUSE="rerun failed: $run_id"
  gh run rerun "$run_id" --repo "$GITHUB_REPOSITORY"
  printf 'Released PR %s: run %s attempt %s\n' "$PR_NUMBER" "$run_id" "$attempt" >> "$GITHUB_STEP_SUMMARY"
)
HOLD_CAUSE='open pull request read failed'
prs=$(review_pages "repos/$GITHUB_REPOSITORY/pulls?state=open&sort=created&direction=asc" '')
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

// ReviewHoldReleaseCondition renders the release job if: condition restricting execution
// to canonical repositories and relevant review-bot check_run and status events.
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

// forkReview identifies the triggering payload. Its token governs the whole
// scan, regardless of which open PR the scan is currently considering.
const forkReview = "(github.event_name == 'pull_request_review' || github.event_name == 'pull_request_review_comment') && github.event.pull_request.head.repo.full_name != github.repository"

// reviewHoldReleaseHeader serializes writable scans after the event filter.
// Read-only reviews cannot replace a pending scan with write access.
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
permissions:
  actions: write
  pull-requests: read
  checks: read
  statuses: read
jobs:
  release:
    if: ` + ReviewHoldReleaseCondition() + `
    concurrency:
      group: ${{ ` + forkReview + ` && 'review-hold-release-fork' || 'review-hold-release' }}
      cancel-in-progress: false
    runs-on: ubuntu-26.04
    timeout-minutes: 15
    steps:
      - name: Release answered review holds
        shell: bash
        env:
          FORK_REVIEW: ${{ ` + forkReview + ` }}
          GH_TOKEN: ${{ github.token }}
        run: |
`

// RenderReviewHoldReleaseWorkflow renders the trusted scheduler with the barrier's counter.
func RenderReviewHoldReleaseWorkflow() string {
	return reviewHoldReleaseHeader + indentReviewScript(reviewHoldReleaseScript)
}
