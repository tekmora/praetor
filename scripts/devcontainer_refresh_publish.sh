#!/usr/bin/env bash
#
# Publish one regeneration of the committed .devcontainer bundle (#338).
#
# .github/workflows/devcontainer-refresh.yml runs this after it has regenerated and verified the
# bundle in its checkout. The script publishes the changed bundle files as one commit on the
# refresh branch, unless what it reads there stops it. A regeneration that changes nothing
# publishes nothing.
#
# People can write to that branch and open pull requests from it, so the run reads both before it
# writes either:
#
# - The branch is overwritten only while every commit it holds beyond the base carries the job's
#   author and committer address (GIT_AUTHOR_EMAIL, GIT_COMMITTER_EMAIL), and there are at most
#   MAX_BRANCH_COMMITS of them. Otherwise nothing is pushed, the run warns and fails. The push
#   carries a lease on the head that was read, so a branch that moved since is refused too.
# - A pull request is the refresh pull request only when it comes from this repository and targets
#   the base branch. One from a fork is ignored. One from this repository into another branch is
#   never edited; with no refresh pull request open beside it, the run pushes nothing, opens none
#   and warns.
#
# Past those two, what the run does depends on the tokens in its environment:
#
# - PR_TOKEN set (the PRAETOR_PR_TOKEN secret): push the branch with it, then open one pull request
#   from the branch, or update the one already open. A push or a pull request write that fails is
#   an error: a configured token that cannot publish needs an operator.
# - PR_TOKEN empty, no refresh pull request open: push the branch with PUSH_TOKEN (GITHUB_TOKEN)
#   and open the pull request with it. GitHub allows that only while the repository setting "Allow
#   GitHub Actions to create and approve pull requests" is on, and holds the checks of such a pull
#   request until a person with write access approves them, so the run warns with that step.
#   Refused by the setting, the run stays green and warns that the pull request has to be opened
#   apart from the job, with the link for it. Every other refusal is an error.
# - PR_TOKEN empty, a refresh pull request open: push nothing, because a push with GITHUB_TOKEN
#   would move that pull request to a head whose checks wait for approval, and warn that the open
#   one should land.
#
# Tokens arrive in the environment only, never as arguments; git is given one only as the
# authorization header actions/checkout would have persisted. Warnings also go to the step
# summary, with the freshness report, when GITHUB_STEP_SUMMARY names one.
#
# Linux only, by design: the only callers are the ubuntu runner step in
# .github/workflows/devcontainer-refresh.yml and scripts/test_devcontainer_refresh_publish.py
# (`make devcontainer-refresh-test`), which skips itself where bash, GNU timeout or jq is absent
# (HISS-21).
set -euo pipefail

# Every forge call is bounded (HISS-02); the workflow step adds its own 5-minute ceiling.
readonly NETWORK_TIMEOUT_SECONDS=60
readonly BUNDLE_DIR='.devcontainer'
readonly TITLE='chore(devcontainer): regenerate the committed source bundle'
readonly TOKEN_ADVICE='configure the PRAETOR_PR_TOKEN secret (contents and pull-requests write) so this job opens and updates the pull request itself'
# GitHub's answer to GITHUB_TOKEN while the repository or its organization forbids Actions to open
# pull requests. It is the one refusal the token-less path reports instead of failing on.
readonly SETTING_REFUSAL='GitHub Actions is not permitted to create or approve pull requests'
# Bounds of the two listings the run reads (HISS-02): the commits the refresh branch may hold
# beyond the base (the job itself makes one), and the open pull requests from a branch of that
# name, forks included.
readonly MAX_BRANCH_COMMITS=20
readonly MAX_LISTED_PULL_REQUESTS=100

if [[ $# -ne 3 ]]; then
  echo "usage: $0 BASE_BRANCH REFRESH_BRANCH REPORT_FILE" >&2
  exit 2
fi

readonly BASE_BRANCH=$1
readonly REFRESH_BRANCH=$2
readonly REPORT_FILE=$3

for argument in BASE_BRANCH REFRESH_BRANCH GITHUB_REPOSITORY GITHUB_SERVER_URL PUSH_TOKEN \
  GIT_AUTHOR_EMAIL GIT_COMMITTER_EMAIL; do
  if [[ -z "${!argument:-}" ]]; then
    echo "devcontainer-refresh: $argument is empty; the workflow step sets it" >&2
    exit 2
  fi
done
if [[ ! -f "$REPORT_FILE" ]]; then
  echo "devcontainer-refresh: the freshness report $REPORT_FILE does not exist" >&2
  exit 2
fi

# One token serves the whole run: PRAETOR_PR_TOKEN when configured, else GITHUB_TOKEN.
if [[ -n "${PR_TOKEN:-}" ]]; then
  readonly TOKEN=$PR_TOKEN TOKEN_NAME='PRAETOR_PR_TOKEN'
else
  readonly TOKEN=$PUSH_TOKEN TOKEN_NAME='GITHUB_TOKEN'
fi

auth=''
branch_tip=''
open_number=''
retargeted_number=''
retargeted_base=''
own_pulls=''
body_file="$(mktemp)"
trap 'rm -f "$body_file"' EXIT

# fail ends the run with a workflow error.
fail() {
  echo "::error::devcontainer-refresh: $1"
  exit 1
}

# freshness_block prints the freshness report as the pull request body and the step summary show it.
freshness_block() {
  echo "Freshness before regeneration:"
  echo
  echo '```text'
  cat "$REPORT_FILE"
  echo '```'
}

# warn prints a workflow warning and repeats it in the step summary with the freshness report,
# where a green scheduled run still shows it.
warn() {
  echo "::warning::devcontainer-refresh: $1"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      printf '%s\n\n' "$1"
      freshness_block
      echo
    } >>"$GITHUB_STEP_SUMMARY"
  fi
}

# bounded runs one command that talks to the forge under the network time bound.
bounded() {
  timeout --kill-after=5s "${NETWORK_TIMEOUT_SECONDS}s" "$@"
}

# remote_git runs one bounded git command that talks to origin, with the run's token as the
# authorization header actions/checkout would have persisted.
remote_git() {
  GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="http.$GITHUB_SERVER_URL/.extraheader" \
    GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $auth" \
    bounded git "$@"
}

# read_branch_tip sets branch_tip to the head of the refresh branch on origin and fetches it, or
# leaves it empty when origin has no such branch.
read_branch_tip() {
  local listed sha name
  if ! listed="$(remote_git ls-remote origin "refs/heads/$REFRESH_BRANCH")"; then
    fail "could not read $REFRESH_BRANCH on origin"
  fi
  while read -r sha name; do
    if [[ "$name" == "refs/heads/$REFRESH_BRANCH" ]]; then
      branch_tip=$sha
    fi
  done <<<"$listed"
  [[ -n "$branch_tip" ]] || return 0
  remote_git fetch --quiet --no-tags origin "refs/heads/$REFRESH_BRANCH" ||
    fail "could not fetch $REFRESH_BRANCH from origin"
  branch_tip="$(git rev-parse --verify FETCH_HEAD)"
}

# delete_advice says how to free the refresh branch. Deleting a branch closes the pull requests
# open from it, so those come first.
delete_advice() {
  if [[ -n "$own_pulls" ]]; then
    echo "Deleting $REFRESH_BRANCH closes its open pull requests, so land or close these first:$own_pulls. Then move any work still needed to another branch and delete $REFRESH_BRANCH."
  else
    echo "Move any work still needed to another branch, then delete $REFRESH_BRANCH."
  fi
}

# keep_foreign_commits ends the run, before anything is pushed, when the refresh branch holds what
# the push must not discard: a commit beyond the base (its argument) under another author or
# committer address, or more commits than the run reads.
keep_foreign_commits() {
  local listed line commit author count=0
  local own="$GIT_AUTHOR_EMAIL"$'\t'"$GIT_COMMITTER_EMAIL"
  [[ -n "$branch_tip" ]] || return 0
  if ! listed="$(git log --max-count=$((MAX_BRANCH_COMMITS + 1)) --format='%H%x09%ae%x09%ce' "$1..$branch_tip" --)"; then
    fail "could not list the commits of $REFRESH_BRANCH"
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    count=$((count + 1))
    commit=${line%%$'\t'*}
    if [[ "${line#*$'\t'}" != "$own" ]]; then
      author="$(git log -1 --format='%an' "$commit")"
      warn "$REFRESH_BRANCH holds commit $commit by $author, which does not carry this job's author and committer address. Nothing was pushed, so the branch keeps it. $(delete_advice)"
      exit 1
    fi
    if ((count > MAX_BRANCH_COMMITS)); then
      warn "$REFRESH_BRANCH holds more than $MAX_BRANCH_COMMITS commits beyond $BASE_BRANCH, and this job makes one. Nothing was pushed. $(delete_advice)"
      exit 1
    fi
  done <<<"$listed"
}

# find_pull_requests reads the open pull requests from a branch named like the refresh branch. Of
# this repository's own it lists all in own_pulls, sets open_number to the one into the base
# branch, and retargeted_number and retargeted_base to one into another branch. It runs in this
# shell, not in a substitution, so fail stops the script and its error is printed.
find_pull_requests() {
  local listed number base
  if ! listed="$(GH_TOKEN="$TOKEN" bounded gh pr list --repo "$GITHUB_REPOSITORY" \
    --head "$REFRESH_BRANCH" --state open --limit "$MAX_LISTED_PULL_REQUESTS" \
    --json number,baseRefName,isCrossRepository \
    --jq '.[] | select(.isCrossRepository == false) | "\(.number) \(.baseRefName)"')"; then
    fail "could not list the open pull requests from $REFRESH_BRANCH"
  fi
  while read -r number base; do
    [[ -n "$number" ]] || continue
    if [[ ! "$number" =~ ^[0-9]+$ || -z "$base" ]]; then
      fail "listing the pull requests from $REFRESH_BRANCH returned '$number $base', not a number and a base"
    fi
    own_pulls="$own_pulls #$number"
    if [[ "$base" == "$BASE_BRANCH" ]]; then
      open_number=$number
    else
      retargeted_number=$number
      retargeted_base=$base
    fi
  done <<<"$listed"
}

# write_body writes the pull request body for a regeneration of the commit given as its argument.
write_body() {
  {
    echo "## Summary of Changes"
    echo
    echo "Regeneration of the committed \`$BUNDLE_DIR\` bundle from $1 by the refresh job (#338). Only the bundle files change."
    echo
    freshness_block
  } >"$body_file"
}

# create_pull_request opens the refresh pull request with the run's token.
create_pull_request() {
  GH_TOKEN="$TOKEN" bounded gh pr create --repo "$GITHUB_REPOSITORY" --base "$BASE_BRANCH" \
    --head "$REFRESH_BRANCH" --title "$TITLE" --body-file "$body_file"
}

# publish_pull_request updates the open refresh pull request, or opens one, with PRAETOR_PR_TOKEN.
publish_pull_request() {
  if [[ -n "$open_number" ]]; then
    GH_TOKEN="$TOKEN" bounded gh pr edit "$open_number" --repo "$GITHUB_REPOSITORY" \
      --title "$TITLE" --body-file "$body_file" ||
      fail "pushed $REFRESH_BRANCH but could not update pull request #$open_number with PRAETOR_PR_TOKEN"
    echo "devcontainer-refresh: updated pull request #$open_number"
    return 0
  fi
  create_pull_request ||
    fail "pushed $REFRESH_BRANCH but could not open its pull request with PRAETOR_PR_TOKEN; check that the token has contents and pull-requests write on $GITHUB_REPOSITORY, or open the pull request from that branch"
  echo "devcontainer-refresh: opened a pull request from $REFRESH_BRANCH"
}

# open_with_job_token opens the refresh pull request with GITHUB_TOKEN. Refused by the repository
# setting, it says that the pull request has to be opened apart from the job.
open_with_job_token() {
  local answer url
  if answer="$(create_pull_request 2>&1)"; then
    warn "opened ${answer##*$'\n'} with GITHUB_TOKEN. Its checks wait for approval: a person with write access selects 'Approve workflows to run' on it. To have them start by themselves, $TOKEN_ADVICE."
    return 0
  fi
  if [[ "$answer" != *"$SETTING_REFUSAL"* ]]; then
    fail "pushed $REFRESH_BRANCH but could not open its pull request with GITHUB_TOKEN: ${answer//$'\n'/ }"
  fi
  url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/compare/$BASE_BRANCH...$REFRESH_BRANCH?expand=1"
  warn "pushed $REFRESH_BRANCH without a pull request: GitHub does not let this job open one here. The pull request for $REFRESH_BRANCH has to be opened apart from this job: $url"
}

# An assignment, not a test of a substitution, so a failing status read stops the script instead
# of reading as a clean tree. Untracked files count: a regeneration can add a source part.
changes="$(git status --porcelain -- "$BUNDLE_DIR")"
if [[ -z "$changes" ]]; then
  echo "devcontainer-refresh: the committed bundle already carries this checkout's source; nothing to publish"
  exit 0
fi

base_sha="$(git rev-parse HEAD)"
write_body "$base_sha"
auth="$(printf 'x-access-token:%s' "$TOKEN" | base64 | tr -d '\n')"
echo "::add-mask::$auth"

read_branch_tip
find_pull_requests
keep_foreign_commits "$base_sha"
if [[ -z "$open_number" && -n "$retargeted_number" ]]; then
  warn "pull request #$retargeted_number from $REFRESH_BRANCH targets $retargeted_base, not $BASE_BRANCH. This run pushes nothing and opens no second pull request. Point it at $BASE_BRANCH, or close it."
  exit 0
fi
if [[ -z "${PR_TOKEN:-}" && -n "$open_number" ]]; then
  warn "pull request #$open_number from $REFRESH_BRANCH is still open with an earlier regeneration. This run pushes nothing: a push with GITHUB_TOKEN would move it to a head whose checks wait for approval. Land #$open_number, or $TOKEN_ADVICE."
  exit 0
fi

git switch --quiet -C "$REFRESH_BRANCH"
git add --all -- "$BUNDLE_DIR"
git commit --quiet --signoff -m "$TITLE" \
  -m "Regenerated from $base_sha by .github/workflows/devcontainer-refresh.yml, so the bundle carries the build source of that commit again (#338)."

# The lease names the head read above, or no branch at all: a branch that moved since is refused.
remote_git push --quiet --force-with-lease="refs/heads/$REFRESH_BRANCH:$branch_tip" origin \
  "HEAD:refs/heads/$REFRESH_BRANCH" ||
  fail "could not push $REFRESH_BRANCH with $TOKEN_NAME; if it moved since this run read it, the next run reads it again"

if [[ -n "${PR_TOKEN:-}" ]]; then
  publish_pull_request
else
  open_with_job_token
fi
