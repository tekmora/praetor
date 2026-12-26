#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
#
# SPDX-License-Identifier: EUPL-1.2
#
# renew.sh [output directory]: writes repository.tar.gz, the frozen adopter that
# TestAuditUpgradeReplay updates, as the engine at the commit below adopts a fresh repository and
# audits it. Run it in an engine checkout with full history; without an argument it replaces the
# archive beside this script. Renew the fixture only to move the replayed commit: the test proves
# that an update from that commit passes without a hand edit.
set -euo pipefail

commit=7512d8982f4d9604057f4d72966d392a87388dda
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
out=$(cd -- "${1:-$here}" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

unset GITHUB_TOKEN GH_TOKEN
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

git clone -q --no-checkout "$root" "$work/engine"
git -C "$work/engine" checkout -q --detach "$commit"
(cd "$work/engine" && go build -o "$work/praetorctl" ./cmd/standardsctl)

seed=$work/adopter
mkdir -p "$seed/.github/workflows"
printf 'module example.invalid/adopter\n\ngo 1.27\n' >"$seed/go.mod"
printf 'package main\n\nfunc main() {}\n' >"$seed/main.go"
printf '# adopter\n\nA frozen repository for the upgrade replay.\n' >"$seed/README.md"
printf '{\n  "extends": ["config:recommended"]\n}\n' >"$seed/renovate.json"
cat >"$seed/.standards.yaml" <<'EOF'
version: 1
repository:
  owner: "example"
  name: "adopter"
  default_branch: "main"
profiles:
  - "app-service"
facets:
  - "security:high"
  - "agent:sandboxed"
adoption:
  decline:
    - "dev-container"
EOF
cat >"$seed/.github/workflows/ci.yml" <<EOF
---
name: CI
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
env:
  PRAETOR_REF: $commit
jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - name: Vet
        run: go vet ./...
      - name: Test
        run: go test -timeout=15m ./...
        env:
          GOFLAGS: ""
EOF
git init -q -b main "$seed"
git -C "$seed" remote add origin https://github.com/example/adopter.git
git -C "$seed" add -A

"$work/praetorctl" adopt --path="$seed" --lock-source-root="$work/engine"
git -C "$seed" add -A
"$work/praetorctl" audit --config="$seed/.standards.yaml" --offline
# The tree, not a commit: an archive of a commit opens with a global header naming it, which the
# extractor of the replay refuses, and no commit means no hook of the adopter runs.
git -C "$seed" archive --format=tar.gz -o "$out/repository.tar.gz" "$(git -C "$seed" write-tree)"
echo "wrote $out/repository.tar.gz"
