#!/bin/sh
# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
set -eu

if [ "$#" -ne 3 ] || [ "$3" != coverage ]; then
    echo 'usage: coverage-runner INPUT OUTPUT coverage' >&2
    exit 2
fi
input=$1
output=$2
: "${COVERAGE_TEST_GO:?real Go executable required}"
export COVERAGE_TEST_FACILITY=1
unset COVERAGE_TEST_ORDINARY

child_script=$(cat <<'EOF'
exit_file=$1
shift
status=0
"$@" || status=$?
printf "%s\n" "$status" > "$exit_file" || exit 2
exit "$status"
EOF
)

# run_package writes coverage and test2json events for the selected tests. The child
# records its own exit status before returning it to test2json.
run_package() {
    name=$1
    filter=$2
    mkdir "$output/$name.cov"
    "$COVERAGE_TEST_GO" tool test2json -p "github.com/cordanaLLM/praetor/internal/$name" \
        /bin/sh -c "$child_script" coverage-child "$output/$name.exit" "$input/$name.test" \
        -test.v=test2json "-test.run=$filter" -test.timeout=30m \
        "-test.gocoverdir=$output/$name.cov" > "$output/$name.events"
}

run_package repairrun '^(TestRunRealBubblewrapRepairAndReadback|TestRunRejectsInitExitZeroAsVerification)$'
run_package sandbox '^(TestSandboxRealNetworkRefusal|TestSandboxPublishReachesContainerPorts)$'

if [ "${COVERAGE_TEST_SWAP:-}" = 1 ]; then
    mv "$output/repairrun.cov" "$output/swap.cov"
    mv "$output/sandbox.cov" "$output/repairrun.cov"
    mv "$output/swap.cov" "$output/sandbox.cov"
fi
