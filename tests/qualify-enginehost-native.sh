#!/usr/bin/env bash
# Native host qualification for the Enginehost consumer, with no changes to
# the runner's kernel settings or execution privileges. Benchmark is a
# measurement, not a synthetic success threshold.
set -euo pipefail
work=$1
cd "$work"
test "$(id -u)" != 0
uname -a
cc --version | head -n 1
cmake --version | head -n 1
cat /proc/sys/kernel/seccomp/actions_avail
export TMPDIR="$work/tmp"
mkdir -p "$TMPDIR"
for version in baseline candidate; do
    cmake -S "$version" -B "$work/build-$version" -DSBX_TESTS=ON -DSBX_SANITIZE=OFF
    cmake --build "$work/build-$version" --parallel 4
done
# The benchmark source itself is byte-identical, so only the tracked native
# library changes between these measurements.
cmp baseline/tests/sbx_bench.c candidate/tests/sbx_bench.c
failed=0
printf '\n== Candidate contract ==\n'
SBX_TEST_AREA=contract timeout 180 "$work/build-candidate/sbx_test" || failed=1
printf '\n== Candidate full confinement suite ==\n'
timeout 240 "$work/build-candidate/sbx_test" || failed=1
printf '\n== Candidate switching suite (host policy left unchanged) ==\n'
timeout 90 "$work/build-candidate/sbx_switch_test" || failed=1
# Alternate order to make cache effects visible, preserve every result and
# let real native control / confined error counts determine usability.
for pair in "baseline candidate" "candidate baseline" "baseline candidate"; do
    for version in $pair; do
        printf '\n== Benchmark %s ==\n' "$version"
        timeout 90 "$work/build-$version/sbx_bench" 20000 "$TMPDIR" || failed=1
    done
done
exit "$failed"
