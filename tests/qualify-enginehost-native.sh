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
# Apply the same Linux driver correction *only* to the disposable
# extracted baseline build, so the baseline and candidate use equivalent
# native link settings. The original Git object stays unchanged.
python3 - <<'PYBASE'
from pathlib import Path
p=Path("baseline/CMakeLists.txt")
source=p.read_text()
old="target_link_options(sbx-exec PRIVATE -nostdlib -static -Wl,-no-pie"
new="target_link_options(sbx-exec PRIVATE -nostdlib -static -no-pie"
assert source.count(old)==1, "baseline link option changed"
p.write_text(source.replace(old,new))
print("Disposable Linux baseline uses the same non-PIE driver flag as candidate.")
PYBASE
for version in baseline candidate; do
    cmake -S "$version" -B "$work/build-$version" -DSBX_TESTS=ON -DSBX_SANITIZE=OFF
    # Diagnose the real helper link in isolation before the full build
    # and retain output filenames rather than assuming CMake's success.
    cmake --build "$work/build-$version" --target sbx-exec --verbose
    printf '\n== %s helper immediately after link ==\n' "$version"
    find "$work/build-$version" -maxdepth 1 -type f -printf '%f %m %s bytes\n' | sort
    stat -c '%n %s bytes %a %u:%g' "$work/build-$version/sbx-exec" || :
    cmake --build "$work/build-$version" --parallel 4
done
# The benchmark source itself is byte-identical, so only the tracked native
# library changes between these measurements.
cmp baseline/tests/sbx_bench.c candidate/tests/sbx_bench.c
failed=0
run_gate() {
    local name="$1" status=0
    shift
    "$@" || status=$?
    printf 'Qualification gate %s exit=%d\n' "$name" "$status"
    if [ "$status" -ne 0 ]; then
        if [ "$status" -gt 128 ]; then
            printf 'Gate %s ended with signal %d (or equivalent shell status).\n' "$name" "$((status - 128))"
        fi
        failed=1
    fi
}
# Observe the exact installed helpers before and after the untouched
# tests. A missing helper is not a sandbox denial and fails this gate.
observe_helpers() {
    printf '\n== Helper integrity: %s ==\n' "$1"
    for version in baseline candidate; do
        helper="$work/build-$version/sbx-exec"
        library="$work/build-$version/libsbx_child.so"
        stat -c '%n %s bytes %a %u:%g' "$helper" "$library" || failed=1
        sha256sum "$helper" "$library" || failed=1
        [ -x "$helper" ] && [ -r "$library" ] || failed=1
    done
}
observe_helpers before-tests
for version in baseline candidate; do
    helper="$work/build-$version/sbx-exec"
    readelf -hW "$helper" || failed=1
    readelf -lW "$helper" || failed=1
    python3 - "$helper" <<'PYELF' || failed=1
from pathlib import Path
import struct
import sys

data=Path(sys.argv[1]).read_bytes()
assert data[:6]==b"\x7fELF\x02\x01", "expected 64-bit little-endian ELF"
header=struct.unpack_from("<16sHHIQQQIHHHHHH",data)
_, kind, machine, _, entry, phoff, _, _, _, phsize, phcount, *_=header
assert kind==2, "helper is not ET_EXEC"
assert machine in (62,183)
expected={62:0x200010000000,183:0x5c0000000}[machine]
loads=[]
for index in range(phcount):
    ptype, flags, _, vaddr, _, _, memsz, _=struct.unpack_from("<IIQQQQQQ",data,phoff+index*phsize)
    if ptype==1:
        assert not (flags & 1 and flags & 2), "writable executable LOAD segment"
        loads.append((flags,vaddr,memsz))
assert loads and min(addr for _,addr,_ in loads)==expected, "wrong fixed base"
assert any(flags&1 and addr<=entry<addr+size for flags,addr,size in loads), "entry outside executable segment"
print(f"ET_EXEC fixed base {expected:#x}; no RWX LOAD segment")
PYELF
done
# These are real optional upstream tests. Their absence leaves complete
# qualification pending; do not turn the expected skip into a pass.
if [ ! -x "$work/build-candidate/sbx_static_child" ]; then
    echo 'Qualification incomplete: static libc test child was not built.' >&2
    failed=1
fi
if [ ! -x /usr/bin/virgl_test_server ]; then
    echo 'Qualification incomplete: the real virgl proxy test dependency is absent.' >&2
    failed=1
fi
printf '\n== Candidate contract ==\n'
run_gate contract env SBX_TEST_AREA=contract timeout 180 "$work/build-candidate/sbx_test"
observe_helpers after-contract
printf '\n== Candidate full confinement suite ==\n'
run_gate confinement timeout 240 "$work/build-candidate/sbx_test"
observe_helpers after-full-suite
printf '\n== Candidate switching suite (host policy left unchanged) ==\n'
run_gate switching env SBX_REQUIRE_VIEW=1 timeout 90 "$work/build-candidate/sbx_switch_test"
observe_helpers after-switching
# Alternate order to make cache effects visible, preserve every result and
# let real native control / confined error counts determine usability.
for pair in "baseline candidate" "candidate baseline" "baseline candidate"; do
    for version in $pair; do
        printf '\n== Benchmark %s ==\n' "$version"
        run_gate "benchmark-$version" timeout 90 "$work/build-$version/sbx_bench" 20000 "$TMPDIR"
    done
done
exit "$failed"
