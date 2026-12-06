#!/usr/bin/env bash
# Validate the eBPF object produced by `cargo build`: it must be a relocatable
# little-endian 64-bit ELF for Linux BPF and expose the expected programs,
# maps, BTF and license sections.
#
# Usage: scripts/check-ebpf-object.sh [path-to-object]
# Without an argument, the newest execve_probe_ebpf object under target/ is used.
set -euo pipefail
export LC_ALL=C

EXPECTED_PROGRAMS=(execve_probe execve_exit)
EXPECTED_MAPS=(EVENTS SCRATCH PENDING_EXECVE)

fail() {
  echo "eBPF object check failed: $*" >&2
  exit 1
}

obj="${1:-}"
if [[ -z "$obj" ]]; then
  obj="$(find target -type f -path '*/build/execve_probe-*/out/execve_probe_ebpf' \
    -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1 | cut -d' ' -f2-)"
fi
[[ -n "$obj" && -f "$obj" ]] || fail "object not found (run 'cargo build' first)"
echo "Inspecting $obj"

header="$(readelf -h "$obj")" || fail "not a readable ELF file"
grep -Eq 'Class:\s+ELF64' <<<"$header" || fail "not ELF64"
grep -Eq "Data:.*little endian" <<<"$header" || fail "not little-endian"
grep -Eq 'Machine:.*BPF' <<<"$header" || fail "machine is not Linux BPF"
grep -Eq 'Type:\s+REL' <<<"$header" || fail "not a relocatable object"

sections="$(readelf -S -W "$obj")"
for section in license maps .BTF; do
  grep -Eq "\]\s+${section//./\\.}\s" <<<"$sections" || fail "missing section $section"
done
grep -Eq '\]\s+tracepoint[/ ]' <<<"$sections" || fail "missing tracepoint program section"

symbols="$(readelf -s -W "$obj")"
for program in "${EXPECTED_PROGRAMS[@]}"; do
  grep -Eq "FUNC\s+GLOBAL\s+\w+\s+\S+\s+${program}\$" <<<"$symbols" || fail "missing program $program"
done
for map in "${EXPECTED_MAPS[@]}"; do
  grep -Eq "OBJECT\s+\w+\s+\w+\s+\S+\s+${map}\$" <<<"$symbols" || fail "missing map $map"
done

echo "OK: valid Linux BPF ELF with programs (${EXPECTED_PROGRAMS[*]}) and maps (${EXPECTED_MAPS[*]})"
