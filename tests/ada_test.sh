#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

fail() {
  printf 'ada_test: %s\n' "$*" >&2
  exit 1
}

if [[ $# -ne 2 ]]; then
  printf 'usage: %s <C++ aegis validator> <Ada aegis validator>\n' "$0" >&2
  exit 2
fi

cpp_aegis=$(realpath -e -- "$1")
ada_aegis=$(realpath -e -- "$2")
[[ -f $cpp_aegis && -x $cpp_aegis ]] || fail "not an executable C++ validator: $cpp_aegis"
[[ -f $ada_aegis && -x $ada_aegis ]] || fail "not an executable Ada validator: $ada_aegis"

work=$(mktemp -d -- "${TEST_TMPDIR:?TEST_TMPDIR must be set}/ada-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf 'OK\n' > "$work/expected.stdout"

# This is a small shared-contract smoke test, not differential fuzzing. Avoid
# known differences in nonminimal encodings and port-range normalization.
# Generate the bytes here; the main cindersentinel CLI would escalate via sudo.
printf '\xa3\x01\x75cindersentinel.policy\x02\x01\x04\x80' > "$work/canonical.cbor"
# Also exercise explicit default_action=let, ipv4_frag=forbid, ipv4_encap=let.
printf '\xa6\x01\x75cindersentinel.policy\x02\x01\x03\x00\x04\x80\x05\x01\x06\x00' > "$work/explicit-defaults.cbor"
: > "$work/empty.cbor"
printf '\x80' > "$work/non-map.cbor"
printf '\xa3\x01\x75cinder' > "$work/truncated.cbor"
printf '\xa3\x01\x75cindersentinel.policy\x02\x02\x04\x80' > "$work/wrong-version.cbor"
printf '\xa3\x01\x75cindersentinel.policy\x02\x01\x04\x80\x00' > "$work/trailing.cbor"

check_parity() {
  local name=$1 expected=$2 label validator status
  for label in cpp ada; do
    if [[ $label == cpp ]]; then
      validator=$cpp_aegis
    else
      validator=$ada_aegis
    fi
    status=0
    "$validator" "$work/$name.cbor" > "$work/$label.stdout" 2> "$work/$label.stderr" || status=$?
    # Check an independent expectation, so two equally wrong validators fail.
    if [[ $status -ne $expected ]]; then
      cat -- "$work/$label.stdout" "$work/$label.stderr" >&2
      fail "$name ($label): expected exit $expected, got $status"
    fi
    if [[ $expected -eq 0 ]]; then
      if ! cmp -s -- "$work/expected.stdout" "$work/$label.stdout" || [[ -s $work/$label.stderr ]]; then
        cat -- "$work/$label.stdout" "$work/$label.stderr" >&2
        fail "$name ($label): expected exactly OK on stdout and no stderr"
      fi
    elif [[ -s $work/$label.stdout || ! -s $work/$label.stderr ]]; then
      cat -- "$work/$label.stdout" "$work/$label.stderr" >&2
      fail "$name ($label): rejection must produce a diagnostic on stderr only"
    fi
    # Error wording is deliberately not compared across implementations.
  done
}

check_parity canonical 0
check_parity explicit-defaults 0
for name in empty non-map truncated wrong-version trailing; do
  check_parity "$name" 2
done
printf 'ada_test: all checks passed\n'
