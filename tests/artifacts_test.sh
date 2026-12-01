#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

fail() {
  printf 'artifacts_test: %s\n' "$*" >&2
  exit 1
}

if [[ $# -ne 3 ]]; then
  printf 'usage: %s <C++ aegis validator> <TC BPF object> <XDP BPF object>\n' "$0" >&2
  exit 2
fi

# Resolve Bazel rootpaths before using a temporary working directory.
aegis=$(realpath -e -- "$1")
tc_object=$(realpath -e -- "$2")
xdp_object=$(realpath -e -- "$3")
[[ -f $aegis && -x $aegis ]] || fail "not an executable validator: $aegis"
[[ -f $tc_object && -r $tc_object ]] || fail "not a readable TC object: $tc_object"
[[ -f $xdp_object && -r $xdp_object ]] || fail "not a readable XDP object: $xdp_object"

work=$(mktemp -d -- "${TEST_TMPDIR:?TEST_TMPDIR must be set}/artifacts.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf 'OK\n' > "$work/expected.stdout"

# Generate canonical CBOR directly; never invoke the sudo-escalating main CLI.
# {1: "cindersentinel.policy", 2: 1, 4: []}; the text length is 21 (0x75).
printf '\xa3\x01\x75cindersentinel.policy\x02\x01\x04\x80' > "$work/canonical.cbor"
: > "$work/empty.cbor"
printf '\xa3\x01\x75cinder' > "$work/truncated.cbor"
printf '\xa0' > "$work/missing-fields.cbor"
printf '\xa3\x01\x75cindersentinel.policy\x02\x02\x04\x80' > "$work/wrong-version.cbor"
printf '\xa3\x01\x75cindersentinel.policy\x02\x18\x01\x04\x80' > "$work/noncanonical.cbor"
printf '\xa3\x01\x75cindersentinel.policy\x02\x01\x04\x80\x00' > "$work/trailing.cbor"

check_policy() {
  local name=$1 expected=$2 status=0
  "$aegis" "$work/$name.cbor" > "$work/stdout" 2> "$work/stderr" || status=$?
  if [[ $status -ne $expected ]]; then
    cat -- "$work/stdout" "$work/stderr" >&2
    fail "$name: expected validator exit $expected, got $status"
  fi
  if [[ $expected -eq 0 ]]; then
    if ! cmp -s -- "$work/expected.stdout" "$work/stdout" || [[ -s $work/stderr ]]; then
      cat -- "$work/stdout" "$work/stderr" >&2
      fail "$name: expected exactly OK on stdout and no stderr"
    fi
  elif [[ -s $work/stdout || ! -s $work/stderr ]]; then
    cat -- "$work/stdout" "$work/stderr" >&2
    fail "$name: rejection must produce a diagnostic on stderr only"
  fi
}

check_policy canonical 0
for name in empty truncated missing-fields wrong-version noncanonical trailing; do
  check_policy "$name" 2
done

check_bpf_object() {
  local object=$1 program_section=$2 header sections
  local btf_pattern='\][[:blank:]]+\.BTF[[:blank:]]+PROGBITS[[:blank:]]'
  local program_pattern="\\][[:blank:]]+${program_section}[[:blank:]]+PROGBITS[[:blank:]]"
  header=$(readelf -hW "$object") || fail "cannot read ELF header: $object"
  [[ $header =~ Class:[[:blank:]]+ELF64([[:space:]]|$) ]] || fail "not ELF64: $object"
  [[ $header =~ Type:[[:blank:]]+REL([[:space:]]|$) ]] || fail "not a relocatable object: $object"
  [[ $header =~ Machine:[[:blank:]]+Linux[[:blank:]]+BPF([[:space:]]|$) ]] || fail "not an ELF BPF object: $object"
  sections=$(readelf -SW "$object") || fail "cannot read ELF sections: $object"
  [[ $sections =~ $program_pattern ]] || fail "missing $program_section program section: $object"
  # Match .BTF exactly, not merely .BTF.ext or a relocation section.
  [[ $sections =~ $btf_pattern ]] || fail "missing .BTF section: $object"
}

check_bpf_object "$tc_object" classifier
check_bpf_object "$xdp_object" xdp
printf 'artifacts_test: all checks passed\n'
