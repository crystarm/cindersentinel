#!/usr/bin/env bash
set -euo pipefail

script_dir="$(
  cd "$(dirname "${BASH_SOURCE[0]}")" && pwd
)"
source "${script_dir}/common.sh"

usage()
{
  cat <<'EOF'
usage: build.sh [--host] [--bpf] [--all] [--ada] [-- BAZEL_OPTIONS...]

Builds host binaries and BPF objects with Bazel by default (//:release).

Options:
  --host     build the three C++ host binaries only
  --bpf      build BPF objects only
  --all      build host binaries and BPF objects (default; no Ada)
  --ada      build the Ada validator (GNAT required); combine with --all if needed
  -h, --help show this help

Set BAZEL to select the executable (default: bazel).
Pass toolchain overrides as Bazel options, for example:
  build.sh --host -- --repo_env=CC=clang --repo_env=CXX=clang++
  build.sh --bpf -- --repo_env=BPF_CLANG=clang-19
  build.sh --ada -- --repo_env=GNATMAKE=gnatmake-14
EOF
}

do_host=0
do_bpf=0
do_ada=0
bazel_args=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      do_host=1
      ;;
    --bpf)
      do_bpf=1
      ;;
    --all)
      do_host=1
      do_bpf=1
      ;;
    --ada)
      do_ada=1
      ;;
    --)
      shift
      bazel_args=("$@")
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (pass Bazel options after --)"
      ;;
  esac
  shift
done

if [[ ${do_host} -eq 0 && ${do_bpf} -eq 0 && ${do_ada} -eq 0 ]]; then
  do_host=1
  do_bpf=1
fi

targets=()
if [[ ${do_host} -eq 1 && ${do_bpf} -eq 1 ]]; then
  targets+=(//:release)
elif [[ ${do_host} -eq 1 ]]; then
  targets+=(//:host)
elif [[ ${do_bpf} -eq 1 ]]; then
  targets+=(//:bpf)
fi
if [[ ${do_ada} -eq 1 ]]; then
  targets+=(//:cindersentinel-aegis-ada)
fi

cd "${ROOT_DIR}"
exec "${BAZEL}" build "${bazel_args[@]}" "${targets[@]}"
