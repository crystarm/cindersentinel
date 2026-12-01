#!/usr/bin/env bash
set -euo pipefail

script_dir="$(
  cd "$(dirname "${BASH_SOURCE[0]}")" && pwd
)"
source "${script_dir}/common.sh"

configs=(--config=fuzz)
for arg in "$@"; do
  case "${arg}" in
    --config=fuzz|--config=coverage) configs=(); break ;;
  esac
done

cd "${ROOT_DIR}"
exec "${BAZEL}" build "${configs[@]}" "$@" \
  //:cindersentinel-cbor-fuzzer //:cindersentinel-aegis-ada
