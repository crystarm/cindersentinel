#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/../common.sh"
cd "${ROOT_DIR}"

bazel_version="$(< "${ROOT_DIR}/.bazelversion")"
[[ "${bazel_version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Invalid .bazelversion: ${bazel_version}"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl pkg-config \
  clang lld llvm libclang-rt-dev g++ gnat \
  libbpf-dev libelf-dev libssl-dev zlib1g-dev \
  dpkg-dev xz-utils git unzip zip python3

if ! command -v "${BAZEL}" >/dev/null 2>&1; then
  [[ "${BAZEL}" == bazel ]] || die "BAZEL executable not found: ${BAZEL}"
  case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "Unsupported Bazel platform: $(uname -m)" ;;
  esac

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf -- "${tmp_dir}"' EXIT
  url="https://releases.bazel.build/${bazel_version}/release/bazel-${bazel_version}-linux-${arch}"
  curl --fail --location --silent --show-error --retry 3 "${url}" -o "${tmp_dir}/bazel"
  curl --fail --location --silent --show-error --retry 3 "${url}.sha256" -o "${tmp_dir}/bazel.sha256"
  checksum="$(awk '{print $1}' "${tmp_dir}/bazel.sha256")"
  [[ "${checksum}" =~ ^[[:xdigit:]]{64}$ ]] || die "Invalid published Bazel SHA-256"
  printf '%s  %s\n' "${checksum}" "${tmp_dir}/bazel" | sha256sum --check
  install -m 0755 "${tmp_dir}/bazel" /usr/local/bin/bazel
fi

actual_version="$("${BAZEL}" --version)"
[[ "${actual_version}" == "bazel ${bazel_version}" ]] || \
  die "Expected Bazel ${bazel_version}, got ${actual_version}; set BAZEL to the pinned binary or Bazelisk"
printf '%s\n' "${actual_version}"
