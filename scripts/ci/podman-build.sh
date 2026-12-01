#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${script_dir}/../common.sh"
cd "${ROOT_DIR}"

img="${CI_DEBIAN_IMAGE:-docker.io/library/debian:13}"

echo "podman: $(podman --version)"
echo "image : ${img}"

podman pull "${img}"
podman run --rm -t \
  --pull=never \
  -v "${ROOT_DIR}:/work" \
  -w /work \
  -e "CI=1" \
  -e "BAZEL=${BAZEL}" \
  "${img}" \
  bash -lc '
    set -euo pipefail
    bash ./scripts/ci/install-deps.sh

    bash ./scripts/build.sh --all --ada
    "${BAZEL:-bazel}" test //...

    # Dereference Bazel outputs before the container cache is destroyed. Stage
    # the ordinary build before --config=fuzz changes the bazel-bin symlink.
    mkdir -p artifacts
    cp -L bazel-bin/cindersentinel bazel-bin/cindersentineld \
      bazel-bin/cindersentinel-aegis bazel-bin/cindersentinel-aegis-ada \
      bazel-bin/cindersentinel_tc.bpf.o bazel-bin/cindersentinel_xdp.bpf.o \
      artifacts/

    bash ./scripts/build-fuzzer.sh
    cp -L bazel-bin/cindersentinel-cbor-fuzzer artifacts/
  '

echo "ok: build and tests finished; artifacts staged in ${ROOT_DIR}/artifacts"
ls -la artifacts
