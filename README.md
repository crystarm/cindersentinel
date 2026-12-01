# CinderSentinel

> [!WARNING]
> **Please don't use this project.**
>
> This is not a serious security project. It's an experimental mess I built
> purely for fun. It may be broken, unsafe, or simply wrong. Please don't deploy
> it or trust it to protect any real system.

[![build](https://github.com/crystarm/cindersentinel/actions/workflows/build.yml/badge.svg)](https://github.com/crystarm/cindersentinel/actions/workflows/build.yml)

CinderSentinel is an experimental Linux ingress packet filter built with **eBPF**,
a **C++20 control plane**, and **CBOR policies**. It can attach at TC ingress or
XDP, update filtering rules through pinned BPF maps, report packet counters, and
keep a history of applied policies for rollback.

The current filtering model is an IPv4 blocklist: block ICMP, selected TCP/UDP
destination ports, IPv4 fragments, or other IPv4 protocols. It is not a stateful
firewall, an IPv6 filter, or a general-purpose ordered rule engine.

> **Use an isolated test environment first.** Attaching or detaching CinderSentinel
> can replace existing TC/XDP configuration on the selected interface. Packet
> handling and policy updates have limitations documented below; do not assume
> production-ready or fail-closed behavior.

## Contents

- [Architecture](#architecture)
- [Packet filtering behavior](#packet-filtering-behavior)
- [Requirements and build](#requirements-and-build)
- [Quick start: isolated network lab](#quick-start-isolated-network-lab)
- [Command reference](#command-reference)
- [Policy format and workflow](#policy-format-and-workflow)
- [Runtime maps and persistent state](#runtime-maps-and-persistent-state)
- [Testing, fuzzing, and coverage](#testing-fuzzing-and-coverage)
- [CI](#ci)
- [Troubleshooting](#troubleshooting)
- [Repository layout](#repository-layout)
- [License](#license)

## Architecture

| Component | Responsibility |
| --- | --- |
| `cindersentineld` | Loads an eBPF object, reuses or pins its maps, attaches it to an interface, and prints counters while running in the foreground. |
| `cindersentinel` | Inspects and changes runtime rules, validates/canonicalizes policy files, applies policies, and rolls back policy history. |
| `cindersentinel-aegis` | The default **C++** policy-validation gate. Checks the schema, canonical representation, and policy limits. |
| `cindersentinel-aegis-ada` | An optional, experimental Ada validator used for differential testing; not the default gate. |
| TC/XDP eBPF programs | Run the shared packet-filtering implementation in the kernel and read decisions from BPF maps. |
| `cindersentinel-cbor-fuzzer` | Uses libFuzzer and AddressSanitizer to compare C++ validation with an external validator, normally the Ada implementation. |

The daemon manages attachment; the CLI manages policy. Applying a policy does
not require reloading the eBPF program: the CLI updates the pinned maps used by
the running program. TC and XDP have separate maps, while the on-disk policy
history is shared per interface.

The standard gate shares the C++ parser and policy implementation with the CLI.
The Ada validator is a separate implementation, not a mandatory runtime dependency
or a formal-verification step.

## Packet filtering behavior

Both backends use the same filtering logic:

- **TC:** ingress only, returning `TC_ACT_OK` or `TC_ACT_SHOT`.
- **XDP:** generic/SKB or native/driver mode, returning `XDP_PASS` or `XDP_DROP`.
- **TCP/UDP:** destination-port blocklists; no source-address, source-port,
  connection-state, or payload matching.
- **ICMP:** a single switch for all ICMPv4 traffic, not individual ICMP types.
- **VLAN:** parses up to two inline 802.1Q/802.1ad tags; VLAN IDs are not selectors.

Fresh, zero-initialized maps behave as follows:

| Traffic | Before applying a policy |
| --- | --- |
| Unfragmented IPv4 TCP/UDP | No ports blocked |
| Unfragmented ICMPv4 | Allowed |
| IPv4 fragments | Dropped |
| Other IPv4 protocols | Dropped |
| Non-IPv4 Ethernet traffic, including IPv6 and ARP | Passed by this program |

Existing pinned maps retain their settings instead of resetting to these defaults.
A minimal CBOR policy has slightly different defaults: it allows other IPv4
protocols while still dropping fragments. See [Policy format](#policy-format-and-workflow).

### Important boundaries

- Allowing IPv4 fragments passes them **without subsequent ICMP or port checks**.
  There is no reassembly.
- The `ipv4_encap` switch covers **all IPv4 protocols other than ICMP, TCP, and
  UDP**, including but not limited to GRE and IP-in-IP. It does not inspect inner
  packets or identify tunnels carried over TCP/UDP.
- IPv6 is not filtered. Frames with more than two nested VLAN tags are not
  inspected as IPv4 by the current parser.
- Malformed packets are not uniformly dropped. Several truncated Ethernet/IP
  cases pass; malformed TCP/UDP headers also pass before destination-port checks.
  There is no checksum validation.
- Despite their names, `drop_invalid_tcp_header` and `drop_invalid_udp_length`
  count malformed packets that are **passed** in the current implementation.
  `drop_invalid_l4` is defined but not incremented by the supplied programs.

Counters are cumulative per-CPU values summed for display, not rates or an atomic
snapshot. Passing a packet here does not guarantee acceptance by the rest of the
network stack.

## Requirements and build

### Environment

- Linux with BPF and the selected TC/XDP attachment support.
- A writable **bpffs** mount for the normal pinned-map workflow.
- Root privileges for the documented runtime examples. The CLI currently
  re-executes itself through `sudo` whenever it is not root, including for
  policy-only commands.
- Permission to raise `RLIMIT_MEMLOCK`: the daemon attempts to set it to infinity
  and exits if that fails, even on its detach-only path.
- Native XDP requires driver support; there is no automatic fallback to generic.

Build toolchains are defined for native Linux **x86_64** and **aarch64**. The
validated build environment is **Debian 13 on x86_64**. No minimum supported kernel
version or broad driver compatibility matrix is established by this repository.

### Install build dependencies

Install Bazelisk as `bazel`, or install the Bazel version in
[`.bazelversion`](.bazelversion). Bazel is currently pinned to **9.3.3**.

On Debian 13:

```sh
sudo apt-get update
sudo apt-get install -y \
  g++ clang libbpf-dev libelf-dev libssl-dev zlib1g-dev binutils

# Network lab and runtime helpers:
sudo apt-get install -y sudo iproute2 iputils-ping util-linux

# Optional Ada validator, fuzzing, and coverage:
sudo apt-get install -y gnat libclang-rt-dev llvm python3
```

Build as your normal user, from the repository root:

```sh
bazel build //:release
bazel test //...
```

| Target | Outputs under `bazel-bin/` |
| --- | --- |
| `//:release` | All outputs from `//:host` and `//:bpf` |
| `//:host` | `cindersentinel`, `cindersentineld`, `cindersentinel-aegis` |
| `//:bpf` | `cindersentinel_tc.bpf.o`, `cindersentinel_xdp.bpf.o` |
| `//:cindersentinel-aegis-ada` | `cindersentinel-aegis-ada`; requires GNAT |
| `//:cindersentinel-cbor-fuzzer` | `cindersentinel-cbor-fuzzer`; requires `--config=fuzz` or `--config=coverage` |

Ada, the Ada parity test, and the fuzzer are explicit `manual` targets; they are
not included by `bazel build //...` or the standard test run. Host-only builds do
not require the BPF Clang toolchain or GNAT.

The first Bazel run downloads external rules. Rule dependencies are recorded in
[`MODULE.bazel`](MODULE.bazel) and [`MODULE.bazel.lock`](MODULE.bazel.lock).
Compilers, Linux headers, and native libraries remain **system dependencies**:
this is not a hermetic SDK or a configured cross-compilation setup. Run
`bazel clean` after updating the system SDK. The custom BPF/Ada actions use local
toolchains and are not configured for remote execution.

### Build configuration

```sh
bazel build --config=debug //:host
bazel build --repo_env=CC=clang --repo_env=CXX=clang++ //:host
bazel build --repo_env=BPF_CLANG=/usr/bin/clang-19 //:bpf
bazel build --repo_env=GNATMAKE=/usr/bin/gnatmake-14 //:cindersentinel-aegis-ada
```

The default build is optimized with debug symbols. Local settings can go in the
Git-ignored `.bazelrc.local`. Shell entry points are thin Bazel wrappers:

```sh
bash scripts/build.sh                 # //:release
bash scripts/build.sh --all --ada
bash scripts/build-host.sh
bash scripts/build-bpf.sh
bash scripts/build.sh --host -- --config=debug
```

Set `BAZEL=bazelisk` if that is the executable name on your system. All current
scripts use `bazel-bin`, not `build/` or `build-host/`. Switching configurations
changes the outputs exposed through `bazel-bin`; do not mix a coverage profile
with a binary from another build.

## Quick start: isolated network lab

Run these commands from the repository root after building `//:release`.
Use a disposable development machine or VM, not an interface carrying your
management connection.

The lab creates two network namespaces connected by a veth pair:

```text
cs-a / cs-vethA                         cs-b / cs-vethB
10.10.0.1/24  <---------------------->  10.10.0.2/24
   TC or XDP ingress filter
```

**The setup script deletes and recreates namespaces named `cs-a` and `cs-b`.**
Do not run it if those names belong to another workload. Names and addresses can
be overridden through the variables in [`scripts/common.sh`](scripts/common.sh).

### 1. Prepare the lab

```sh
sudo bash scripts/netns-up.sh
sudo mkdir -p /run/bpf
mountpoint -q /run/bpf || sudo mount -t bpf bpf /run/bpf
findmnt -n -o FSTYPE /run/bpf
```

The last command must report `bpf`. If `/run/bpf` is already a different mount,
choose another bpffs location and adjust the paths below. The lab uses `/run/bpf`
to avoid relying on `/sys/fs/bpf` visibility across `ip netns exec` mount setups.

### 2. Run the TC daemon in the first terminal

```sh
sudo ip netns exec cs-a ./bazel-bin/cindersentineld \
  --backend tc --iface cs-vethA \
  --obj ./bazel-bin/cindersentinel_tc.bpf.o \
  --pin-root /run/bpf/cindersentinel
```

Leave it running. It prints counters once per second. Restarting it reuses any
existing pins for this interface/backend, including their rules and counters.

### 3. Change rules from a second terminal

The CLI opens maps by their pinned paths, so these commands can run outside the
network namespace. This example stores its policy history under a separate lab
state directory.

```sh
sudo ./bazel-bin/cindersentinel aura \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel

sudo ./bazel-bin/cindersentinel etch icmp forbid \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --state-root /tmp/cindersentinel-demo

# Expected to fail: echo requests enter the filtered interface in cs-a.
sudo ip netns exec cs-b ping -c 2 -W 1 10.10.0.1

sudo ./bazel-bin/cindersentinel etch icmp let \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --state-root /tmp/cindersentinel-demo

sudo ip netns exec cs-b ping -c 2 -W 1 10.10.0.1

sudo ./bazel-bin/cindersentinel embers \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --watch --interval-ms 500
```

Stop the counter watch with Ctrl-C; it does not detach the filter.

### 4. Try XDP instead

Stop the TC daemon with Ctrl-C first. Then run:

```sh
sudo ip netns exec cs-a ./bazel-bin/cindersentineld \
  --backend xdp --xdp-mode generic --iface cs-vethA \
  --obj ./bazel-bin/cindersentinel_xdp.bpf.o \
  --pin-root /run/bpf/cindersentinel
```

Use `--backend xdp` in the CLI commands. XDP has its own map set; it does not
inherit the TC rules automatically. `native` mode is available where the driver
supports it. Changing the backend does not itself detach the other backend.

### 5. Stop and clean up

Stop the daemon with Ctrl-C before removing the namespaces:

```sh
sudo bash scripts/netns-down.sh
```

This does **not** delete map pins or policy history. If you want to discard this
lab's retained state, after stopping its daemons and removing its interfaces:

```sh
sudo rm -rf -- /run/bpf/cindersentinel/cs-vethA /tmp/cindersentinel-demo
```

Do not delete pins belonging to a running program as a substitute for detaching
it. Do not remove or unmount a shared bpffs mount used by other applications.

## Command reference

### `cindersentineld`

The daemon requires `--backend tc|xdp` and `--iface <name>`.

| Option | Meaning / default |
| --- | --- |
| `--obj <path>` | BPF object; defaults to the corresponding `bazel-bin/cindersentinel_{tc,xdp}.bpf.o` relative to the working directory. |
| `--sec <name>` | Program section; defaults to `classifier` for TC and `xdp` for XDP. |
| `--xdp-mode generic\|native` | XDP attachment mode; default `generic`. |
| `--pin-root <path>` | Base pin directory; default `/sys/fs/bpf/cindersentinel`. |
| `--no-pin` | Use fresh maps without reusing or creating pins. Existing pins may then describe a different program, not this instance. |
| `--interval-ms <n>` | Counter-print interval; default `1000`. |
| `--once` | Attach, print one sample, **detach**, and exit. Not a persistent-attach command. |
| `--detach` | Detach only; does not load an object or delete map pins. For XDP, specify the mode used to attach. |
| `--help` | Show usage. |

Normal SIGINT/SIGTERM shutdown detaches the program but leaves its map pins.
Abrupt termination can leave an attachment active. TC startup/cleanup can affect
existing ingress and egress TC hooks; XDP startup replaces the selected mode's
attachment. These operations are not ownership-safe handovers. Avoid competing
daemons or unrelated TC/XDP users on the same test interface.

### `cindersentinel`

| Command | Purpose |
| --- | --- |
| `aura` | Show current runtime rules from pinned maps. |
| `embers [--watch] [--interval-ms N]` | Show or watch counters. |
| `etch icmp forbid\|let\|show` | Change or inspect the ICMPv4 switch. |
| `etch tcp\|udp forbid\|let <port>` | Block or unblock one destination port. Use `etch tcp show` or `etch udp show` to list blocked ports. |
| `etch ipv4_frag\|ipv4_encap drop\|let\|show` | Change or inspect the corresponding IPv4 policy. |
| `try <policy.cbor> [--out <canonical.cbor>]` | Parse and validate; write canonical output when requested. Noncanonical input without `--out` is rejected. |
| `gate <policy.cbor>` | Require canonical input and run the Aegis gate. |
| `aware <policy.cbor>` | Print a policy summary without applying it; warn if the input is noncanonical. |
| `invoke <policy.cbor>` | Validate and apply a canonical policy, recording it in history. |
| `stepback` | Apply the previous history entry; requires at least two entries. |

Runtime commands (`aura`, `embers`, `etch`, `invoke`, `stepback`) accept:

| Option | Default |
| --- | --- |
| `--iface <name>` | Required |
| `--backend tc\|xdp\|all` | `all` |
| `--pin-base <path>` | `/sys/fs/bpf/cindersentinel` |
| `--state-root <path>` | `/var/lib/cindersentinel`; relevant to state-changing commands |

**Choose a backend explicitly when only one is running.** With `all`, mutations
require pinned maps for both backends. Inspection can use the available backend
and warn about the missing one. The presence of pins does not prove a program is
currently attached.

The daemon calls its pin option `--pin-root`; the CLI calls it `--pin-base`.
They must point to the same base directory.

## Policy format and workflow

Policies are **binary CBOR with unsigned-integer keys**, not JSON, YAML, or CBOR
maps with string field names. The stable numeric mapping is in
[`src/policy/keys.h`](src/policy/keys.h); validation is implemented in
[`src/policy/scheme.cpp`](src/policy/scheme.cpp).

### Schema

| Root key | Field | Accepted value / default |
| --- | --- | --- |
| `1` | `kind` | Required: `"cindersentinel.policy"` |
| `2` | `v` | Required: `1` |
| `3` | `default_action` | Optional; only `0` (`let`) is supported |
| `4` | `rules` | Required array; may be empty |
| `5` | IPv4 fragments | `0` = let, `1` = forbid; omitted means forbid |
| `6` | Other IPv4 protocols (`ipv4_encap`) | `0` = let, `1` = forbid; omitted means let |

Each rule is a map:

| Rule key | Field | Accepted value |
| --- | --- | --- |
| `1` | Action | Required: `1` (`forbid`); allow rules are not supported |
| `2` | Protocol | Required: `1` = ICMP, `2` = TCP, `3` = UDP |
| `3` | Destination ports | Absent for ICMP; a nonempty array for TCP/UDP |

Protocol values are project enums, **not IP protocol numbers**. Port entries may
be integers or inclusive `[low, high]` pairs, with bounds from 1 through 65535.
Unknown fields, invalid ranges, and unsupported actions are rejected.

For example, this **CBOR diagnostic notation** describes an ICMP block and
TCP/UDP port blocks; it is not a text file the CLI can read directly:

```text
{
  1: "cindersentinel.policy",
  2: 1,
  3: 0,
  4: [
    {1: 1, 2: 1},
    {1: 1, 2: 2, 3: [[22, 22], [8000, 8099]]},
    {1: 1, 2: 3, 3: [[53, 53], [10000, 10010]]}
  ],
  5: 1,
  6: 0
}
```

This blocks ICMPv4, TCP destination port 22 and ports 8000–8099, and UDP destination
port 53 and ports 10000–10010. Fragmented IPv4 is dropped; other IPv4 protocols are
allowed. Rules form a blocklist, not first-match processing with allow exceptions.

### Canonicalization and limits

Canonicalization sorts map keys, uses shortest CBOR encodings, converts single
ports to ranges, and sorts/merges overlapping or adjacent ranges within a rule.
The effective policy also merges ranges across rules of the same protocol.

Duplicate or non-unsigned map keys, indefinite-length items, tags, floats,
unsupported simple values, and trailing bytes are rejected. Canonicalization
preserves rule order/grouping and optional-field presence: two policies with the
same effective rules can still have different canonical bytes and SHA-256 hashes.

The C++ policy path limits inputs to **1 MiB**, **262,144 decoded items**, nesting
depth **64**, and **4,096 rules**. Aegis additionally limits the merged ranges to
**4,096 per protocol** and checks port-expansion limits defined in
[`src/policy/limits.h`](src/policy/limits.h).

### Validate, apply, and roll back

Generate a minimal canonical policy with the included helper:

```sh
sudo bash scripts/make-min-policy.sh /tmp/policy.cbor
./bazel-bin/cindersentinel-aegis /tmp/policy.cbor
```

This policy has no port or ICMP blocks, drops fragments, and allows other IPv4
protocols. The standalone C++ validator does not require root.

For a policy produced by your own CBOR encoder, use `try --out` to normalize it.
The CLI's gate commands find `cindersentinel-aegis` through **root's PATH**; merely
setting `CINDERSENTINEL_AEGIS` does not override the gate when the CLI is root.
For a trusted checkout, set the path explicitly:

```sh
sudo env PATH="$PWD/bazel-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  ./bazel-bin/cindersentinel try /tmp/policy.cbor --out /tmp/canonical.cbor
```

With the TC lab daemon running, apply the canonical policy, make a change,
and undo that change. Repeat the lab setup first if you have already cleaned it up:

```sh
sudo env PATH="$PWD/bazel-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  ./bazel-bin/cindersentinel invoke /tmp/canonical.cbor \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --state-root /tmp/cindersentinel-demo

sudo ./bazel-bin/cindersentinel etch tcp forbid 8080 \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --state-root /tmp/cindersentinel-demo

sudo ./bazel-bin/cindersentinel stepback \
  --iface cs-vethA --backend tc --pin-base /run/bpf/cindersentinel \
  --state-root /tmp/cindersentinel-demo
```

`etch` mutations also create policy snapshots. `stepback` removes the latest
history entry and restores its predecessor; it is not a daemon restart command.

## Runtime maps and persistent state

Default map pins:

```text
/sys/fs/bpf/cindersentinel/<iface>/<tc|xdp>/maps/
├── cs_cnt
├── cs_blk_icmp
├── cs_blk_tcp
├── cs_blk_udp
├── cs_blk_ipv4_frag
└── cs_blk_ipv4_encap
```

Default disk state:

```text
/var/lib/cindersentinel/<iface>/
├── lock
├── active
├── history
└── policies/
    └── <sha256>.cbor
```

- `active` contains the policy hash, kind/version, update timestamp, and source
  command as `key=value` metadata.
- `history` stores hashes from oldest to newest, retaining up to 64 entries by
  default and suppressing consecutive duplicates. Trimming history does not
  garbage-collect stored policy blobs.
- Disk state is per interface, **not per backend**. Pins are per interface/backend,
  but neither naming scheme includes a network-namespace identifier. Use separate
  bases/state roots when interface names collide across namespaces.
- Restarting the daemon reuses surviving pins. It does **not** automatically
  replay disk policy history; reboot recovery must not be assumed.
- Map changes happen entry by entry, with best-effort rollback on failures. They
  are not packet-atomic, including across TC and XDP.
- State files use temporary-file replacement and `fsync`, but map updates,
  `history`, and `active` are not one transaction. Errors or crashes can leave
  runtime and persisted state out of sync.

Prefer the pinned-map CLI over the older map-name-based `scripts/rules.sh` and
`scripts/watch-counters.sh` helpers, especially with multiple instances. Direct
map edits bypass policy validation and history tracking. Similarly,
`scripts/xdp-attach.sh` is a low-level attachment helper, not a replacement for the
daemon's pinned-map workflow.

## Testing, fuzzing, and coverage

### Standard tests

```sh
bazel test //...
bazel test --config=fuzz //:policy_test
```

The default suite includes:

- `policy_test`: CBOR, schema validation, canonicalization, hashing, and the C++
  Aegis API.
- `artifacts_test`: standalone validation and ELF/BTF checks for both BPF objects.

These tests require neither root nor live BPF attachment. The second command
runs the C++ policy test with AddressSanitizer instrumentation.

### Privileged integration tests

The lifecycle script exercises pinned maps, `etch`, `invoke`, and `stepback` on
real TC/XDP attachments. Run it only in a disposable environment. It rebuilds as
root, recreates the lab namespaces, and mounts bpffs at `/run/bpf`.

Ensure the pinned Bazel version is available to root and the C++ gate is in
sudo's executable search path. For example:

```sh
sudo install -m 0755 bazel-bin/cindersentinel-aegis /usr/local/bin/cindersentinel-aegis
sudo bash scripts/test-policy-lifecycle.sh tc
sudo bash scripts/test-policy-lifecycle.sh xdp
sudo bash scripts/netns-down.sh
```

Map pins and disk history require separate cleanup. These tests are not part of
the default CI job.

### Ada validator status

```sh
bazel build //:cindersentinel-aegis-ada
bazel test //:ada_test
```

**Known issue:** the current Ada validator rejects a minimal valid policy with
`aegis: unexpected error`. This was reproduced with both Bazel and a direct GNAT
build. The optional parity test therefore fails, and differential fuzzing can
stop on existing mismatches. Ada also differs in some canonicalization and limit
checks; it is not currently an interchangeable validator.

The standard C++ gate and ordinary C++/BPF workflow do not depend on Ada.

### Differential fuzzing

Generate seeds with the dependency-free Python generator and build the fuzzer:

```sh
python3 fuzzer/cbor/scripts/gen_seed_corpus.py
bash scripts/build-fuzzer.sh

CINDERSENTINEL_AEGIS="$PWD/bazel-bin/cindersentinel-aegis-ada" \
  ./bazel-bin/cindersentinel-cbor-fuzzer -runs=1000 fuzzer/cbor/corpus
```

The harness compares success/failure and normalized error messages. A mismatch,
validator timeout, or failed validator execution is treated as a crash. The Ada
subprocess timeout defaults to 1000 ms and can be changed with
`CINDERSENTINEL_AEGIS_TIMEOUT_MS`.

`--config=fuzz` selects Clang and instruments C++ dependencies with
`fuzzer-no-link,address`; only the fuzzer binary links libFuzzer's `main`.
`fuzzer/cbor/scripts/repro.sh <input>` reproduces one input, while
`repro-corpus.sh` iterates a corpus. These workflows remain subject to the known
Ada issue above.

### Coverage and containers

```sh
bazel build --config=coverage //:cindersentinel-cbor-fuzzer //:cindersentinel-aegis-ada
```

Coverage adds LLVM source-based instrumentation with workspace-relative source
paths. Container helpers install the toolchain and run the same Bazel targets:

```sh
# Requires Podman; generate the seed corpus first.
bash fuzzer/cbor/scripts/podman-fuzz.sh build-image
FUZZ_TIME_SEC=60 bash fuzzer/cbor/scripts/podman-fuzz.sh run-fuzz
bash fuzzer/cbor/scripts/podman-fuzz.sh run-cov
```

`build-image` pulls the base image and checks dependency installation; it does
not save a preconfigured toolchain image. Each disposable container installs its
dependencies again. Defaults are Debian 13, seed inputs in `fuzzer/cbor/corpus`,
an additional corpus in `fuzzer/cbor/corpus.run`, crash artifacts in
`fuzzer/cbor/artifacts`, and coverage HTML in `fuzzer/cbor/coverage-html`.
The current fuzz wrapper passes the seed directory first, so libFuzzer writes
new discoveries into `corpus`, not `corpus.run`. Corpus replay and coverage runs
can also stop on the current validator mismatches. See the script's `--help` for
overrides.

## CI

[GitHub Actions](.github/workflows/build.yml) runs the Debian 13 Podman build:

```sh
bash scripts/ci/podman-build.sh
```

It builds the release and Ada targets, runs the standard tests, and builds the
fuzzer. It does not run the known-failing Ada parity test, a fuzz campaign, or
privileged kernel integration tests.

The container installer checks the downloaded Bazel binary's SHA-256 and pinned
version. Outputs are copied with symlinks dereferenced into `artifacts/` before
the container is removed; GitHub Actions uploads that directory.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `aegis: gate failed (exit 127)` | Make `cindersentinel-aegis` available in root's PATH, as shown in the policy workflow. The CLI ignores its environment override when root. |
| Missing pins / `backend=all requires pinned maps for both tc and xdp` | Select the backend you actually attached and use matching `--pin-base` / `--pin-root` values. |
| Pinning fails or maps are invisible across namespaces | Check that the path is on bpffs and visible in both contexts. The lab uses `/run/bpf`. |
| `setrlimit` or BPF permission errors in a container | A normal build container is not necessarily permitted to raise memlock limits, load BPF, or change host networking. Use a suitably privileged disposable test environment. |
| Native XDP attachment fails | Check driver support or explicitly use `--xdp-mode generic`; there is no automatic fallback. |
| Rules/counters survive a restart | Existing pins are reused. Stopping/detaching and removing only the relevant pins are separate operations. |
| Counters are readable but traffic is not filtered | Pins can outlive the attachment. Check daemon lifetime and the actual interface attachment. |
| Ada parity test or differential fuzzer reports a mismatch | See the known Ada limitation; building the binary successfully does not establish validator parity. |

## Repository layout

```text
bpf/                  Shared packet parser/filter and TC/XDP entry points
src/cindersentineld.cpp  Attachment, pinning, and daemon counter loop
src/cindersentinel.cpp   CLI commands and policy lifecycle
src/policy/           CBOR, schema, hashing, state store, and map updates
src/maps/             Pinned-map access and counter helpers
src/runtime/          Backend selection and runtime/state synchronization
src/io_utils/         File and I/O helpers
aegis/src/            C++ validation API/CLI and experimental Ada validator
fuzzer/cbor/          Differential libFuzzer harness and corpus tooling
tests/                Unprivileged tests and optional Ada parity test
scripts/              Build wrappers, network lab, and development helpers
tools/build/          Starlark BPF/Ada rules and local toolchain discovery
BUILD.bazel           Build and test targets
MODULE.bazel          Bazel module dependencies
.github/workflows/    Container build and artifact publication
```

## License

CinderSentinel is distributed under the **GNU General Public License, version 2**.
See [LICENSE](LICENSE).
