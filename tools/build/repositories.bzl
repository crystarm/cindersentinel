"""Discover optional native compilers only when their targets are requested."""

def _compiler(ctx, variable, names):
    override = ctx.os.environ.get(variable)
    if override and "/" in override:
        if not override.startswith("/"):
            fail("%s must be an absolute path or an executable name." % variable)
        path = ctx.path(override)
        if not path.exists:
            fail("%s does not exist: %s" % (variable, path))
        return path
    candidates = [override] if override else names
    for name in candidates:
        path = ctx.which(name)
        if path:
            return path
    fail("Compiler not found: %s. Install it or pass --repo_env=%s=/path/to/compiler." %
         (", ".join(candidates), variable))

def _run(ctx, arguments):
    result = ctx.execute(arguments)
    if result.return_code:
        fail("%s failed:\n%s" % (arguments, result.stderr))
    return result.stdout.strip()

def _bpf_repository_impl(ctx):
    clang = _compiler(ctx, "BPF_CLANG", ["clang", "clang-21", "clang-20", "clang-19", "clang-18"])
    if "bpf" not in _run(ctx, [clang, "--print-targets"]):
        fail("%s has no BPF backend; use a distribution Clang with BPF support." % clang)

    architectures = {
        "amd64": ("x86", "x86_64-linux-gnu"),
        "x86_64": ("x86", "x86_64-linux-gnu"),
        "aarch64": ("arm64", "aarch64-linux-gnu"),
        "arm64": ("arm64", "aarch64-linux-gnu"),
    }
    if ctx.os.arch not in architectures:
        fail("Unsupported native BPF architecture: %s" % ctx.os.arch)
    target_arch, multiarch = architectures[ctx.os.arch]

    ctx.symlink(clang, "clang")
    resource_dir = _run(ctx, [clang, "-print-resource-dir"])
    ctx.symlink(resource_dir + "/include", "clang-resource/include")

    # Declare Linux/libbpf headers as inputs so header edits invalidate objects.
    for directory in ["bpf", "linux", "asm-generic"]:
        path = ctx.path("/usr/include/" + directory)
        if not path.exists:
            fail("Missing %s; install libbpf-dev and linux-libc-dev." % path)
        ctx.symlink(path, "include/" + directory)
    asm = ctx.path("/usr/include/%s/asm" % multiarch)
    if not asm.exists:
        asm = ctx.path("/usr/include/asm")
    if not asm.exists:
        fail("Linux asm headers not found; install linux-libc-dev for the native architecture.")
    ctx.symlink(asm, "include/asm")
    ctx.file("BUILD.bazel", """
load("@cindersentinel//tools/build:rules.bzl", "bpf_toolchain")
package(default_visibility = ["//visibility:public"])
bpf_toolchain(
    name = "toolchain",
    compiler = "clang",
    headers = glob(["include/**/*.h", "clang-resource/include/**/*.h"]),
    target_arch = %r,
)
""" % target_arch)

_bpf_repository = repository_rule(
    implementation = _bpf_repository_impl,
    environ = ["BPF_CLANG", "PATH"],
    local = True,
    configure = True,
)

def _ada_repository_impl(ctx):
    compiler = _compiler(ctx, "GNATMAKE", ["gnatmake"])

    # GNAT may derive companion tool names from its own prefix/version suffix.
    ctx.symlink(compiler, compiler.basename)
    ctx.file("BUILD.bazel", """
load("@cindersentinel//tools/build:rules.bzl", "ada_toolchain")
package(default_visibility = ["//visibility:public"])
ada_toolchain(
    name = "toolchain",
    compiler = %r,
    path = %r,
)
""" % (compiler.basename, str(compiler.dirname) + ":" + ctx.os.environ.get("PATH", "/usr/bin:/bin")))

_ada_repository = repository_rule(
    implementation = _ada_repository_impl,
    environ = ["GNATMAKE", "PATH"],
    local = True,
    configure = True,
)

def _local_tools_impl(_ctx):
    _bpf_repository(name = "local_bpf")
    _ada_repository(name = "local_ada")

local_tools = module_extension(implementation = _local_tools_impl)
