"""Native Linux eBPF and Ada build rules, backed by local system toolchains."""

def _bpf_toolchain_impl(ctx):
    root = ctx.file.compiler.dirname
    return [platform_common.ToolchainInfo(
        compiler = ctx.file.compiler,
        headers = depset(ctx.files.headers),
        include_dirs = [root + "/include"],
        resource_dir = root + "/clang-resource",
        target_arch = ctx.attr.target_arch,
    )]

bpf_toolchain = rule(
    implementation = _bpf_toolchain_impl,
    attrs = {
        "compiler": attr.label(allow_single_file = True, mandatory = True, cfg = "exec"),
        "headers": attr.label_list(allow_files = True),
        "target_arch": attr.string(mandatory = True, values = ["x86", "arm64"]),
    },
)

def _bpf_object_impl(ctx):
    toolchain = ctx.toolchains["//tools/build:bpf_toolchain_type"]
    args = ctx.actions.args()
    args.add_all(["-O2", "-g", "-target", "bpfel"])
    args.add("-D__TARGET_ARCH_" + toolchain.target_arch)
    args.add_all(toolchain.include_dirs, before_each = "-isystem")
    args.add("-resource-dir", toolchain.resource_dir)
    args.add("-c", ctx.file.src)
    args.add("-o", ctx.outputs.out)
    ctx.actions.run(
        executable = toolchain.compiler,
        arguments = [args],
        inputs = depset([ctx.file.src] + ctx.files.hdrs, transitive = [toolchain.headers]),
        outputs = [ctx.outputs.out],
        mnemonic = "BpfCompile",
        progress_message = "Compiling eBPF %{label}",
        execution_requirements = {"no-remote": "1"},
    )
    return [DefaultInfo(files = depset([ctx.outputs.out]))]

bpf_object = rule(
    implementation = _bpf_object_impl,
    attrs = {
        "src": attr.label(allow_single_file = [".c"], mandatory = True),
        "hdrs": attr.label_list(allow_files = [".h"]),
        "out": attr.output(mandatory = True),
    },
    toolchains = ["//tools/build:bpf_toolchain_type"],
)

def _ada_toolchain_impl(ctx):
    return [platform_common.ToolchainInfo(
        compiler = ctx.file.compiler,
        path = ctx.attr.path,
    )]

ada_toolchain = rule(
    implementation = _ada_toolchain_impl,
    attrs = {
        "compiler": attr.label(allow_single_file = True, mandatory = True, cfg = "exec"),
        "path": attr.string(mandatory = True),
    },
)

def _ada_binary_impl(ctx):
    toolchain = ctx.toolchains["//tools/build:ada_toolchain_type"]
    binary = ctx.actions.declare_file(ctx.label.name)
    objects = ctx.actions.declare_directory(ctx.label.name + ".objs")
    ctx.actions.run_shell(
        # GNAT writes .o/.ali files even for a single source. Keep all of them in
        # a declared output directory, never in the workspace or action cwd.
        command = 'mkdir -p "$2" && "$1" -gnat2012 -O2 -g -D "$2" -o "$3" "$4"',
        arguments = [toolchain.compiler.path, objects.path, binary.path, ctx.file.src.path],
        inputs = [ctx.file.src],
        tools = [toolchain.compiler],
        outputs = [binary, objects],
        env = {"PATH": toolchain.path},
        mnemonic = "AdaCompile",
        progress_message = "Compiling Ada %{label}",
        execution_requirements = {"no-remote": "1"},
    )
    return [
        DefaultInfo(executable = binary, files = depset([binary])),
        OutputGroupInfo(objects = depset([objects])),
    ]

ada_binary = rule(
    implementation = _ada_binary_impl,
    attrs = {"src": attr.label(allow_single_file = [".adb"], mandatory = True)},
    executable = True,
    toolchains = ["//tools/build:ada_toolchain_type"],
)
