const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const include = std.mem.trimEnd(u8, b.run(&.{ "pkg-config", "--variable=includedir", "libbpf" }), "\n");
    const cc = b.addSystemCommand(&.{ b.graph.zig_exe, "cc", "-target", "bpfel-freestanding", "-O2", "-g", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-Wall", "-Werror", "-I", include });
    // UAPI only: no vmlinux.h or implicit preserve_access_index.
    for ([_][]const u8{ "any-linux-any", switch (target.result.cpu.arch) {
        .x86_64 => "x86-linux-any",
        .aarch64 => "aarch64-linux-any",
        else => @panic("unsupported Linux architecture"),
    } }) |dir| {
        const headers = std.Build.LazyPath.zig_lib.path(b, b.fmt("libc/include/{s}", .{dir}));
        cc.addDirectoryArg2(headers, .{ .prefix = "-I" });
    }
    cc.addFileInput(b.path("src/abi.h"));
    cc.addArg("-c");
    cc.addFileArg(b.path("src/gateway.bpf.c"));
    cc.addArg("-o");
    const obj = cc.addOutputFileArg2("engwiz.bpf.o", .{});
    b.getInstallStep().dependOn(&b.addInstallFile(obj, "lib/engwiz.bpf.o").step);

    const bindings = b.addTranslateC(.{
        .root_source_file = b.path("src/bindings.h"),
        .target = target,
        .optimize = optimize,
    });
    bindings.linkSystemLibrary("libbpf", .{});
    bindings.linkSystemLibrary("libpcre2-8", .{ .use_pkg_config = .force });
    const mod = b.addModule("engwiz", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const c_mod = bindings.createModule();
    mod.addImport("c", c_mod);
    mod.addAnonymousImport("engwiz.bpf.o", .{ .root_source_file = obj });

    const exe = b.addExecutable(.{
        .name = "engwiz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "engwiz", .module = mod }},
        }),
    });
    b.installArtifact(exe);
    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addPassthruArgs();
    b.step("run", "Run Engwiz").dependOn(&run_cmd.step);
    const filters = b.option([]const []const u8, "test-filter", "Select tests by name") orelse &.{};
    const tests = b.addTest(.{ .root_module = mod, .filters = filters });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);
    // Zig 0.17.1's native x86 backend emits no coverage PCs for --fuzz.
    const fuzz = b.addTest(.{ .root_module = mod, .filters = filters, .use_llvm = true });
    b.step("fuzz", "Run instrumented tests with --fuzz").dependOn(&b.addRunArtifact(fuzz).step);

    const suite = b.addExecutable(.{
        .name = "engwiz-integration",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/integration.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    suite.root_module.addImport("c", c_mod);
    suite.root_module.addAnonymousImport("engwiz.bpf.o", .{ .root_source_file = obj });
    b.step("integration-bin", "Install the isolated integration test executable").dependOn(&b.addInstallArtifact(suite, .{}).step);
    const integration = b.addRunArtifact(suite);
    integration.has_side_effects = true;
    b.step("test-integration", "Run isolated Linux network tests (requires privileges)").dependOn(&integration.step);
}
