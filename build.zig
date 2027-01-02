const std = @import("std");

pub fn build(b: *std.Build) !void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const system_bpf = b.systemIntegrationOption("libbpf", .{});
    const system_pcre = b.systemIntegrationOption("pcre2", .{});
    const static = target.result.abi.isMusl() and !system_bpf and !system_pcre;
    const c_optimize: std.builtin.OptimizeMode = if (optimize == .debug) .debug else .fast;

    const obj = b.addObject(.{
        .name = "engwiz.bpf",
        .root_module = b.createModule(.{
            .target = b.resolveTargetQuery(.{ .cpu_arch = .bpfel, .os_tag = .freestanding }),
            .optimize = .fast,
            .strip = false,
            .unwind_tables = .none,
            .stack_protector = false,
            .sanitize_c = .off,
        }),
    });

    const bindings = b.addTranslateC(.{
        .root_source_file = b.path("src/bpf/bindings.h"),
        .target = target,
        .optimize = optimize,
    });
    const libbpf = if (system_bpf) null else try @import("build/libs.zig").libbpf(b, target, c_optimize);
    if (libbpf) |lib| {
        obj.root_module.addIncludePath(lib.getEmittedIncludeTree());
        bindings.addIncludePath(lib.getEmittedIncludeTree());
    } else {
        const include = std.mem.trimEnd(u8, b.run(&.{ "pkg-config", "--variable=includedir", "libbpf" }), "\n");
        obj.root_module.addIncludePath(b.graph.cwdRelativePath(include));
        bindings.linkSystemLibrary("libbpf", .{});
    }

    // Use Zig's Linux UAPI headers for the target architecture.
    for ([_][]const u8{ "any-linux-any", switch (target.result.cpu.arch) {
        .x86_64 => "x86-linux-any",
        .aarch64 => "aarch64-linux-any",
        else => @panic("unsupported Linux architecture"),
    } }) |dir| {
        obj.root_module.addIncludePath(std.Build.LazyPath.zig_lib.path(b, b.fmt("libc/include/{s}", .{dir})));
    }
    obj.root_module.addCSourceFile(.{
        .file = b.path("src/bpf/gateway.bpf.c"),
        .flags = &.{ "-O2", "-g", "-Wall", "-Wextra", "-Wshadow", "-Wundef", "-Werror", "-fdebug-compilation-dir=.", "-fdebug-prefix-map=/nix/store=." },
    });

    const pcre = if (system_pcre) null else (try b.dependencyLazy("pcre2", .{
        .target = target,
        .optimize = c_optimize,
        .linkage = .static,
        .support_jit = true,
        .build_tests = false,
    })).artifact("pcre2-8");
    if (pcre) |lib| {
        bindings.addIncludePath(lib.getEmittedIncludeTree());
    } else {
        bindings.linkSystemLibrary("libpcre2-8", .{ .use_pkg_config = .force });
    }
    const c_mod = bindings.createModule();
    if (libbpf) |lib| c_mod.linkLibrary(lib);
    if (pcre) |lib| c_mod.linkLibrary(lib);
    const bpf = b.createModule(.{ .root_source_file = obj.getEmittedBin() });
    const options: std.Build.Module.CreateOptions = .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "c", .module = c_mod },
            .{ .name = "engwiz.bpf.o", .module = bpf },
        },
    };
    const mod = b.addModule("engwiz", options);

    const exe = b.addExecutable(.{
        .name = "engwiz",
        .linkage = if (static) .static else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .strip = if (static) optimize != .debug else null,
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
    const test_mod = b.createModule(options);
    for ([_][]const u8{ "domain.mrs", "ipcidr.mrs", "mixed.mrs" }) |name| {
        test_mod.addAnonymousImport(name, .{ .root_source_file = b.path(b.fmt("tests/fixtures/{s}", .{name})) });
    }
    const test_step = b.step("test", "Run unit tests");
    for ([_]*std.Build.Module{ test_mod, exe.root_module }) |module| {
        const tests = b.addTest(.{ .root_module = module, .filters = filters });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
    // Zig 0.17.1's native x86 backend emits no coverage PCs for --fuzz.
    const fuzz = b.addTest(.{ .root_module = test_mod, .filters = filters, .use_llvm = true });
    b.step("fuzz", "Run instrumented tests with --fuzz").dependOn(&b.addRunArtifact(fuzz).step);

    const suite = b.addExecutable(.{
        .name = "engwiz-integration",
        .linkage = if (static) .static else null,
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/integration/main.zig"),
            .strip = if (static) optimize != .debug else null,
            .target = target,
            .optimize = optimize,
        }),
    });
    suite.root_module.addImport("c", c_mod);
    suite.root_module.addImport("engwiz", mod);
    b.step("integration-bin", "Install the isolated integration test executable").dependOn(&b.addInstallArtifact(suite, .{}).step);
}
