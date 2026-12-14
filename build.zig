const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const root_module = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    _ = b.addModule("bsvz", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    const lib = b.addLibrary(.{
        .name = "bsvz",
        .root_module = root_module,
        .linkage = .static,
    });
    b.installArtifact(lib);

    // C-compatible static library with exported symbols
    const c_module = b.createModule(.{
        .root_source_file = b.path("src/exports.zig"),
        .target = target,
        .optimize = optimize,
    });
    c_module.addImport("bsvz", root_module);

    const c_lib = b.addLibrary(.{
        .name = "bsvz_c",
        .root_module = c_module,
        .linkage = .static,
    });
    b.installArtifact(c_lib);

    const lib_unit_tests = b.addTest(.{
        .root_module = root_module,
    });
    const run_lib_unit_tests = b.addRunArtifact(lib_unit_tests);
    run_lib_unit_tests.setCwd(b.path("."));

    const test_module = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_module.addImport("bsvz", root_module);

    const integration_tests = b.addTest(.{
        .root_module = test_module,
    });
    const run_integration_tests = b.addRunArtifact(integration_tests);
    run_integration_tests.setCwd(b.path("."));

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_lib_unit_tests.step);
    test_step.dependOn(&run_integration_tests.step);

    // Install the C header next to the libraries.
    b.installFile("include/bsvz.h", "include/bsvz.h");

    // C ABI smoke test: compiles a C program against the header and links
    // libbsvz_c.
    const c_test_module = b.createModule(.{ .target = target, .optimize = optimize });
    c_test_module.addCSourceFile(.{
        .file = b.path("tests/c_abi_test.c"),
        .flags = &.{"-std=c11"},
    });
    c_test_module.addIncludePath(b.path("include"));
    c_test_module.linkLibrary(c_lib);
    c_test_module.link_libc = true;
    const c_test = b.addExecutable(.{
        .name = "c-abi-test",
        .root_module = c_test_module,
    });
    const run_c_test = b.addRunArtifact(c_test);
    test_step.dependOn(&run_c_test.step);

    const bench_module = b.createModule(.{
        .root_source_file = b.path("benchmarks/script_engine.zig"),
        .target = target,
        .optimize = .ReleaseFast,
    });
    bench_module.addImport("bsvz", root_module);

    const bench_exe = b.addExecutable(.{
        .name = "bench-script-engine",
        .root_module = bench_module,
    });
    b.installArtifact(bench_exe);

    const run_bench = b.addRunArtifact(bench_exe);
    const bench_step = b.step("bench", "Run script engine benchmarks");
    bench_step.dependOn(&run_bench.step);

    // Fuzz targets live in tests/fuzz.zig; run them bounded with
    //   zig build fuzz --fuzz=10000
    // The fuzz artifact is built with the LLVM backend: the self-hosted x86_64
    // backend does not emit the sancov instrumentation the fuzzer needs, which
    // shows up as "corrupted coverage file ... pcs_len was zero".
    const fuzz_tests = b.addTest(.{
        .root_module = test_module,
        .use_llvm = true,
    });
    const run_fuzz = b.addRunArtifact(fuzz_tests);
    run_fuzz.setCwd(b.path("."));
    const fuzz_step = b.step("fuzz", "Run fuzz targets (bound with --fuzz=N)");
    fuzz_step.dependOn(&run_fuzz.step);

    // Compile every example so they cannot rot while the API evolves.
    const examples_step = b.step("examples", "Compile all examples");
    for ([_][]const u8{
        "hash_demo.zig",
        "prevout_trace_demo.zig",
        "script_trace_demo.zig",
        "gorillapool_arc_demo.zig",
    }) |example_name| {
        const example_module = b.createModule(.{
            .root_source_file = b.path(b.fmt("examples/{s}", .{example_name})),
            .target = target,
            .optimize = optimize,
        });
        example_module.addImport("bsvz", root_module);
        const example_exe = b.addExecutable(.{
            .name = b.fmt("example-{s}", .{example_name[0 .. example_name.len - 4]}),
            .root_module = example_module,
        });
        examples_step.dependOn(&example_exe.step);
    }
}
