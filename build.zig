const std = @import("std");
const fmt = std.fmt;
const heap = std.heap;
const mem = std.mem;
const Compile = std.Build.Step.Compile;
const Target = std.Target;

const wasm_libc_path = "builds/wasm32-freestanding";

fn initLibConfig(b: *std.Build, target: std.Build.ResolvedTarget, lib: *Compile) void {
    lib.root_module.link_libc = true;
    lib.lto = null;
    lib.root_module.addIncludePath(b.path("src/libsodium/include/sodium"));
    lib.root_module.addCMacro("_GNU_SOURCE", "1");
    lib.root_module.addCMacro("CONFIGURED", "1");
    lib.root_module.addCMacro("DEV_MODE", "1");
    lib.root_module.addCMacro("HAVE_ATOMIC_OPS", "1");
    lib.root_module.addCMacro("HAVE_C11_MEMORY_FENCES", "1");
    lib.root_module.addCMacro("HAVE_CET_H", "1");
    lib.root_module.addCMacro("HAVE_GCC_MEMORY_FENCES", "1");
    lib.root_module.addCMacro("HAVE_INLINE_ASM", "1");
    lib.root_module.addCMacro("HAVE_INTTYPES_H", "1");
    lib.root_module.addCMacro("HAVE_STDINT_H", "1");

    const cpu = target.result.cpu;
    const has_wide_mul = if (cpu.arch.isWasm())
        cpu.has(.wasm, .wide_arithmetic)
    else
        Target.ptrBitWidth_arch_abi(cpu.arch, .none) == 64;
    if (has_wide_mul) {
        lib.root_module.addCMacro("HAVE_TI_MODE", "1"); // 64x64 multiplication is slow on 32-bit CPUs, and on WebAssembly without wide arithmetic
    }

    const endian = target.result.cpu.arch.endian();
    switch (endian) {
        .big => lib.root_module.addCMacro("NATIVE_BIG_ENDIAN", "1"),
        .little => lib.root_module.addCMacro("NATIVE_LITTLE_ENDIAN", "1"),
    }

    switch (target.result.os.tag) {
        .linux => {
            lib.root_module.addCMacro("ASM_HIDE_SYMBOL", ".hidden");
            lib.root_module.addCMacro("TLS", "_Thread_local");

            lib.root_module.addCMacro("HAVE_CATCHABLE_ABRT", "1");
            lib.root_module.addCMacro("HAVE_CATCHABLE_SEGV", "1");
            lib.root_module.addCMacro("HAVE_CLOCK_GETTIME", "1");
            lib.root_module.addCMacro("HAVE_GETAUXVAL", "1");
            lib.root_module.addCMacro("HAVE_GETPID", "1");
            lib.root_module.addCMacro("HAVE_MADVISE", "1");
            lib.root_module.addCMacro("HAVE_MLOCK", "1");
            lib.root_module.addCMacro("HAVE_MMAP", "1");
            lib.root_module.addCMacro("HAVE_MPROTECT", "1");
            lib.root_module.addCMacro("HAVE_NANOSLEEP", "1");
            lib.root_module.addCMacro("HAVE_POSIX_MEMALIGN", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD_PRIO_INHERIT", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD", "1");
            lib.root_module.addCMacro("HAVE_RAISE", "1");
            lib.root_module.addCMacro("HAVE_SYSCONF", "1");
            lib.root_module.addCMacro("HAVE_SYS_AUXV_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_MMAN_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_PARAM_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_RANDOM_H", "1");
            lib.root_module.addCMacro("HAVE_WEAK_SYMBOLS", "1");
        },
        .windows => {
            lib.root_module.addCMacro("HAVE_RAISE", "1");
            lib.root_module.addCMacro("HAVE_SYS_PARAM_H", "1");
            if (lib.isStaticLibrary()) {
                lib.root_module.addCMacro("SODIUM_STATIC", "1");
            }
        },
        .macos => {
            lib.root_module.addCMacro("ASM_HIDE_SYMBOL", ".private_extern");
            lib.root_module.addCMacro("TLS", "_Thread_local");

            lib.root_module.addCMacro("HAVE_ARC4RANDOM", "1");
            lib.root_module.addCMacro("HAVE_ARC4RANDOM_BUF", "1");
            lib.root_module.addCMacro("HAVE_CATCHABLE_ABRT", "1");
            lib.root_module.addCMacro("HAVE_CATCHABLE_SEGV", "1");
            lib.root_module.addCMacro("HAVE_CLOCK_GETTIME", "1");
            lib.root_module.addCMacro("HAVE_GETENTROPY", "1");
            lib.root_module.addCMacro("HAVE_GETPID", "1");
            lib.root_module.addCMacro("HAVE_MADVISE", "1");
            lib.root_module.addCMacro("HAVE_MEMSET_S", "1");
            lib.root_module.addCMacro("HAVE_MLOCK", "1");
            lib.root_module.addCMacro("HAVE_MMAP", "1");
            lib.root_module.addCMacro("HAVE_MPROTECT", "1");
            lib.root_module.addCMacro("HAVE_NANOSLEEP", "1");
            lib.root_module.addCMacro("HAVE_POSIX_MEMALIGN", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD_PRIO_INHERIT", "1");
            lib.root_module.addCMacro("HAVE_RAISE", "1");
            lib.root_module.addCMacro("HAVE_SYSCONF", "1");
            lib.root_module.addCMacro("HAVE_SYS_MMAN_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_PARAM_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_RANDOM_H", "1");
            lib.root_module.addCMacro("HAVE_WEAK_SYMBOLS", "1");
        },
        .freestanding => {
            if (target.result.cpu.arch.isWasm()) {
                lib.root_module.link_libc = false;
                lib.root_module.addSystemIncludePath(b.path(wasm_libc_path ++ "/include"));
            }
        },
        .freebsd => {
            lib.root_module.addCMacro("ASM_HIDE_SYMBOL", ".hidden");
            lib.root_module.addCMacro("TLS", "_Thread_local");

            lib.root_module.addCMacro("HAVE_ARC4RANDOM", "1");
            lib.root_module.addCMacro("HAVE_ARC4RANDOM_BUF", "1");
            lib.root_module.addCMacro("HAVE_CATCHABLE_ABRT", "1");
            lib.root_module.addCMacro("HAVE_CATCHABLE_SEGV", "1");
            lib.root_module.addCMacro("HAVE_CLOCK_GETTIME", "1");
            lib.root_module.addCMacro("HAVE_ELF_AUX_INFO", "1");
            lib.root_module.addCMacro("HAVE_GETPID", "1");
            lib.root_module.addCMacro("HAVE_MADVISE", "1");
            lib.root_module.addCMacro("HAVE_MLOCK", "1");
            lib.root_module.addCMacro("HAVE_MMAP", "1");
            lib.root_module.addCMacro("HAVE_MPROTECT", "1");
            lib.root_module.addCMacro("HAVE_NANOSLEEP", "1");
            lib.root_module.addCMacro("HAVE_POSIX_MEMALIGN", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD_PRIO_INHERIT", "1");
            lib.root_module.addCMacro("HAVE_PTHREAD", "1");
            lib.root_module.addCMacro("HAVE_RAISE", "1");
            lib.root_module.addCMacro("HAVE_SYSCONF", "1");
            lib.root_module.addCMacro("HAVE_SYS_AUXV_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_MMAN_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_PARAM_H", "1");
            lib.root_module.addCMacro("HAVE_SYS_RANDOM_H", "1");
            lib.root_module.addCMacro("HAVE_WEAK_SYMBOLS", "1");
        },
        else => {},
    }

    switch (target.result.cpu.arch) {
        .x86_64 => {
            switch (target.result.os.tag) {
                .windows => {},
                else => {
                    lib.root_module.addCMacro("HAVE_AMD64_ASM", "1");
                    lib.root_module.addCMacro("HAVE_AVX_ASM", "1");
                },
            }
            lib.root_module.addCMacro("HAVE_CPUID", "1");
            lib.root_module.addCMacro("HAVE_XGETBV_ASM", "1");
            lib.root_module.addCMacro("HAVE_MMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_EMMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_PMMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_TMMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_SMMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_AVXINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_AVX2INTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_AVX512FINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_WMMINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_SHAINTRIN_H", "1");
            lib.root_module.addCMacro("HAVE_RDRAND", "1");
        },
        .aarch64, .aarch64_be => {
            lib.root_module.addCMacro("HAVE_ARMCRYPTO", "1");
        },
        .wasm32, .wasm64 => {
            lib.root_module.addCMacro("__wasm__", "1");
        },
        else => {},
    }
}

pub fn build(b: *std.Build) !void {
    const io = b.graph.io;
    const build_root = if (@hasField(std.Build, "root")) b.root else b.root();
    const cwd = try build_root.openDir(io, ".", .{});

    const src_path = "src/libsodium";
    const src_dir = try cwd.openDir(io, src_path, .{ .iterate = true });

    var target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const enable_benchmarks = b.option(bool, "enable_benchmarks", "Whether tests should be benchmarks.") orelse false;
    const benchmarks_iterations = b.option(u32, "iterations", "Number of iterations for benchmarks.") orelse 200;
    const wasm_freestanding_libc = b.option(
        bool,
        "wasm_freestanding_libc",
        "Include the built-in libc compatibility layer for wasm32-freestanding.",
    ) orelse true;
    var build_static = b.option(bool, "static", "Build libsodium as a static library.") orelse true;
    var build_shared = b.option(bool, "shared", "Build libsodium as a shared library.") orelse true;

    var build_tests = b.option(bool, "test", "Build the tests (implies -Dstatic=true)") orelse true;

    const wasm_freestanding =
        target.result.cpu.arch.isWasm() and target.result.os.tag == .freestanding;

    if (target.result.cpu.arch.isWasm()) {
        build_shared = false;
    }
    // The test programs need a hosted environment: standard input and output,
    // and files to read the expected results from.
    if (wasm_freestanding) {
        build_tests = false;
    }
    if (build_tests) {
        build_static = true;
    }

    switch (target.result.cpu.arch) {
        .aarch64, .aarch64_be => {
            // ARM CPUs supported by Windows are assumed to have NEON support
            if (target.result.isMinGW()) {
                target.query.cpu_features_add.addFeatureSet(Target.aarch64.featureSet(&.{.neon}));
            }
        },
        else => {},
    }

    const static_lib = b.addLibrary(.{
        .name = if (target.result.isMinGW()) "libsodium-static" else "sodium",
        .linkage = .static,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
        }),
    });
    static_lib.pie = true;
    const shared_lib = b.addLibrary(.{
        .name = if (target.result.isMinGW()) "libsodium" else "sodium",
        .linkage = .dynamic,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .strip = optimize != .debug and !target.result.isMinGW(),
        }),
    });

    // work out which libraries we are building
    var libs: std.ArrayList(*Compile) = .empty;
    defer libs.deinit(heap.page_allocator);
    if (build_static) {
        try libs.append(heap.page_allocator, static_lib);
    }
    if (build_shared) {
        try libs.append(heap.page_allocator, shared_lib);
    }

    const version_files = b.addWriteFiles();
    const version_file = version_files.addCopyFile(b.path("builds/msvc/version.h"), "sodium/version.h");

    const lifetime_flags = .{ "-Xclang", "-fexperimental-lifetime-safety-c", "-Werror=lifetime-safety" };
    const probe = b.runFallible(&(.{
        b.graph.zig_exe, "clang", "-fsyntax-only", "-x", "c", "-", "-Werror=unknown-warning-option",
    } ++ lifetime_flags), .{ .stderr_behavior = .ignore });

    for (libs.items) |lib| {
        b.installArtifact(lib);
        lib.installHeader(b.path(src_path ++ "/include/sodium.h"), "sodium.h");
        lib.installHeadersDirectory(b.path(src_path ++ "/include/sodium"), "sodium", .{
            .exclude_extensions = &.{"version.h"},
        });
        lib.installHeader(version_file, "sodium/version.h");

        lib.root_module.addIncludePath(version_file.dirname());
        initLibConfig(b, target, lib);

        const base_flags = .{
            "-fvisibility=hidden",
            "-fno-strict-aliasing",
            "-fno-strict-overflow",
            "-fwrapv",
            "-flax-vector-conversions",
            "-Werror=vla",
        };
        const flags: []const []const u8 = if (probe == .success) &(base_flags ++ lifetime_flags) else &base_flags;

        if (wasm_freestanding and wasm_freestanding_libc) {
            lib.root_module.addCSourceFiles(.{
                .files = &.{wasm_libc_path ++ "/libc.c"},
                .flags = flags,
            });
        }

        const allocator = heap.page_allocator;

        var walker = try src_dir.walk(allocator);
        while (try walker.next(io)) |entry| {
            const name = entry.basename;
            if (mem.endsWith(u8, name, ".c")) {
                const full_path = try fmt.allocPrint(allocator, "{s}/{s}", .{ src_path, entry.path });

                lib.root_module.addCSourceFiles(.{
                    .files = &.{full_path},
                    .flags = flags,
                });
            } else if (mem.endsWith(u8, name, ".S")) {
                const full_path = try fmt.allocPrint(allocator, "{s}/{s}", .{ src_path, entry.path });
                lib.root_module.addAssemblyFile(b.path(full_path));
            }
        }
    }

    const test_path = "test/default";
    const test_dir = try cwd.openDir(io, test_path, .{ .iterate = true });

    b.installBinFile(test_path ++ "/run.sh", "run.sh");

    const allocator = heap.page_allocator;
    var walker = try test_dir.walk(allocator);

    const test_step = b.step("test", "Run all libsodium tests");

    if (build_tests) {
        while (try walker.next(io)) |entry| {
            const name = entry.basename;
            if (mem.endsWith(u8, name, ".exp")) {
                const full_path = try fmt.allocPrint(allocator, "{s}/{s}", .{ test_path, entry.path });
                b.installBinFile(full_path, name);
                continue;
            }
            if (!mem.endsWith(u8, name, ".c")) {
                continue;
            }
            const exe_name = name[0 .. name.len - 2];
            var exe = b.addExecutable(.{
                .name = exe_name,
                .root_module = b.createModule(.{
                    .target = target,
                    .optimize = optimize,
                    .strip = optimize != .debug,
                    .link_libc = true,
                }),
            });
            exe.root_module.linkLibrary(static_lib);
            exe.root_module.addIncludePath(b.path("src/libsodium/include"));
            exe.root_module.addIncludePath(b.path("test/quirks"));
            const full_path = try fmt.allocPrint(allocator, "{s}/{s}", .{ test_path, entry.path });
            exe.root_module.addCSourceFiles(.{ .files = &.{full_path} });
            if (enable_benchmarks) {
                exe.root_module.addCMacro("BENCHMARKS", "1");
                var buf: [16]u8 = undefined;
                const n = std.fmt.bufPrint(&buf, "{d}", .{benchmarks_iterations}) catch unreachable;
                exe.root_module.addCMacro("ITERATIONS", n);
            }

            b.installArtifact(exe);

            // Add a run step for this test
            const run_test = b.addRunArtifact(exe);
            run_test.setCwd(b.path(test_path));
            test_step.dependOn(&run_test.step);
        }
    }

    tv: {
        const offline = b.option(bool, "offline", "Skip downloading test vectors; use cached files only") orelse false;
        const tv_options = b.addOptions();
        tv_options.addOption(bool, "offline", offline);
        tv_options.addOption([]const u8, "cache_dir", "test/vectors/cache");

        const tv_step = b.step("test-vectors", "Run external test vectors (Rooterberg)");

        const sodium_h = b.path("src/libsodium/include/sodium.h");
        const include_paths = [_]std.Build.LazyPath{
            b.path("src/libsodium/include"),
            b.path("src/libsodium/include/sodium"),
            version_files.getDirectory(),
        };
        const c_mod = if (@hasDecl(std.Build, "addTranslateC")) c: {
            const translate_c = b.addTranslateC(.{
                .root_source_file = sodium_h,
                .target = target,
                .optimize = .debug,
                .link_libc = true,
            });
            for (include_paths) |path| translate_c.addIncludePath(path);
            break :c translate_c.createModule();
        } else c: {
            const dep = b.dependencyStep(tv_step, "translate_c", .{}) orelse break :tv;
            const translate_c = lazyImportTranslateC() orelse break :tv;
            const translator: translate_c.Translator = .init(b, dep, .{
                .c_source_file = sodium_h,
                .target = target,
                .optimize = .debug,
            });
            for (include_paths) |path| translator.addIncludePath(path);
            break :c translator.mod;
        };

        const tv_mod = b.createModule(.{
            .root_source_file = b.path("test/vectors/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        tv_mod.linkLibrary(static_lib);
        tv_mod.addIncludePath(b.path("src/libsodium/include"));
        tv_mod.addOptions("build_options", tv_options);
        tv_mod.addImport("c", c_mod);

        const tv_exe = b.addExecutable(.{
            .name = "test-vectors",
            .root_module = tv_mod,
        });
        const run_tv = b.addRunArtifact(tv_exe);
        tv_step.dependOn(&run_tv.step);
    }
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}
