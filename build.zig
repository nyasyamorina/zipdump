const std = @import("std");


pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const target = b.standardTargetOptions(.{});

    const main_lib = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .optimize = optimize,
        .target = target,
    });

    const exe = b.addExecutable(.{
        .name = "zipdump",
        .root_module = main_lib,
        .use_llvm = true,
    });

    b.installArtifact(exe);


    const exe_check = b.addExecutable(.{
        .name = "",
        .root_module = main_lib,
    });
    const check_step = b.step("check", "");
    check_step.dependOn(&exe_check.step);
}
