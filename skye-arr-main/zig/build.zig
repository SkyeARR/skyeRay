const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const hotpath = b.addLibrary(.{
        .name = "skye_zig",
        .root_module = b.createModule(.{
            .root_source_file = b.path("lib.zig"),
            .target = target,
            .optimize = optimize,
            .pic = true,
        }),
        .linkage = .static,
    });
    b.installArtifact(hotpath);

    const harness = b.addLibrary(.{
        .name = "skye_pkcs11",
        .root_module = b.createModule(.{
            .root_source_file = b.path("pkcs11.zig"),
            .target = target,
            .optimize = optimize,
        }),
        .linkage = .dynamic,
    });
    b.installArtifact(harness);
}
