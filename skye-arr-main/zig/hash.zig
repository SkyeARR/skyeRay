//! SHA-256, double SHA-256, and Keccak-256. The desk calls these on the sign path.

const std = @import("std");

export fn skye_sha256(input: [*]const u8, len: usize, out: *[32]u8) void {
    std.crypto.hash.sha2.Sha256.hash(input[0..len], out, .{});
}

export fn skye_double_sha256(input: [*]const u8, len: usize, out: *[32]u8) void {
    var first: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(input[0..len], &first, .{});
    std.crypto.hash.sha2.Sha256.hash(&first, out, .{});
}

export fn skye_keccak256(input: [*]const u8, len: usize, out: *[32]u8) void {
    std.crypto.hash.sha3.Keccak256.hash(input[0..len], out, .{});
}
