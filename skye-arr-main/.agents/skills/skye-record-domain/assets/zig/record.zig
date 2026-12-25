//! Record Domain hot path: domain-separated chain hashing and tick framing.
//! Import from zig/lib.zig with: _ = @import("record.zig");
//! C ABI contract: caller owns all buffers; no allocation; no retained pointers;
//! integer arithmetic only; 0 return means invalid input or insufficient capacity.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const domain = "skye-record/v1\x00";

export fn skye_record_chain_hash(
    prev_hash: [*]const u8,
    tick_id: u64,
    payload: [*]const u8,
    len: usize,
    out: [*]u8,
) void {
    var h = Sha256.init(.{});
    h.update(domain);
    h.update(prev_hash[0..32]);
    var id_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &id_le, tick_id, .little);
    h.update(&id_le);
    h.update(payload[0..len]);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    @memcpy(out[0..32], &digest);
}

/// Outer framing matches messaging.zig: 4-byte little-endian inner length.
/// Inner payload is `tick_id_le_u64 || record_json_bytes`.
export fn skye_record_frame_encode(
    tick_id: u64,
    payload: [*]const u8,
    len: usize,
    out: [*]u8,
    cap: usize,
) usize {
    if (len > 0x00ffffff - 8) return 0;
    const inner_len: usize = 8 + len;
    if (cap < 4 + inner_len) return 0;
    const n: u32 = @intCast(inner_len);
    out[0] = @intCast(n & 0xff);
    out[1] = @intCast((n >> 8) & 0xff);
    out[2] = @intCast((n >> 16) & 0xff);
    out[3] = @intCast((n >> 24) & 0xff);
    var id_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &id_le, tick_id, .little);
    @memcpy(out[4..12], &id_le);
    if (len > 0) @memcpy(out[12 .. 12 + len], payload[0..len]);
    return 4 + inner_len;
}

test "frame length and capacity refusal" {
    const Testing = std.testing;
    var out: [64]u8 = undefined;
    const wrote = skye_record_frame_encode(9, "abc", 3, &out, out.len);
    try Testing.expectEqual(@as(usize, 15), wrote);
    try Testing.expectEqualSlices(u8, &[_]u8{ 11, 0, 0, 0 }, out[0..4]);
    try Testing.expectEqual(@as(usize, 0), skye_record_frame_encode(9, "abc", 3, &out, 14));
}
