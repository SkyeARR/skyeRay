//! Length-prefixed tick used by the resident desk loop.

export fn skye_tick_encode(input: [*]const u8, len: usize, out: [*]u8, cap: usize) usize {
    if (len > 0x00ffffff or cap < 4 + len) return 0;
    const n: u32 = @intCast(len);
    out[0] = @intCast(n & 0xff);
    out[1] = @intCast((n >> 8) & 0xff);
    out[2] = @intCast((n >> 16) & 0xff);
    out[3] = @intCast((n >> 24) & 0xff);
    if (len > 0) @memcpy(out[4 .. 4 + len], input[0..len]);
    return 4 + len;
}

export fn skye_tick_decode(
    input: [*]const u8,
    len: usize,
    out: [*]u8,
    cap: usize,
    payload_len: *usize,
) usize {
    if (len < 4) return 0;
    const n: usize = @as(usize, input[0]) |
        (@as(usize, input[1]) << 8) |
        (@as(usize, input[2]) << 16) |
        (@as(usize, input[3]) << 24);
    if (len < 4 + n or cap < n) return 0;
    if (n > 0) @memcpy(out[0..n], input[4 .. 4 + n]);
    payload_len.* = n;
    return 4 + n;
}
