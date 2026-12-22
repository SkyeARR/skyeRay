//! Cross-chain transaction bytes. RLP length prefixes and the Solana shortvec.

const std = @import("std");

export fn skye_rlp_bytes(input: [*]const u8, len: usize, out: [*]u8, cap: usize) usize {
    if (len == 1 and input[0] < 0x80) {
        if (cap < 1) return 0;
        out[0] = input[0];
        return 1;
    }
    var header: [9]u8 = undefined;
    const header_len = rlp_header(&header, 0x80, len);
    if (header_len + len > cap) return 0;
    @memcpy(out[0..header_len], header[0..header_len]);
    if (len > 0) @memcpy(out[header_len .. header_len + len], input[0..len]);
    return header_len + len;
}

export fn skye_rlp_list(payload: [*]const u8, len: usize, out: [*]u8, cap: usize) usize {
    var header: [9]u8 = undefined;
    const header_len = rlp_header(&header, 0xc0, len);
    if (header_len + len > cap) return 0;
    @memcpy(out[0..header_len], header[0..header_len]);
    if (len > 0) @memcpy(out[header_len .. header_len + len], payload[0..len]);
    return header_len + len;
}

export fn skye_shortvec(value: u64, out: [*]u8, cap: usize) usize {
    var rest = value;
    var written: usize = 0;
    while (true) {
        if (written >= cap) return 0;
        var byte: u8 = @intCast(rest & 0x7f);
        rest >>= 7;
        if (rest != 0) byte |= 0x80;
        out[written] = byte;
        written += 1;
        if (rest == 0) return written;
    }
}

fn rlp_header(out: *[9]u8, offset: u8, len: usize) usize {
    if (len < 56) {
        out[0] = offset + @as(u8, @intCast(len));
        return 1;
    }
    const native = std.mem.toBytes(@as(u64, @intCast(len)));
    var be: [8]u8 = undefined;
    for (0..8) |index| be[index] = native[7 - index];
    var start: usize = 0;
    while (start < 7 and be[start] == 0) : (start += 1) {}
    const width = 8 - start;
    out[0] = offset + 55 + @as(u8, @intCast(width));
    @memcpy(out[1 .. 1 + width], be[start..8]);
    return 1 + width;
}
