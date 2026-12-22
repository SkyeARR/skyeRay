//! PKCS#11 test module. The desk loads this .so. It is not a hidden token.
//!
//! `C_Sign` on `CKM_ECDSA` returns a high-S DER blob so the middleware has to
//! unpack it and force low-S. Hashed ECDSA mechanisms are refused.

const std = @import("std");

const CKR_OK: u64 = 0;
const CKR_CANT_LOCK: u64 = 0x10;
const CKR_MECHANISM_INVALID: u64 = 0x70;
const CKR_USER_ALREADY_LOGGED_IN: u64 = 0x100;
const CKR_FUNCTION_FAILED: u64 = 0x6;
const CKF_OS_LOCKING_OK: u64 = 0x2;
const CKF_TOKEN_INITIALIZED: u64 = 0x400;
const CKU_USER: u64 = 1;
const CKO_PUBLIC_KEY: u64 = 2;
const CKO_PRIVATE_KEY: u64 = 3;
const CKK_EC: u64 = 3;
const CKK_EC_EDWARDS: u64 = 0x40;
const CKA_CLASS: u64 = 0;
const CKA_LABEL: u64 = 3;
const CKA_KEY_TYPE: u64 = 0x100;
const CKA_ID: u64 = 0x102;
const CKA_SENSITIVE: u64 = 0x103;
const CKA_SIGN: u64 = 0x108;
const CKA_VERIFY: u64 = 0x10A;
const CKA_EXTRACTABLE: u64 = 0x162;
const CKA_EC_POINT: u64 = 0x181;
const CKA_VALUE: u64 = 0x11;
const CKM_ECDSA: u64 = 0x1041;
const CKM_EDDSA: u64 = 0x1057;

const N = [32]u8{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
};
const HALF = [32]u8{
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
};

const CkAttribute = extern struct {
    kind: u64,
    value: ?*anyopaque,
    value_len: u64,
};
const CkMechanism = extern struct {
    mechanism: u64,
    parameter: ?*anyopaque,
    parameter_len: u64,
};
const CkVersion = extern struct { major: u8, minor: u8 };
const CkTokenInfo = extern struct {
    label: [32]u8,
    manufacturer_id: [32]u8,
    model: [16]u8,
    serial_number: [16]u8,
    flags: u64,
    max_session_count: u64,
    session_count: u64,
    max_rw_session_count: u64,
    rw_session_count: u64,
    max_pin_len: u64,
    min_pin_len: u64,
    total_public_memory: u64,
    free_public_memory: u64,
    total_private_memory: u64,
    free_private_memory: u64,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [16]u8,
};
const CkInitArgs = extern struct {
    create_mutex: ?*anyopaque,
    destroy_mutex: ?*anyopaque,
    lock_mutex: ?*anyopaque,
    unlock_mutex: ?*anyopaque,
    flags: u64,
    reserved: ?*anyopaque,
};

const Object = struct {
    used: bool = false,
    class: u64 = 0,
    key_type: u64 = 0,
    sign: bool = false,
    verify: bool = false,
    sensitive: bool = true,
    extractable: bool = false,
    label: [64]u8 = @splat(0),
    label_len: usize = 0,
    id: [32]u8 = @splat(0),
    id_len: usize = 0,
    point: [80]u8 = @splat(0),
    point_len: usize = 0,
    value: [64]u8 = @splat(0),
    value_len: usize = 0,
};

const Session = struct {
    open: bool = false,
    mechanism: u64 = 0,
    key: u64 = 0,
    active: bool = false,
};

var ready = false;
var logged_in = false;
var objects: [8]Object = @splat(.{});
var sessions: [16]Session = @splat(.{});
var find_class: u64 = 0;
var find_index: usize = 0;
var secp_public: [65]u8 = @splat(0);
var ed_public: [32]u8 = @splat(0);

export fn C_Initialize(args: ?*anyopaque) callconv(.c) u64 {
    if (args) |raw| {
        const init: *const CkInitArgs = @ptrCast(@alignCast(raw));
        if (init.flags & CKF_OS_LOCKING_OK == 0) return CKR_CANT_LOCK;
    }
    if (!ready) provision() catch return CKR_FUNCTION_FAILED;
    ready = true;
    return CKR_OK;
}

export fn C_Finalize(args: ?*anyopaque) callconv(.c) u64 {
    _ = args;
    logged_in = false;
    sessions = @splat(.{});
    return CKR_OK;
}

export fn C_GetSlotList(present: u8, list: ?[*]u64, count: *u64) callconv(.c) u64 {
    _ = present;
    if (list == null) {
        count.* = 1;
        return CKR_OK;
    }
    if (count.* < 1) return CKR_FUNCTION_FAILED;
    list.?[0] = 0;
    count.* = 1;
    return CKR_OK;
}

export fn C_GetTokenInfo(slot: u64, info: *CkTokenInfo) callconv(.c) u64 {
    _ = slot;
    info.* = std.mem.zeroes(CkTokenInfo);
    set_padded(&info.label, "skye-desk");
    set_padded(&info.manufacturer_id, "skye-zig");
    set_padded(&info.model, "zig-hsm");
    set_padded(&info.serial_number, "zig-1");
    info.flags = CKF_TOKEN_INITIALIZED;
    return CKR_OK;
}

export fn C_OpenSession(slot: u64, flags: u64, app: ?*anyopaque, notify: ?*anyopaque, session: *u64) callconv(.c) u64 {
    _ = slot;
    _ = flags;
    _ = app;
    _ = notify;
    for (&sessions, 0..) |*row, index| {
        if (!row.open) {
            row.* = .{ .open = true };
            session.* = index + 1;
            return CKR_OK;
        }
    }
    return CKR_FUNCTION_FAILED;
}

export fn C_CloseSession(session: u64) callconv(.c) u64 {
    if (session == 0 or session > sessions.len) return CKR_FUNCTION_FAILED;
    sessions[session - 1] = .{};
    return CKR_OK;
}

export fn C_Login(session: u64, user: u64, pin: [*]const u8, pin_len: u64) callconv(.c) u64 {
    _ = session;
    if (user != CKU_USER or pin_len == 0) return CKR_FUNCTION_FAILED;
    _ = pin;
    if (logged_in) return CKR_USER_ALREADY_LOGGED_IN;
    logged_in = true;
    return CKR_OK;
}

export fn C_Logout(session: u64) callconv(.c) u64 {
    _ = session;
    logged_in = false;
    return CKR_OK;
}

export fn C_FindObjectsInit(session: u64, template: [*]CkAttribute, count: u64) callconv(.c) u64 {
    _ = session;
    find_class = CKO_PRIVATE_KEY;
    find_index = 0;
    var index: u64 = 0;
    while (index < count) : (index += 1) {
        if (template[index].kind == CKA_CLASS and template[index].value != null and template[index].value_len >= 8) {
            const raw: [*]const u8 = @ptrCast(template[index].value);
            find_class = std.mem.readInt(u64, raw[0..8], .little);
        }
    }
    return CKR_OK;
}

export fn C_FindObjects(session: u64, found: [*]u64, max: u64, count: *u64) callconv(.c) u64 {
    _ = session;
    count.* = 0;
    if (max == 0) return CKR_OK;
    while (find_index < objects.len) {
        const object = objects[find_index];
        const handle = find_index + 1;
        find_index += 1;
        if (object.used and object.class == find_class) {
            found[0] = handle;
            count.* = 1;
            return CKR_OK;
        }
    }
    return CKR_OK;
}

export fn C_FindObjectsFinal(session: u64) callconv(.c) u64 {
    _ = session;
    return CKR_OK;
}

export fn C_SignInit(session: u64, mechanism: *CkMechanism, key: u64) callconv(.c) u64 {
    if (session == 0 or session > sessions.len or !sessions[session - 1].open) return CKR_FUNCTION_FAILED;
    if (hashed_ecdsa(mechanism.mechanism)) return CKR_MECHANISM_INVALID;
    if (mechanism.mechanism != CKM_ECDSA and mechanism.mechanism != CKM_EDDSA) return CKR_MECHANISM_INVALID;
    sessions[session - 1].mechanism = mechanism.mechanism;
    sessions[session - 1].key = key;
    sessions[session - 1].active = true;
    return CKR_OK;
}

export fn C_Sign(session: u64, data: [*]const u8, data_len: u64, sig: ?[*]u8, sig_len: *u64) callconv(.c) u64 {
    if (session == 0 or session > sessions.len or !sessions[session - 1].active) return CKR_FUNCTION_FAILED;
    var blob: [96]u8 = undefined;
    const wrote = sign_blob(sessions[session - 1], data[0..data_len], &blob) catch return CKR_FUNCTION_FAILED;
    if (sig == null) {
        sig_len.* = wrote;
        return CKR_OK;
    }
    if (sig_len.* < wrote) return CKR_FUNCTION_FAILED;
    @memcpy(sig.?[0..wrote], blob[0..wrote]);
    sig_len.* = wrote;
    sessions[session - 1].active = false;
    return CKR_OK;
}

export fn C_GetAttributeValue(session: u64, object: u64, template: [*]CkAttribute, count: u64) callconv(.c) u64 {
    _ = session;
    if (object == 0 or object > objects.len or !objects[object - 1].used) return CKR_FUNCTION_FAILED;
    const item = objects[object - 1];
    var index: u64 = 0;
    while (index < count) : (index += 1) {
        var bytes: [80]u8 = undefined;
        const len = attribute(&item, template[index].kind, &bytes);
        if (template[index].value == null) {
            template[index].value_len = len;
            continue;
        }
        if (template[index].value_len < len) return CKR_FUNCTION_FAILED;
        const dest: [*]u8 = @ptrCast(template[index].value);
        @memcpy(dest[0..len], bytes[0..len]);
        template[index].value_len = len;
    }
    return CKR_OK;
}

export fn C_GenerateKeyPair(
    session: u64,
    mechanism: *CkMechanism,
    public_template: [*]CkAttribute,
    public_count: u64,
    private_template: [*]CkAttribute,
    private_count: u64,
    public_handle: *u64,
    private_handle: *u64,
) callconv(.c) u64 {
    _ = session;
    _ = mechanism;
    const public_slot = free_slot() orelse return CKR_FUNCTION_FAILED;
    const private_slot = free_slot() orelse return CKR_FUNCTION_FAILED;
    objects[public_slot] = objects[1];
    objects[public_slot].used = true;
    objects[private_slot] = objects[0];
    objects[private_slot].used = true;
    copy_label(public_template, public_count, &objects[public_slot]);
    copy_label(private_template, private_count, &objects[private_slot]);
    public_handle.* = public_slot + 1;
    private_handle.* = private_slot + 1;
    return CKR_OK;
}

fn hashed_ecdsa(mechanism: u64) bool {
    return mechanism >= 0x1042 and mechanism <= 0x104A;
}

fn provision() !void {
    const Scheme = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    const secret = try Scheme.SecretKey.fromBytes(@as([32]u8, @splat(9)));
    const pair = try Scheme.KeyPair.fromSecretKey(secret);
    secp_public = pair.public_key.toUncompressedSec1();
    const ed = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
    ed_public = ed.public_key.toBytes();

    objects[0] = private_object(CKK_EC, "skye-desk-secp256k1", "skye-secp256k1");
    objects[1] = public_object(CKK_EC, "skye-desk-secp256k1", "skye-secp256k1", &secp_public);
    objects[2] = private_object(CKK_EC_EDWARDS, "skye-desk-ed25519", "skye-ed25519");
    objects[3] = public_object(CKK_EC_EDWARDS, "skye-desk-ed25519", "skye-ed25519", &ed_public);
}

fn private_object(key_type: u64, label: []const u8, id: []const u8) Object {
    var object = Object{ .used = true, .class = CKO_PRIVATE_KEY, .key_type = key_type, .sign = true };
    copy_text(&object.label, &object.label_len, label);
    copy_text(&object.id, &object.id_len, id);
    return object;
}

fn public_object(key_type: u64, label: []const u8, id: []const u8, raw: []const u8) Object {
    var object = Object{ .used = true, .class = CKO_PUBLIC_KEY, .key_type = key_type, .verify = true, .sensitive = false };
    copy_text(&object.label, &object.label_len, label);
    copy_text(&object.id, &object.id_len, id);
    object.point[0] = 0x04;
    object.point[1] = @intCast(raw.len);
    @memcpy(object.point[2 .. 2 + raw.len], raw);
    object.point_len = 2 + raw.len;
    @memcpy(object.value[0..raw.len], raw);
    object.value_len = raw.len;
    return object;
}

fn sign_blob(session: Session, data: []const u8, out: *[96]u8) !u64 {
    if (session.mechanism == CKM_ECDSA) {
        if (data.len != 32) return error.Length;
        const Scheme = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
        const secret = try Scheme.SecretKey.fromBytes(@as([32]u8, @splat(9)));
        const pair = try Scheme.KeyPair.fromSecretKey(secret);
        var digest: [32]u8 = undefined;
        @memcpy(&digest, data[0..32]);
        const signature = try pair.signPrehashed(digest, null);
        var s = signature.s;
        if (cmp_be(&s, &HALF) <= 0) sub_be(&s, &N, &signature.s);
        return der_signature(&signature.r, &s, out);
    }
    if (session.mechanism == CKM_EDDSA) {
        const pair = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
        const signature = try pair.sign(data, null);
        const bytes = signature.toBytes();
        @memcpy(out[0..bytes.len], &bytes);
        return bytes.len;
    }
    return error.Mechanism;
}

fn attribute(object: *const Object, kind: u64, out: *[80]u8) u64 {
    switch (kind) {
        CKA_CLASS => return write_u64(out, object.class),
        CKA_KEY_TYPE => return write_u64(out, object.key_type),
        CKA_SIGN => return write_bool(out, object.sign),
        CKA_VERIFY => return write_bool(out, object.verify),
        CKA_SENSITIVE => return write_bool(out, object.sensitive),
        CKA_EXTRACTABLE => return write_bool(out, object.extractable),
        CKA_LABEL => {
            @memcpy(out[0..object.label_len], object.label[0..object.label_len]);
            return object.label_len;
        },
        CKA_ID => {
            @memcpy(out[0..object.id_len], object.id[0..object.id_len]);
            return object.id_len;
        },
        CKA_EC_POINT => {
            @memcpy(out[0..object.point_len], object.point[0..object.point_len]);
            return object.point_len;
        },
        CKA_VALUE => {
            @memcpy(out[0..object.value_len], object.value[0..object.value_len]);
            return object.value_len;
        },
        else => return 0,
    }
}

fn write_u64(out: *[80]u8, value: u64) u64 {
    std.mem.writeInt(u64, out[0..8], value, .little);
    return 8;
}

fn write_bool(out: *[80]u8, value: bool) u64 {
    out[0] = if (value) 1 else 0;
    return 1;
}

fn copy_text(dest: []u8, len: *usize, text: []const u8) void {
    const n = @min(dest.len, text.len);
    @memcpy(dest[0..n], text[0..n]);
    len.* = n;
}

fn copy_label(template: [*]CkAttribute, count: u64, object: *Object) void {
    var index: u64 = 0;
    while (index < count) : (index += 1) {
        if (template[index].kind == CKA_LABEL and template[index].value != null) {
            const raw: [*]const u8 = @ptrCast(template[index].value);
            const n = @min(@as(usize, 64), @as(usize, @intCast(template[index].value_len)));
            @memcpy(object.label[0..n], raw[0..n]);
            object.label_len = n;
        }
    }
}

fn free_slot() ?usize {
    for (&objects, 0..) |object, index| {
        if (!object.used) return index;
    }
    return null;
}

fn set_padded(dest: []u8, text: []const u8) void {
    @memset(dest, ' ');
    @memcpy(dest[0..text.len], text);
}

fn cmp_be(left: *const [32]u8, right: *const [32]u8) i8 {
    for (left, right) |a, b| {
        if (a < b) return -1;
        if (a > b) return 1;
    }
    return 0;
}

fn sub_be(out: *[32]u8, left: *const [32]u8, right: *const [32]u8) void {
    var borrow: u16 = 0;
    var index: usize = 32;
    while (index > 0) {
        index -= 1;
        const value: u16 = left[index];
        const take: u16 = @as(u16, right[index]) + borrow;
        if (value >= take) {
            out[index] = @intCast(value - take);
            borrow = 0;
        } else {
            out[index] = @intCast(value + 256 - take);
            borrow = 1;
        }
    }
}

fn der_signature(r: *const [32]u8, s: *const [32]u8, out: *[96]u8) u64 {
    var body: [80]u8 = undefined;
    const rlen = der_int(body[0..], r);
    const slen = der_int(body[rlen..], s);
    const total = rlen + slen;
    out[0] = 0x30;
    out[1] = @intCast(total);
    @memcpy(out[2 .. 2 + total], body[0..total]);
    return 2 + total;
}

fn der_int(dest: []u8, scalar: *const [32]u8) usize {
    var start: usize = 0;
    while (start < 31 and scalar[start] == 0) : (start += 1) {}
    const body = scalar[start..];
    const pad: usize = if (body[0] >= 0x80) 1 else 0;
    dest[0] = 0x02;
    dest[1] = @intCast(body.len + pad);
    if (pad == 1) dest[2] = 0;
    @memcpy(dest[2 + pad .. 2 + pad + body.len], body);
    return 2 + pad + body.len;
}
