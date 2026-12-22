//! Zig entry for the desk hot path. Importing these files exports their C symbols.

comptime {
    _ = @import("hash.zig");
    _ = @import("tx.zig");
    _ = @import("messaging.zig");
}
