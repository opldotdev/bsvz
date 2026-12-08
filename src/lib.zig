//! bsvz is a BSV foundation library for Zig.
//! It provides canonical primitives for hashes, keys, script, transactions,
//! SPV verification, broadcasting, BRC-52 certificates, and the BRC-100
//! ProtoWallet.

pub const primitives = @import("primitives/lib.zig");
pub const crypto = @import("crypto/lib.zig");
pub const script = @import("script/lib.zig");
pub const transaction = @import("transaction/lib.zig");
pub const spv = @import("spv/lib.zig");
pub const broadcast = @import("broadcast/lib.zig");
pub const compat = @import("compat/lib.zig");
pub const message = @import("message/lib.zig");
pub const auth = @import("auth/lib.zig");
pub const wallet = @import("wallet/lib.zig");

test {
    @import("util.zig").refAllDeclsRecursive(@This());
}
