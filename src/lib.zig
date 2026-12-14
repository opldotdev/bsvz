//! bsvz is a BSV foundation library for Zig.
//! It provides canonical primitives for hashes, keys, script, transactions,
//! SPV verification, and broadcasting.

/// Canonical primitives: hashes, encodings, elliptic curve and BIPs.
pub const primitives = @import("primitives/lib.zig");
/// Cryptographic helpers: hashing, secp256k1 keys, signatures and ECIES.
pub const crypto = @import("crypto/lib.zig");
/// Script representation, templates, builder and interpreter.
pub const script = @import("script/lib.zig");
/// Transactions, BEEF envelopes and fee models.
pub const transaction = @import("transaction/lib.zig");
/// SPV: block headers, merkle paths and transaction verification.
pub const spv = @import("spv/lib.zig");
/// Transaction broadcasting over WhatsOnChain, TAAL, ARC and HTTP.
pub const broadcast = @import("broadcast/lib.zig");
/// Compatibility facades: WIF, addresses, BSM and ECIES.
pub const compat = @import("compat/lib.zig");
/// Peer messages: BRC-77 signed and BRC-78 encrypted payloads.
pub const message = @import("message/lib.zig");

test {
    @import("util.zig").refAllDeclsRecursive(@This());
}
