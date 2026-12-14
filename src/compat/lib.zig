//! Compatibility facades matching the go-sdk `compat` package.

/// WIF private key encoding/decoding.
pub const wif = @import("wif.zig");
/// P2PKH address encoding/decoding.
pub const address = @import("address.zig");
/// Legacy Bitcoin Signed Message signing/verification.
pub const bsm = @import("bsm.zig");
/// Electrum/Bitcore ECIES facade.
pub const ecies = @import("ecies.zig");
