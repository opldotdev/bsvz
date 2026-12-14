//! Public surface of the `primitives` package: re-exports of every primitive module.

/// Fixed-size byte-array aliases.
pub const bytes = @import("bytes.zig");
/// Hex encoding and decoding.
pub const hex = @import("hex.zig");
/// Bitcoin CompactSize (varint) parsing and encoding.
pub const varint = @import("varint.zig");
/// Base58 and Base58Check.
pub const base58 = @import("base58.zig");
/// Network selection and address/WIF version prefixes.
pub const network = @import("network.zig");
/// Satoshi amounts and supply-cap validation.
pub const money = @import("money.zig");
/// 32-byte hashes with display-order hex conversion.
pub const chainhash = @import("chainhash.zig");
/// secp256k1 keys, curve operations and key shares.
pub const ec = @import("ec.zig");
/// ECDSA signature encoding and verification.
pub const ecdsa = @import("ecdsa.zig");
/// Schnorr zero-knowledge proofs.
pub const schnorr = @import("schnorr.zig");
/// AES-CBC with PKCS#7 padding.
pub const aescbc = @import("aescbc.zig");
/// AES-GCM authenticated encryption.
pub const aesgcm = @import("aesgcm.zig");
/// Symmetric key type with nonce-prefixed AES-GCM encryption.
pub const symmetric = @import("symmetric.zig");
/// Shamir key shares and backup format.
pub const keyshares = @import("keyshares.zig");
/// HMAC-DRBG (NIST SP 800-90A).
pub const drbg = @import("drbg.zig");
/// BIP39 mnemonics and seed derivation.
pub const bip39 = @import("bip39.zig");
/// BIP32 hierarchical deterministic keys.
pub const bip32 = @import("bip32.zig");
/// BRC-43 invoice numbers.
pub const brc43 = @import("brc43.zig");
/// BRC-42/43 protocol key derivation.
pub const key_deriver = @import("key_deriver.zig");
