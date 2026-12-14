//! Fixed-size byte-array type aliases used across the primitives.

/// A 20-byte value (HASH160 digests, P2PKH hash).
pub const Bytes20 = [20]u8;
/// A 32-byte value (SHA-256 digests, private keys, scalars).
pub const Bytes32 = [32]u8;
/// A 33-byte value (compressed SEC1 public key).
pub const Bytes33 = [33]u8;
/// A 65-byte value (uncompressed/hybrid SEC1 public key).
pub const Bytes65 = [65]u8;
