//! Cryptographic facade: hashing, secp256k1, DER and compact signatures, ECIES.

/// Hash functions and the `Hash160`/`Hash256` value types.
pub const hash = @import("hash.zig");
/// secp256k1 curve, key and signature operations.
pub const secp256k1 = @import("secp256k1.zig");
/// DER signature wrappers.
pub const signature = @import("signature.zig");
/// Bitcoin compact (recoverable) signatures.
pub const compact = @import("compact.zig");
/// Electrum and Bitcore ECIES.
pub const ecies = @import("ecies.zig");

/// RIPEMD160(SHA256(...)) digest.
pub const Hash160 = hash.Hash160;
/// Double-SHA256 digest.
pub const Hash256 = hash.Hash256;
/// Errors from secp256k1 operations.
pub const Secp256k1Error = secp256k1.Error;
/// Affine secp256k1 point wrapper.
pub const Point = secp256k1.Point;
// Canonical key types live in primitives.ec; re-exported so `crypto` and
// `primitives.ec` name the same type.
/// Canonical private key (same type as `primitives.ec.PrivateKey`).
pub const PrivateKey = @import("../primitives/ec.zig").PrivateKey;
/// Canonical public key (same type as `primitives.ec.PublicKey`).
pub const PublicKey = @import("../primitives/ec.zig").PublicKey;
/// SEC1 public key buffer with an explicit length.
pub const Sec1Bytes = secp256k1.Sec1Bytes;
/// Affine x/y coordinates as 32-byte arrays.
pub const AffineBytes32 = secp256k1.AffineBytes32;
/// Verify a DER signature over a 32-byte digest.
pub const verifyDigest256Sec1 = secp256k1.verifyDigest256Sec1;
/// Verify a lenient DER signature over a 32-byte digest.
pub const verifyDigest256RelaxedSec1 = secp256k1.verifyDigest256RelaxedSec1;
/// DER-encoded ECDSA signature.
pub const DerSignature = signature.DerSignature;
/// DER signature plus a sighash byte.
pub const TxSignature = signature.TxSignature;

/// Errors from compact signature operations.
pub const CompactError = compact.CompactError;
/// Length in bytes of a compact signature.
pub const compact_sig_len = compact.compact_sig_len;
/// Public key recovered from a compact signature.
pub const RecoveredPubkey = compact.RecoveredPubkey;
/// Sign a double-SHA256 digest into a compact signature.
pub const signCompactDigest256 = compact.signCompactDigest256;
/// Recover the public key from a compact signature.
pub const recoverCompactDigest256 = compact.recoverCompactDigest256;
