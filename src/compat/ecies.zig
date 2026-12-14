//! go-sdk `compat/ecies` facade over `crypto.ecies` (Electrum + Bitcore),
//! taking the canonical key types from `primitives.ec`.
const std = @import("std");
const ecies = @import("../crypto/ecies.zig");
const ec = @import("../primitives/ec.zig");

/// Errors from the underlying ECIES implementation.
pub const Error = ecies.Error;

/// Electrum (BIE1) encrypt. `from_priv` null uses a random ephemeral key;
/// `no_key` omits the ephemeral pubkey. Caller frees the result.
pub fn electrumEncryptAlloc(
    allocator: std.mem.Allocator,
    message: []const u8,
    to_pub: ec.PublicKey,
    from_priv: ?ec.PrivateKey,
    no_key: bool,
) ![]u8 {
    return ecies.electrumEncryptAlloc(allocator, message, to_pub.inner, if (from_priv) |k| k.inner else null, no_key);
}

/// Electrum (BIE1) decrypt. Caller frees the plaintext.
pub fn electrumDecryptAlloc(
    allocator: std.mem.Allocator,
    encrypted: []const u8,
    to_priv: ec.PrivateKey,
    from_pub: ?ec.PublicKey,
) ![]u8 {
    return ecies.electrumDecryptAlloc(allocator, encrypted, to_priv.inner, if (from_pub) |k| k.inner else null);
}

/// Bitcore ECIES encrypt with an explicit IV (null means the legacy zero IV).
/// Caller frees the result.
pub fn bitcoreEncryptAlloc(
    allocator: std.mem.Allocator,
    message: []const u8,
    to_pub: ec.PublicKey,
    from_priv: ?ec.PrivateKey,
    iv_in: ?[16]u8,
) ![]u8 {
    return ecies.bitcoreEncryptAlloc(allocator, message, to_pub.inner, if (from_priv) |k| k.inner else null, iv_in);
}

/// Bitcore ECIES encrypt with a random IV (recommended). Caller frees the result.
pub fn bitcoreEncryptRandomIvAlloc(
    allocator: std.mem.Allocator,
    message: []const u8,
    to_pub: ec.PublicKey,
    from_priv: ?ec.PrivateKey,
) ![]u8 {
    return ecies.bitcoreEncryptRandomIvAlloc(allocator, message, to_pub.inner, if (from_priv) |k| k.inner else null);
}

/// Bitcore ECIES decrypt. Caller frees the plaintext.
pub fn bitcoreDecryptAlloc(
    allocator: std.mem.Allocator,
    encrypted: []const u8,
    to_priv: ec.PrivateKey,
) ![]u8 {
    return ecies.bitcoreDecryptAlloc(allocator, encrypted, to_priv.inner);
}

test "compat ecies re-exports roundtrip electrum and bitcore" {
    const allocator = std.testing.allocator;

    var recipient_bytes = @as([32]u8, @splat(0));
    recipient_bytes[31] = 2;
    const recipient = try ec.PrivateKey.fromBytes(recipient_bytes);
    const recipient_pub = try recipient.publicKey();

    var sender_bytes = @as([32]u8, @splat(0));
    sender_bytes[31] = 3;
    const sender = try ec.PrivateKey.fromBytes(sender_bytes);

    const message = "compat ecies";

    const electrum_cipher = try electrumEncryptAlloc(allocator, message, recipient_pub, sender, false);
    defer allocator.free(electrum_cipher);
    const electrum_plain = try electrumDecryptAlloc(allocator, electrum_cipher, recipient, null);
    defer allocator.free(electrum_plain);
    try std.testing.expectEqualSlices(u8, message, electrum_plain);

    const iv = @as([16]u8, @splat(0x42));
    const bitcore_cipher = try bitcoreEncryptAlloc(allocator, message, recipient_pub, sender, iv);
    defer allocator.free(bitcore_cipher);
    const bitcore_plain = try bitcoreDecryptAlloc(allocator, bitcore_cipher, recipient);
    defer allocator.free(bitcore_plain);
    try std.testing.expectEqualSlices(u8, message, bitcore_plain);

    const tampered = try allocator.dupe(u8, bitcore_cipher);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 0xff;
    try std.testing.expectError(error.MacMismatch, bitcoreDecryptAlloc(allocator, tampered, recipient));
}
