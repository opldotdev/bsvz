//! go-sdk `compat/ecies` — re-exports `crypto.ecies` (Electrum + Bitcore ECIES).
pub const electrumEncryptAlloc = @import("../crypto/ecies.zig").electrumEncryptAlloc;
pub const electrumDecryptAlloc = @import("../crypto/ecies.zig").electrumDecryptAlloc;
pub const bitcoreEncryptAlloc = @import("../crypto/ecies.zig").bitcoreEncryptAlloc;
pub const bitcoreDecryptAlloc = @import("../crypto/ecies.zig").bitcoreDecryptAlloc;
pub const Error = @import("../crypto/ecies.zig").Error;

test "compat ecies re-exports roundtrip electrum and bitcore" {
    const std = @import("std");
    const crypto = @import("../crypto/lib.zig");
    const allocator = std.testing.allocator;

    var recipient_bytes = @as([32]u8, @splat(0));
    recipient_bytes[31] = 2;
    const recipient = try crypto.PrivateKey.fromBytes(recipient_bytes);
    const recipient_pub = try recipient.publicKey();

    var sender_bytes = @as([32]u8, @splat(0));
    sender_bytes[31] = 3;
    const sender = try crypto.PrivateKey.fromBytes(sender_bytes);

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
