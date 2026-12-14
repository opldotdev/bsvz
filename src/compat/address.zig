//! P2PKH address encoding and decoding (base58check).

const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const primitives = @import("../primitives/lib.zig");
const script = @import("../script/lib.zig");

/// Address-specific decode failures; base58 errors propagate unchanged.
pub const Error = error{
    InvalidAddressPayload,
    InvalidNetworkPrefix,
};

/// Decoded P2PKH address: network plus the 20-byte public key hash.
pub const P2pkhAddress = struct {
    network: primitives.network.Network,
    pubkey_hash: crypto.Hash160,

    /// Encode as base58check. Caller frees the result.
    pub fn encode(self: P2pkhAddress, allocator: std.mem.Allocator) ![]u8 {
        var payload: [21]u8 = undefined;
        payload[0] = self.network.p2pkhPrefix();
        @memcpy(payload[1..], &self.pubkey_hash.bytes);
        return primitives.base58.encodeCheck(allocator, &payload);
    }

    /// Standard P2PKH locking script paying to this address.
    pub fn lockingScript(self: P2pkhAddress) [script.templates.p2pkh.locking_script_len]u8 {
        return script.templates.p2pkh.encode(self.pubkey_hash);
    }
};

/// Encode a public key hash as a P2PKH address. Caller frees the result.
pub fn encodeP2pkh(
    allocator: std.mem.Allocator,
    network: primitives.network.Network,
    pubkey_hash: crypto.Hash160,
) ![]u8 {
    return (P2pkhAddress{
        .network = network,
        .pubkey_hash = pubkey_hash,
    }).encode(allocator);
}

/// Hash `public_key` (compressed SEC1) and encode it as a P2PKH address.
/// Caller frees the result.
pub fn encodeP2pkhFromPublicKey(
    allocator: std.mem.Allocator,
    network: primitives.network.Network,
    public_key: crypto.PublicKey,
) ![]u8 {
    return encodeP2pkh(allocator, network, crypto.hash.hash160(&public_key.toCompressedSec1()));
}

/// Decode a base58check P2PKH address. `allocator` is only used for scratch
/// memory; the returned value owns no memory.
pub fn decodeP2pkh(allocator: std.mem.Allocator, address: []const u8) !P2pkhAddress {
    const payload = try primitives.base58.decodeCheck(allocator, address);
    defer allocator.free(payload);

    if (payload.len != 21) return error.InvalidAddressPayload;

    return .{
        .network = networkFromPrefix(payload[0]) orelse return error.InvalidNetworkPrefix,
        .pubkey_hash = .{ .bytes = payload[1..21].* },
    };
}

fn networkFromPrefix(prefix: u8) ?primitives.network.Network {
    return switch (prefix) {
        0x00 => .mainnet,
        0x6f => .testnet,
        else => null,
    };
}

test "p2pkh address encodes the all-zero mainnet vector" {
    const allocator = std.testing.allocator;
    const address = try encodeP2pkh(
        allocator,
        .mainnet,
        .{ .bytes = @as([20]u8, @splat(0)) },
    );
    defer allocator.free(address);

    try std.testing.expectEqualSlices(u8, "1111111111111111111114oLvT2", address);
}

test "p2pkh address decode roundtrip preserves network and locking script" {
    const allocator = std.testing.allocator;
    const original = P2pkhAddress{
        .network = .testnet,
        .pubkey_hash = .{ .bytes = @as([20]u8, @splat(0x42)) },
    };

    const encoded = try original.encode(allocator);
    defer allocator.free(encoded);

    const decoded = try decodeP2pkh(allocator, encoded);
    const original_locking_script = original.lockingScript();
    const decoded_locking_script = decoded.lockingScript();
    try std.testing.expectEqual(original.network, decoded.network);
    try std.testing.expectEqual(original.pubkey_hash, decoded.pubkey_hash);
    try std.testing.expectEqualSlices(u8, &original_locking_script, &decoded_locking_script);
}

test "p2pkh address from compressed public key one matches the known vector" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const address = try encodeP2pkhFromPublicKey(allocator, .mainnet, public_key);
    defer allocator.free(address);

    try std.testing.expectEqualSlices(u8, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", address);
}

test "p2pkh address decode rejects malformed payloads and prefixes" {
    const allocator = std.testing.allocator;

    const short_payload = try primitives.base58.encodeCheck(allocator, &([_]u8{0x00} ++ (@as([19]u8, @splat(0x11)))));
    defer allocator.free(short_payload);
    try std.testing.expectError(error.InvalidAddressPayload, decodeP2pkh(allocator, short_payload));

    const bad_prefix = try primitives.base58.encodeCheck(allocator, &([_]u8{0x05} ++ (@as([20]u8, @splat(0x22)))));
    defer allocator.free(bad_prefix);
    try std.testing.expectError(error.InvalidNetworkPrefix, decodeP2pkh(allocator, bad_prefix));

    try std.testing.expectError(error.InvalidChecksum, decodeP2pkh(allocator, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAM2"));
}
