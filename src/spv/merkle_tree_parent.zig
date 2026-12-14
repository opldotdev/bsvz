//! Merkle parent hashing for SPV proofs.

const crypto = @import("../crypto/lib.zig");

/// Double-SHA256 of the concatenated child hashes (`left || right`).
pub fn MerkleTreeParent(left: crypto.Hash256, right: crypto.Hash256) crypto.Hash256 {
    var concat: [64]u8 = undefined;
    @memcpy(concat[0..32], &left.bytes);
    @memcpy(concat[32..64], &right.bytes);
    return crypto.hash.hash256(&concat);
}

test "merkle tree parent hashes the concatenated hashes" {
    const std = @import("std");

    const left = crypto.Hash256{ .bytes = @as([32]u8, @splat(0x11)) };
    const right = crypto.Hash256{ .bytes = @as([32]u8, @splat(0x22)) };

    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "1140b574afee3cb89a4db3dc8037acfa856f5112e68a954e3ca0a908082c98ba");

    const parent = MerkleTreeParent(left, right);
    try std.testing.expectEqualSlices(u8, &expected, &parent.bytes);
}

test "merkle tree parent preserves left and right byte order" {
    const std = @import("std");

    const left = crypto.Hash256{ .bytes = @as([32]u8, @splat(0x11)) };
    const right = crypto.Hash256{ .bytes = @as([32]u8, @splat(0x22)) };

    const forward = MerkleTreeParent(left, right);
    const reversed = MerkleTreeParent(right, left);

    try std.testing.expect(!forward.eql(reversed));

    var concat: [64]u8 = undefined;
    @memcpy(concat[0..32], &left.bytes);
    @memcpy(concat[32..64], &right.bytes);
    try std.testing.expectEqualDeep(crypto.hash.hash256(&concat), forward);
}

test "merkle tree parent matches a sequential hash pair" {
    const std = @import("std");

    var left_bytes: [32]u8 = undefined;
    var right_bytes: [32]u8 = undefined;
    for (&left_bytes, 0..) |*byte, i| byte.* = @intCast(i);
    for (&right_bytes, 0..) |*byte, i| byte.* = @intCast(i + 0x20);

    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "01c9f464780a1b6af4eb400fe2f2896cfb2169f5a65701439e4c2c4e213903ef");

    const parent = MerkleTreeParent(.{ .bytes = left_bytes }, .{ .bytes = right_bytes });
    try std.testing.expectEqualSlices(u8, &expected, &parent.bytes);
}
