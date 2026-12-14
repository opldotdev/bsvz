//! Outpoint identifying a spent output: transaction id plus output index.

const crypto = @import("../crypto/lib.zig");

/// Reference to a transaction output: txid plus output index.
pub const OutPoint = struct {
    txid: crypto.Hash256,
    index: u32,
};

test "outpoint equality compares txid and index" {
    const std = @import("std");

    const base = OutPoint{
        .txid = .{ .bytes = @as([32]u8, @splat(0xab)) },
        .index = 7,
    };
    const same = OutPoint{
        .txid = .{ .bytes = @as([32]u8, @splat(0xab)) },
        .index = 7,
    };

    try std.testing.expect(base.txid.eql(same.txid));
    try std.testing.expectEqual(base.index, same.index);
    try std.testing.expect(std.meta.eql(base, same));

    const other_index = OutPoint{ .txid = base.txid, .index = 8 };
    try std.testing.expect(!std.meta.eql(base, other_index));

    const other_txid = OutPoint{
        .txid = .{ .bytes = @as([32]u8, @splat(0xac)) },
        .index = base.index,
    };
    try std.testing.expect(!base.txid.eql(other_txid.txid));
    try std.testing.expect(!std.meta.eql(base, other_txid));
}

test "outpoint keeps txid bytes in order and the full index range" {
    const std = @import("std");

    var txid_bytes = @as([32]u8, @splat(0));
    txid_bytes[0] = 0x01;
    txid_bytes[15] = 0x80;
    txid_bytes[31] = 0xff;

    const outpoint = OutPoint{
        .txid = .{ .bytes = txid_bytes },
        .index = 0xffff_ffff,
    };

    try std.testing.expectEqual(txid_bytes, outpoint.txid.bytes);
    try std.testing.expectEqual(@as(u32, 0xffff_ffff), outpoint.index);
    try std.testing.expect(!outpoint.txid.eql(crypto.Hash256.zero()));
}
