//! BIP143-style signature preimage: parsing plus field extractors.

const crypto = @import("../crypto/lib.zig");
const Script = @import("../script/script.zig").Script;
const primitives = @import("../primitives/lib.zig");
const OutPoint = @import("outpoint.zig").OutPoint;

/// Parsed signature preimage. Borrows the raw bytes it was parsed from; the
/// script code points into them, so `raw` must outlive this value.
pub const Preimage = struct {
    raw: []const u8,
    version: i32,
    hash_prevouts: crypto.Hash256,
    hash_sequence: crypto.Hash256,
    outpoint: OutPoint,
    script_code: Script,
    satoshis: primitives.money.Satoshis,
    sequence: u32,
    hash_outputs: crypto.Hash256,
    lock_time: u32,
    sighash_type: u32,

    /// Parses a raw preimage, borrowing `raw` (nothing is copied or owned).
    /// Fails with `EndOfStream` when truncated and `InvalidEncoding` on
    /// trailing bytes.
    pub fn parse(raw: []const u8) !Preimage {
        if (raw.len < 4 + 32 + 32 + 36 + 1 + 8 + 4 + 32 + 4 + 4) return error.EndOfStream;

        var cursor: usize = 0;
        const version = std.mem.readInt(i32, raw[cursor..][0..4], .little);
        cursor += 4;

        const hash_prevouts = crypto.Hash256{ .bytes = raw[cursor..][0..32].* };
        cursor += 32;

        const hash_sequence = crypto.Hash256{ .bytes = raw[cursor..][0..32].* };
        cursor += 32;

        const txid = crypto.Hash256{ .bytes = raw[cursor..][0..32].* };
        cursor += 32;
        const index = std.mem.readInt(u32, raw[cursor..][0..4], .little);
        cursor += 4;

        const script_len = try primitives.varint.VarInt.parseCanonical(raw[cursor..]);
        cursor += script_len.len;
        const script_len_usize = std.math.cast(usize, script_len.value) orelse return error.EndOfStream;
        const fixed_tail: usize = 8 + 4 + 32 + 4 + 4;
        if (cursor > raw.len or script_len_usize > raw.len - cursor or
            fixed_tail > raw.len - cursor - script_len_usize) return error.EndOfStream;

        const script_code = Script.init(raw[cursor .. cursor + script_len_usize]);
        cursor += script_len_usize;

        const satoshis = std.mem.readInt(i64, raw[cursor..][0..8], .little);
        cursor += 8;

        const sequence = std.mem.readInt(u32, raw[cursor..][0..4], .little);
        cursor += 4;

        const hash_outputs = crypto.Hash256{ .bytes = raw[cursor..][0..32].* };
        cursor += 32;

        const lock_time = std.mem.readInt(u32, raw[cursor..][0..4], .little);
        cursor += 4;

        const sighash_type = std.mem.readInt(u32, raw[cursor..][0..4], .little);
        cursor += 4;
        if (cursor != raw.len) return error.InvalidEncoding;

        return .{
            .raw = raw,
            .version = version,
            .hash_prevouts = hash_prevouts,
            .hash_sequence = hash_sequence,
            .outpoint = .{ .txid = txid, .index = index },
            .script_code = script_code,
            .satoshis = satoshis,
            .sequence = sequence,
            .hash_outputs = hash_outputs,
            .lock_time = lock_time,
            .sighash_type = sighash_type,
        };
    }

    /// Hash of all previous outpoints (zero under ANYONECANPAY).
    pub fn hashPrevouts(self: Preimage) crypto.Hash256 {
        return self.hash_prevouts;
    }

    /// Hash of all input sequences (zero for NONE/SINGLE/ANYONECANPAY).
    pub fn hashSequence(self: Preimage) crypto.Hash256 {
        return self.hash_sequence;
    }

    /// Outpoint of the input being signed.
    pub fn previousOutpoint(self: Preimage) OutPoint {
        return self.outpoint;
    }

    /// Serialized 36-byte outpoint: txid bytes followed by the index.
    pub fn outpointBytes(self: Preimage) [36]u8 {
        var out: [36]u8 = undefined;
        @memcpy(out[0..32], &self.outpoint.txid.bytes);
        std.mem.writeInt(u32, out[32..36], self.outpoint.index, .little);
        return out;
    }

    /// Hash of all outputs (scope dependent).
    pub fn hashOutputs(self: Preimage) crypto.Hash256 {
        return self.hash_outputs;
    }

    /// Transaction lock time.
    pub fn lockTime(self: Preimage) u32 {
        return self.lock_time;
    }
};

const std = @import("std");

/// Extracts the prevouts hash from a raw preimage.
pub fn extractHashPrevouts(raw: []const u8) !crypto.Hash256 {
    return (try Preimage.parse(raw)).hashPrevouts();
}

/// Extracts the signed outpoint from a raw preimage.
pub fn extractOutpoint(raw: []const u8) !OutPoint {
    return (try Preimage.parse(raw)).previousOutpoint();
}

/// Extracts the 36-byte serialized outpoint from a raw preimage.
pub fn extractOutpointBytes(raw: []const u8) ![36]u8 {
    return (try Preimage.parse(raw)).outpointBytes();
}

/// Extracts the outputs hash from a raw preimage.
pub fn extractOutputHash(raw: []const u8) !crypto.Hash256 {
    return (try Preimage.parse(raw)).hashOutputs();
}

/// Extracts the lock time from a raw preimage.
pub fn extractLocktime(raw: []const u8) !u32 {
    return (try Preimage.parse(raw)).lockTime();
}

test "preimage parser extracts canonical fields" {
    const raw =
        [_]u8{
            0x02, 0x00, 0x00, 0x00,
        } ++
        (@as([32]u8, @splat(0x11))) ++
        (@as([32]u8, @splat(0x22))) ++
        (@as([32]u8, @splat(0x33))) ++
        [_]u8{ 0x01, 0x00, 0x00, 0x00 } ++
        [_]u8{0x03} ++
        [_]u8{ 0x51, 0x76, 0xac } ++
        [_]u8{ 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } ++
        [_]u8{ 0xfe, 0xff, 0xff, 0xff } ++
        (@as([32]u8, @splat(0x44))) ++
        [_]u8{ 0x39, 0x30, 0x00, 0x00 } ++
        [_]u8{ 0x41, 0x00, 0x00, 0x00 };

    const preimage = try Preimage.parse(&raw);
    const outpoint_bytes = preimage.outpointBytes();

    try std.testing.expectEqual(@as(i32, 2), preimage.version);
    try std.testing.expectEqual(@as(u32, 1), preimage.outpoint.index);
    try std.testing.expectEqual(@as(usize, 3), preimage.script_code.len());
    try std.testing.expectEqual(@as(i64, 5000), preimage.satoshis);
    try std.testing.expectEqual(@as(u32, 0xfffffffe), preimage.sequence);
    try std.testing.expectEqual(@as(u32, 12345), preimage.lockTime());
    try std.testing.expectEqual(@as(u32, 65), preimage.sighash_type);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x11))), &preimage.hashPrevouts().bytes);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x44))), &preimage.hashOutputs().bytes);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x33))), outpoint_bytes[0..32]);
}

test "preimage extractor helpers match parsed values" {
    const raw =
        [_]u8{
            0x02, 0x00, 0x00, 0x00,
        } ++
        (@as([32]u8, @splat(0x11))) ++
        (@as([32]u8, @splat(0x22))) ++
        (@as([32]u8, @splat(0x33))) ++
        [_]u8{ 0x02, 0x00, 0x00, 0x00 } ++
        [_]u8{0x01} ++
        [_]u8{0x51} ++
        [_]u8{ 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } ++
        [_]u8{ 0xfe, 0xff, 0xff, 0xff } ++
        (@as([32]u8, @splat(0x44))) ++
        [_]u8{ 0x39, 0x30, 0x00, 0x00 } ++
        [_]u8{ 0x41, 0x00, 0x00, 0x00 };

    const parsed = try Preimage.parse(&raw);
    const outpoint = try extractOutpoint(&raw);
    const parsed_outpoint_bytes = parsed.outpointBytes();
    const extracted_outpoint_bytes = try extractOutpointBytes(&raw);

    try std.testing.expectEqual(parsed.hashPrevouts(), try extractHashPrevouts(&raw));
    try std.testing.expectEqual(parsed.hashOutputs(), try extractOutputHash(&raw));
    try std.testing.expectEqual(parsed.lockTime(), try extractLocktime(&raw));
    try std.testing.expectEqual(parsed.previousOutpoint().index, outpoint.index);
    try std.testing.expectEqualSlices(u8, &parsed.previousOutpoint().txid.bytes, &outpoint.txid.bytes);
    try std.testing.expectEqualSlices(u8, &parsed_outpoint_bytes, &extracted_outpoint_bytes);
}

test "preimage parser rejects truncated and trailing bytes" {
    const raw =
        [_]u8{
            0x02, 0x00, 0x00, 0x00,
        } ++
        (@as([32]u8, @splat(0x11))) ++
        (@as([32]u8, @splat(0x22))) ++
        (@as([32]u8, @splat(0x33))) ++
        [_]u8{ 0x02, 0x00, 0x00, 0x00 } ++
        [_]u8{0x01} ++
        [_]u8{0x51} ++
        [_]u8{ 0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } ++
        [_]u8{ 0xfe, 0xff, 0xff, 0xff } ++
        (@as([32]u8, @splat(0x44))) ++
        [_]u8{ 0x39, 0x30, 0x00, 0x00 } ++
        [_]u8{ 0x41, 0x00, 0x00, 0x00 };

    try std.testing.expectError(error.EndOfStream, Preimage.parse(raw[0 .. raw.len - 1]));

    const trailing = raw ++ [_]u8{0x00};
    try std.testing.expectError(error.InvalidEncoding, Preimage.parse(&trailing));
}
