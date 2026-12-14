//! Transaction output: amount in satoshis, locking script and change flag.

const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const Script = @import("../script/script.zig").Script;
const primitives = @import("../primitives/lib.zig");

/// A transaction output. Owns its locking script when the script is owned;
/// release it with `deinit`.
pub const Output = struct {
    satoshis: primitives.money.Satoshis,
    locking_script: Script,
    change: bool = false,

    /// Result of `parse`: the output plus the number of bytes consumed.
    pub const Parsed = struct {
        output: Output,
        len: usize,
    };

    /// Length of the legacy serialization in bytes.
    pub fn serializedLen(self: *const Output) usize {
        return 8 + primitives.varint.VarInt.encodedLen(self.locking_script.bytes.len) + self.locking_script.bytes.len;
    }

    /// Output with zero satoshis and an empty script.
    pub fn empty() Output {
        return .{
            .satoshis = 0,
            .locking_script = Script.empty(),
        };
    }

    /// Deep copy; the caller owns the cloned locking script.
    pub fn clone(self: Output, allocator: std.mem.Allocator) !Output {
        return .{
            .satoshis = self.satoshis,
            .locking_script = try self.locking_script.clone(allocator),
            .change = self.change,
        };
    }

    /// Releases the owned locking script and resets the output to `empty()`.
    pub fn deinit(self: *Output, allocator: std.mem.Allocator) void {
        self.locking_script.deinit(allocator);
        self.* = Output.empty();
    }

    /// Serializes into `out`, which must hold `serializedLen()` bytes; returns
    /// the number of bytes written.
    pub fn writeInto(self: *const Output, out: []u8) usize {
        var cursor: usize = 0;
        std.mem.writeInt(i64, out[cursor..][0..8], self.satoshis, .little);
        cursor += 8;
        cursor += primitives.varint.VarInt.encodeInto(out[cursor..], self.locking_script.bytes.len) catch unreachable;
        @memcpy(out[cursor..][0..self.locking_script.bytes.len], self.locking_script.bytes);
        cursor += self.locking_script.bytes.len;
        return cursor;
    }

    /// Serialized output bytes; the caller frees the returned slice.
    pub fn serialize(self: *const Output, allocator: std.mem.Allocator) ![]u8 {
        const out = try allocator.alloc(u8, self.serializedLen());
        _ = self.writeInto(out);
        return out;
    }

    /// Double-SHA256 of the serialized output (its Merkle leaf hash).
    /// `allocator` is unused but kept for API symmetry.
    pub fn hash256(self: *const Output, allocator: std.mem.Allocator) !crypto.Hash256 {
        _ = allocator;
        var state = std.crypto.hash.sha2.Sha256.init(.{});
        updateSha256(&state, self.*);
        return finalizeDoubleSha256(&state);
    }

    /// Parses one output from the front of `bytes_`; the returned output owns
    /// its locking script and `len` is the number of bytes consumed.
    pub fn parse(allocator: std.mem.Allocator, bytes_: []const u8) !Parsed {
        var cursor: usize = 0;
        if (bytes_.len < 8) return error.EndOfStream;

        const satoshis = std.mem.readInt(i64, bytes_[cursor..][0..8], .little);
        if (!@import("../primitives/money.zig").isValidAmount(satoshis)) return error.InvalidAmount;
        cursor += 8;

        const script_len_varint = try primitives.varint.VarInt.parseCanonical(bytes_[cursor..]);
        cursor += script_len_varint.len;
        const script_len = std.math.cast(usize, script_len_varint.value) orelse return error.Overflow;
        if (cursor > bytes_.len or script_len > bytes_.len - cursor) return error.EndOfStream;

        return .{
            .output = .{
                .satoshis = satoshis,
                .locking_script = try Script.init(bytes_[cursor .. cursor + script_len]).clone(allocator),
            },
            .len = cursor + script_len,
        };
    }

    /// Double-SHA256 over the concatenation of serialized outputs.
    /// `allocator` is unused but kept for API symmetry.
    pub fn hashAll(allocator: std.mem.Allocator, outputs: []const Output) !crypto.Hash256 {
        _ = allocator;
        var state = std.crypto.hash.sha2.Sha256.init(.{});
        for (outputs) |output| updateSha256(&state, output);
        return finalizeDoubleSha256(&state);
    }
};

fn updateSha256(state: *std.crypto.hash.sha2.Sha256, output: Output) void {
    var satoshis_buf: [8]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    std.mem.writeInt(i64, &satoshis_buf, output.satoshis, .little);
    const varint_len = primitives.varint.VarInt.encodeInto(&varint_buf, output.locking_script.bytes.len) catch unreachable;

    state.update(&satoshis_buf);
    state.update(varint_buf[0..varint_len]);
    state.update(output.locking_script.bytes);
}

fn finalizeDoubleSha256(state: *std.crypto.hash.sha2.Sha256) crypto.Hash256 {
    var first: [32]u8 = undefined;
    state.final(&first);
    return crypto.hash.sha256(&first);
}

test "output serialize matches legacy encoding" {
    const output = Output{
        .satoshis = 42,
        .locking_script = .{ .bytes = &[_]u8{ 0x51, 0x51 } },
    };

    var buf = @as([11]u8, @splat(0));
    const written = output.writeInto(&buf);

    try std.testing.expectEqual(@as(usize, 11), written);
    try std.testing.expectEqualSlices(u8, &[_]u8{
        0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x51, 0x51,
    }, &buf);
}

test "output hash256 matches serialized bytes hash" {
    const allocator = std.testing.allocator;

    const output = Output{
        .satoshis = 5000,
        .locking_script = .{ .bytes = &[_]u8{ 0x76, 0xa9, 0x14, 0x88, 0xac } },
    };

    const serialized = try output.serialize(allocator);
    defer allocator.free(serialized);

    const expected = crypto.hash.hash256(serialized);
    const actual = try output.hash256(allocator);

    try std.testing.expectEqualDeep(expected, actual);
}

test "output parse returns output and consumed length" {
    const allocator = std.testing.allocator;
    const raw = [_]u8{
        0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x51, 0x51, 0xff,
    };

    var parsed = try Output.parse(allocator, &raw);
    defer parsed.output.deinit(allocator);

    try std.testing.expectEqual(@as(i64, 42), parsed.output.satoshis);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x51, 0x51 }, parsed.output.locking_script.bytes);
    try std.testing.expectEqual(@as(usize, 11), parsed.len);
}

test "output hashAll matches concatenated serialized bytes hash" {
    const allocator = std.testing.allocator;

    const outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        },
        .{
            .satoshis = 2,
            .locking_script = .{ .bytes = &[_]u8{ 0x6a, 0x00 } },
        },
    };

    var bytes_: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes_.deinit(allocator);
    for (outputs) |output| {
        const start = bytes_.items.len;
        try bytes_.resize(allocator, start + output.serializedLen());
        _ = output.writeInto(bytes_.items[start..]);
    }

    try std.testing.expectEqualDeep(
        crypto.hash.hash256(bytes_.items),
        try Output.hashAll(allocator, &outputs),
    );
}
