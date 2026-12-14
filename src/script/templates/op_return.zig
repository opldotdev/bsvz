//! `encode` = minimal `OP_RETURN` + direct push. For [ts-templates OpReturn](https://github.com/bsv-blockchain/ts-templates/blob/master/src/OpReturn.ts) use `encodeWithFalsePrelude` (`OP_0` + `OP_RETURN` + push).
const std = @import("std");
const opcode = @import("../opcode.zig").Opcode;

/// Builds a minimal `OP_RETURN` + direct push; caller frees. Rejects data over
/// 75 bytes with `UnsupportedDataPush`.
pub fn encode(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    if (data.len > 75) return error.UnsupportedDataPush;

    var out = try allocator.alloc(u8, 2 + data.len);
    out[0] = @intFromEnum(opcode.OP_RETURN);
    out[1] = @intCast(data.len);
    @memcpy(out[2..], data);
    return out;
}

/// Matches ts-templates / `@bsv/sdk` style: `OP_0` (`OP_FALSE`) then `OP_RETURN` then push.
pub fn encodeWithFalsePrelude(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    if (data.len > 75) return error.UnsupportedDataPush;

    var out = try allocator.alloc(u8, 3 + data.len);
    out[0] = @intFromEnum(opcode.OP_0);
    out[1] = @intFromEnum(opcode.OP_RETURN);
    out[2] = @intCast(data.len);
    @memcpy(out[3..], data);
    return out;
}

/// Whether the script is an OP_RETURN data output (with or without OP_0 prelude).
pub fn matches(script_bytes: []const u8) bool {
    if (script_bytes.len >= 1 and script_bytes[0] == @intFromEnum(opcode.OP_RETURN)) return true;
    return script_bytes.len >= 2 and
        script_bytes[0] == @intFromEnum(opcode.OP_0) and
        script_bytes[1] == @intFromEnum(opcode.OP_RETURN);
}

test "op_return encode emits a direct push" {
    const allocator = std.testing.allocator;
    const encoded = try encode(allocator, "bsvz");
    defer allocator.free(encoded);

    try std.testing.expect(matches(encoded));
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x6a, 0x04, 'b', 's', 'v', 'z' }, encoded);
}

test "op_return encodeWithFalsePrelude matches ts-templates prologue" {
    const a = std.testing.allocator;
    const encoded = try encodeWithFalsePrelude(a, "bsvz");
    defer a.free(encoded);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x6a, 0x04, 'b', 's', 'v', 'z' }, encoded);
}

test "op_return encode handles zero-length and max direct pushes" {
    const allocator = std.testing.allocator;

    const empty = try encode(allocator, "");
    defer allocator.free(empty);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x6a, 0x00 }, empty);

    const max_push = try encode(allocator, &(@as([75]u8, @splat(0x42))));
    defer allocator.free(max_push);
    try std.testing.expectEqual(@as(usize, 77), max_push.len);
    try std.testing.expectEqual(@as(u8, 0x6a), max_push[0]);
    try std.testing.expectEqual(@as(u8, 75), max_push[1]);
    try std.testing.expectEqualSlices(u8, &(@as([75]u8, @splat(0x42))), max_push[2..]);
}

test "op_return encode rejects oversized direct pushes" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.UnsupportedDataPush, encode(allocator, &(@as([76]u8, @splat(0)))));
}

test "op_return matches both encodings" {
    const allocator = std.testing.allocator;

    const plain = try encode(allocator, "bsvz");
    defer allocator.free(plain);
    try std.testing.expect(matches(plain));

    const prelude = try encodeWithFalsePrelude(allocator, "bsvz");
    defer allocator.free(prelude);
    try std.testing.expect(matches(prelude));
}

test "op_return matches rejects non-op-return scripts" {
    try std.testing.expect(!matches(""));
    try std.testing.expect(!matches(&[_]u8{0x51}));
}
