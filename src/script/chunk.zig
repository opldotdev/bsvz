//! Parsed script chunk types and push encodings.
const errors = @import("errors.zig");
const Opcode = @import("opcode.zig").Opcode;

/// How a push payload is encoded in a script.
pub const PushEncoding = enum(u8) {
    direct = 0,
    OP_PUSHDATA1 = 0x4c,
    OP_PUSHDATA2 = 0x4d,
    OP_PUSHDATA4 = 0x4e,

    /// Opcode byte for this encoding and payload length.
    pub fn opcodeByte(self: PushEncoding, data_len: usize) errors.ScriptError!u8 {
        return switch (self) {
            .direct => {
                if (data_len > 75) return error.InvalidPushData;
                return @intCast(data_len);
            },
            .OP_PUSHDATA1 => @intFromEnum(Opcode.OP_PUSHDATA1),
            .OP_PUSHDATA2 => @intFromEnum(Opcode.OP_PUSHDATA2),
            .OP_PUSHDATA4 => @intFromEnum(Opcode.OP_PUSHDATA4),
        };
    }
};

/// A pushed data payload and the encoding used to push it.
pub const PushData = struct {
    data: []const u8,
    encoding: PushEncoding,
};

/// One parsed element of a script: an opcode, a push, or the raw OP_RETURN tail.
pub const ScriptChunk = union(enum) {
    opcode: Opcode,
    push_data: PushData,
    op_return_data: []const u8,
};

test "push encoding direct encodes short payload length as opcode" {
    const std = @import("std");

    try std.testing.expectEqual(@as(u8, 0x00), try PushEncoding.direct.opcodeByte(0));
    try std.testing.expectEqual(@as(u8, 0x01), try PushEncoding.direct.opcodeByte(1));
    try std.testing.expectEqual(@as(u8, 75), try PushEncoding.direct.opcodeByte(75));
}

test "push encoding direct rejects payloads larger than 75 bytes" {
    const std = @import("std");

    try std.testing.expectError(error.InvalidPushData, PushEncoding.direct.opcodeByte(76));
    try std.testing.expectError(error.InvalidPushData, PushEncoding.direct.opcodeByte(1000));
}

test "push encoding data opcodes match script opcode bytes" {
    const std = @import("std");

    try std.testing.expectEqual(@intFromEnum(Opcode.OP_PUSHDATA1), try PushEncoding.OP_PUSHDATA1.opcodeByte(0));
    try std.testing.expectEqual(@intFromEnum(Opcode.OP_PUSHDATA1), try PushEncoding.OP_PUSHDATA1.opcodeByte(76));
    try std.testing.expectEqual(@intFromEnum(Opcode.OP_PUSHDATA2), try PushEncoding.OP_PUSHDATA2.opcodeByte(256));
    try std.testing.expectEqual(@intFromEnum(Opcode.OP_PUSHDATA4), try PushEncoding.OP_PUSHDATA4.opcodeByte(70_000));
}

test "script chunk variants keep their payloads" {
    const std = @import("std");
    const data = [_]u8{ 0x01, 0x02 };

    const push = ScriptChunk{ .push_data = .{ .data = &data, .encoding = .OP_PUSHDATA1 } };
    try std.testing.expectEqual(std.meta.Tag(ScriptChunk).push_data, std.meta.activeTag(push));
    switch (push) {
        .push_data => |push_data| {
            try std.testing.expectEqualSlices(u8, &data, push_data.data);
            try std.testing.expectEqual(PushEncoding.OP_PUSHDATA1, push_data.encoding);
        },
        else => return error.TestUnexpectedResult,
    }

    const opcode = ScriptChunk{ .opcode = .OP_CHECKSIG };
    switch (opcode) {
        .opcode => |op| try std.testing.expectEqual(Opcode.OP_CHECKSIG, op),
        else => return error.TestUnexpectedResult,
    }

    const op_return = ScriptChunk{ .op_return_data = &data };
    switch (op_return) {
        .op_return_data => |bytes| try std.testing.expectEqualSlices(u8, &data, bytes),
        else => return error.TestUnexpectedResult,
    }
}
