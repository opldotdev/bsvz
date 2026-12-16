//! BRC-19 / OP_TRUE return: one-byte locking script `OP_1` (spendable anyone-can-spend pattern).
const std = @import("std");
const opcode = @import("../opcode.zig").Opcode;

/// Serialized length of the OP_TRUE locking script.
pub const locking_len: usize = 1;

/// Returns the one-byte OP_TRUE locking script.
pub fn lockingScript() [locking_len]u8 {
    return .{@intFromEnum(opcode.OP_1)};
}

/// Whether the bytes are exactly OP_TRUE.
pub fn matches(locking: []const u8) bool {
    return locking.len == 1 and locking[0] == @intFromEnum(opcode.OP_1);
}

test "op_true matches single byte" {
    const s = lockingScript();
    try std.testing.expect(matches(&s));
}
