const std = @import("std");
const bsvz = @import("bsvz");
const harness = @import("support/go_script_harness.zig");

const GoRow = struct {
    name: []const u8,
    unlocking_hex: []const u8,
    locking_hex: []const u8,
    expected: harness.Expectation,
};

fn strictReferenceFlags() bsvz.script.engine.ExecutionFlags {
    var flags = bsvz.script.engine.ExecutionFlags.fromNodeWord(0) catch unreachable;
    flags.strict_encoding = true;
    return flags;
}

fn runRows(
    allocator: std.mem.Allocator,
    flags: bsvz.script.engine.ExecutionFlags,
    rows: []const GoRow,
) !void {
    for (rows) |row| {
        try harness.runCase(allocator, .{
            .name = row.name,
            .unlocking_hex = row.unlocking_hex,
            .locking_hex = row.locking_hex,
            .flags = flags,
            .expected = row.expected,
        });
    }
}

test "go bitwise rows: truthiness and size-adjacent bytes" {
    const allocator = std.testing.allocator;
    const flags = strictReferenceFlags();

    try runRows(allocator, flags, &[_]GoRow{
        .{
            .name = "row 149 negative zero is false in if",
            .unlocking_hex = "510180",
            .locking_hex = "630068",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 540 raw op 0 remains zero bytes under size",
            .unlocking_hex = "00",
            .locking_hex = "820087",
            .expected = .{ .success = true },
        },
    });
}

test "go bitwise rows: and exact rows" {
    const allocator = std.testing.allocator;
    const flags = strictReferenceFlags();

    try runRows(allocator, flags, &[_]GoRow{
        .{
            .name = "row 1050 and underflows on an empty stack",
            .unlocking_hex = "",
            .locking_hex = "840087",
            .expected = .{ .err = error.StackUnderflow },
        },
    });
}
