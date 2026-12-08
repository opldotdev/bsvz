const std = @import("std");
const bsvz = @import("bsvz");
const harness = @import("support/go_script_harness.zig");

const GoRow = struct {
    name: []const u8,
    unlocking_hex: []const u8,
    locking_hex: []const u8,
    expected: harness.Expectation,
};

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

test "go direct script rows: stack-index invalid operations" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "pick rejects out-of-range positive index", .unlocking_hex = "51515153", .locking_hex = "79", .expected = .{ .err = error.StackUnderflow } },
        .{ .name = "rot requires three stack items", .unlocking_hex = "5151", .locking_hex = "7b", .expected = .{ .err = error.StackUnderflow } },
    });
}
