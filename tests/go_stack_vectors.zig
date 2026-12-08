const std = @import("std");
const bsvz = @import("bsvz");
const harness = @import("support/go_script_harness.zig");

const GoRow = struct {
    name: []const u8,
    unlocking_hex: []const u8,
    locking_hex: []const u8,
    expected: harness.Expectation,
};

fn runRows(allocator: std.mem.Allocator, rows: []const GoRow) !void {
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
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

test "go direct stack rows: safe positive stack-shape subset" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "row 423 twodrop accepts two items",
            .unlocking_hex = "0000",
            .locking_hex = "6d51",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 421 toaltstack removes the false item before the trailing true push",
            .unlocking_hex = "00",
            .locking_hex = "6b51",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 424 twodup duplicates two items",
            .unlocking_hex = "0051",
            .locking_hex = "6e",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 425 threedup duplicates three stack items",
            .unlocking_hex = "000051",
            .locking_hex = "6f",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 426 twoover copies the pair below the top pair",
            .unlocking_hex = "00510000",
            .locking_hex = "70",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 427 tworot rotates the bottom pair to the top",
            .unlocking_hex = "005100000000",
            .locking_hex = "71",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 428 twoswap exchanges the top two pairs",
            .unlocking_hex = "00510000",
            .locking_hex = "72",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 430 depth pushes zero before a truthy tail",
            .unlocking_hex = "61",
            .locking_hex = "7451",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 433 nip drops the second stack item exactly",
            .unlocking_hex = "0051",
            .locking_hex = "77",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 434 over copies the second stack item",
            .unlocking_hex = "5100",
            .locking_hex = "78",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 439 rot rotates the third item to the top",
            .unlocking_hex = "510000",
            .locking_hex = "7b",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 440 swap reverses the top two items",
            .unlocking_hex = "5100",
            .locking_hex = "7c",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 441 tuck copies the top item below the second item",
            .unlocking_hex = "0051",
            .locking_hex = "7d",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 442 size leaves a truthy length result",
            .unlocking_hex = "51",
            .locking_hex = "82",
            .expected = .{ .success = true },
        },
    });
}

test "go row 180: 2dup copies both items for pairwise equality" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "go row 180: 2dup copies both items for pairwise equality",
            .unlocking_hex = "5d5e",
            .locking_hex = "6e7b8887",
            .expected = .{ .success = true },
        },
    });
}

test "go row 182: 2over copies the lower pair for the exact sum checks" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "go row 182: 2over copies the lower pair for the exact sum checks",
            .unlocking_hex = "51525355",
            .locking_hex = "709393588893935687",
            .expected = .{ .success = true },
        },
    });
}

test "go row 183: 2swap exchanges the top pairs before the add checks" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "go row 183: 2swap exchanges the top pairs before the add checks",
            .unlocking_hex = "51535557",
            .locking_hex = "72935488935c87",
            .expected = .{ .success = true },
        },
    });
}

test "go direct stack rows: safe underflow subset" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "fromaltstack underflows on empty alt stack",
            .unlocking_hex = "51",
            .locking_hex = "6c",
            .expected = .{ .err = error.AltStackUnderflow },
        },
        .{
            .name = "ifdup underflows even with a trailing push",
            .unlocking_hex = "61",
            .locking_hex = "7351",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "drop underflows even with a trailing push",
            .unlocking_hex = "61",
            .locking_hex = "7551",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "dup underflows even with a trailing push",
            .unlocking_hex = "61",
            .locking_hex = "7651",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1161: 3dup requires three stack items",
            .unlocking_hex = "5151",
            .locking_hex = "6f",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1162: 2over requires four stack items",
            .unlocking_hex = "515151",
            .locking_hex = "70",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1163: 2rot requires six stack items",
            .unlocking_hex = "5151515151",
            .locking_hex = "71",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1164: 2swap requires four stack items",
            .unlocking_hex = "515151",
            .locking_hex = "72",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1165: ifdup underflows on an empty stack even with trailing success",
            .unlocking_hex = "61",
            .locking_hex = "7351",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1166: drop underflows on an empty stack even with trailing success",
            .unlocking_hex = "61",
            .locking_hex = "7551",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1167: dup underflows on an empty stack even with trailing success",
            .unlocking_hex = "61",
            .locking_hex = "7651",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1168: nip requires two stack items",
            .unlocking_hex = "51",
            .locking_hex = "77",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1169: over requires two stack items",
            .unlocking_hex = "51",
            .locking_hex = "78",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "twoover on three items errors",
            .unlocking_hex = "515151",
            .locking_hex = "70",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "tworot on five items errors",
            .unlocking_hex = "5151515151",
            .locking_hex = "71",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "twoswap on three items errors",
            .unlocking_hex = "515151",
            .locking_hex = "72",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "swap requires two stack items",
            .unlocking_hex = "51",
            .locking_hex = "7c",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1174: rot requires three stack items",
            .unlocking_hex = "5151",
            .locking_hex = "7b",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1175: swap requires two stack items",
            .unlocking_hex = "51",
            .locking_hex = "7c",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 1176: tuck requires two stack items",
            .unlocking_hex = "51",
            .locking_hex = "7d",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "over requires two stack items even with an adjacent exact-corpus collision elsewhere",
            .unlocking_hex = "51",
            .locking_hex = "78",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 770: swap underflows before trailing true push",
            .unlocking_hex = "51",
            .locking_hex = "7c51",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 772: tuck underflows on empty stack before trailing true push",
            .unlocking_hex = "61",
            .locking_hex = "7d51",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "go row 773: tuck underflows with one stack item before trailing true push",
            .unlocking_hex = "51",
            .locking_hex = "7d51",
            .expected = .{ .err = error.StackUnderflow },
        },
    });
}

test "go local stack rows: multi-item underflows beat trailing success pushes" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "toaltstack underflows before a trailing true push can recover",
            .unlocking_hex = "",
            .locking_hex = "6b51",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "twodrop underflows on an empty stack before a trailing true push",
            .unlocking_hex = "",
            .locking_hex = "6d51",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "threedup underflows with two items before a trailing true push",
            .unlocking_hex = "5151",
            .locking_hex = "6f51",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "twoover underflows with three items before a trailing true push",
            .unlocking_hex = "515151",
            .locking_hex = "7051",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "tworot underflows with five items before a trailing true push",
            .unlocking_hex = "5151515151",
            .locking_hex = "7151",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "twoswap underflows with three items before a trailing true push",
            .unlocking_hex = "515151",
            .locking_hex = "7251",
            .expected = .{ .err = error.StackUnderflow },
        },
        .{
            .name = "rot underflows with two items before a trailing true push",
            .unlocking_hex = "5151",
            .locking_hex = "7b51",
            .expected = .{ .err = error.StackUnderflow },
        },
    });
}

test "go row 774: tuck leaves a false top item after exact cleanup" {
    const allocator = std.testing.allocator;

    try runRows(allocator, &[_]GoRow{
        .{
            .name = "go row 774: tuck leaves a false top item after exact cleanup",
            .unlocking_hex = "5100",
            .locking_hex = "7d7453887c6d",
            .expected = .{ .success = false },
        },
    });
}
