const std = @import("std");
const bsvz = @import("bsvz");
const harness = @import("support/go_script_harness.zig");
const builders = @import("support/go_vector_builders.zig");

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

test "go direct parser rows: malformed pushdata lengths" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    const rows = [_]GoRow{};

    try runRows(allocator, flags, &rows);
}

test "go direct parser rows: op_return tail scanning and result shapes" {
    const allocator = std.testing.allocator;
    const legacy_flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    const post_genesis_flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0xd0002));

    const legacy_rows = [_]GoRow{
        .{
            .name = "row 129 skipped if does not hide top-level bad opcode after endif before genesis",
            .unlocking_hex = "00",
            .locking_hex = "636a68ba",
            .expected = .{ .err = error.UnknownOpcode },
        },
        .{
            .name = "row 131 executed op_return stops before bad opcode tail before genesis",
            .unlocking_hex = "51",
            .locking_hex = "63556a68ba",
            .expected = .{ .err = error.ReturnEncountered },
        },
        .{
            .name = "row 134 top-level op_return before bad opcode tail returns op_return before genesis",
            .unlocking_hex = "00",
            .locking_hex = "636a686aba",
            .expected = .{ .err = error.ReturnEncountered },
        },
        .{
            .name = "row 149 top-level op_return stops before bad opcode tail before genesis",
            .unlocking_hex = "51",
            .locking_hex = "6aba",
            .expected = .{ .err = error.ReturnEncountered },
        },
        .{
            .name = "row 150 skipped branch ignores op_return and bad opcode bytes before genesis",
            .unlocking_hex = "00",
            .locking_hex = "636aba6855",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 151 executed branch hits op_return before skipped bad opcode before genesis",
            .unlocking_hex = "51",
            .locking_hex = "63556aba6855",
            .expected = .{ .err = error.ReturnEncountered },
        },
    };

    const post_genesis_rows = [_]GoRow{};

    try runRows(allocator, legacy_flags, &legacy_rows);
    try runRows(allocator, post_genesis_flags, &post_genesis_rows);
}

test "go direct parser rows: compact if return tail families" {
    const allocator = std.testing.allocator;
    const legacy_flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    const post_genesis_flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0xd0002));

    const legacy_rows = [_]GoRow{};

    const post_genesis_rows = [_]GoRow{};

    try runRows(allocator, legacy_flags, &legacy_rows);
    try runRows(allocator, post_genesis_flags, &post_genesis_rows);
}

test "go direct parser rows: pushdata equivalence forms" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    const repeated_z_bytes = try builders.repeatedHexByte(allocator, 74, 'z');
    defer allocator.free(repeated_z_bytes);
    const repeated_z_hex = try builders.encodeLowerAlloc(allocator, repeated_z_bytes);
    defer allocator.free(repeated_z_hex);
    const azz_payload = try std.mem.concat(allocator, u8, &[_][]const u8{ "41", repeated_z_hex });
    defer allocator.free(azz_payload);

    const row29_unlocking = try std.mem.concat(allocator, u8, &[_][]const u8{ "4b", azz_payload });
    defer allocator.free(row29_unlocking);
    const row29_locking = try std.mem.concat(allocator, u8, &[_][]const u8{ "4b", azz_payload, "87" });
    defer allocator.free(row29_locking);

    const seventy_five_bytes = try builders.repeatedHexByte(allocator, 75, 0x11);
    defer allocator.free(seventy_five_bytes);
    const seventy_five = try builders.encodeLowerAlloc(allocator, seventy_five_bytes);
    defer allocator.free(seventy_five);
    const two_fifty_five_bytes = try builders.repeatedHexByte(allocator, 255, 0x11);
    defer allocator.free(two_fifty_five_bytes);
    const two_fifty_five = try builders.encodeLowerAlloc(allocator, two_fifty_five_bytes);
    defer allocator.free(two_fifty_five);

    const pushdata1_75 = try std.mem.concat(allocator, u8, &[_][]const u8{ "4c4b", seventy_five });
    defer allocator.free(pushdata1_75);
    const direct_75_equal = try std.mem.concat(allocator, u8, &[_][]const u8{ "4b", seventy_five, "87" });
    defer allocator.free(direct_75_equal);

    const pushdata2_255 = try std.mem.concat(allocator, u8, &[_][]const u8{ "4dff00", two_fifty_five });
    defer allocator.free(pushdata2_255);
    const pushdata1_255_equal = try std.mem.concat(allocator, u8, &[_][]const u8{ "4cff", two_fifty_five, "87" });
    defer allocator.free(pushdata1_255_equal);

    const sixty_four_bytes = try builders.repeatedHexByte(allocator, 64, 0x42);
    defer allocator.free(sixty_four_bytes);
    const sixty_four = try builders.encodeLowerAlloc(allocator, sixty_four_bytes);
    defer allocator.free(sixty_four);
    const direct_64 = try std.mem.concat(allocator, u8, &[_][]const u8{ "40", sixty_four });
    defer allocator.free(direct_64);
    const pushdata1_64 = try std.mem.concat(allocator, u8, &[_][]const u8{ "4c40", sixty_four });
    defer allocator.free(pushdata1_64);
    const pushdata2_64_equal = try std.mem.concat(allocator, u8, &[_][]const u8{ "4d4000", sixty_four, "87" });
    defer allocator.free(pushdata2_64_equal);

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "row 637 direct 64-byte push equals pushdata2 64-byte push", .unlocking_hex = direct_64, .locking_hex = pushdata2_64_equal, .expected = .{ .success = true } },
        .{ .name = "row 641 pushdata1 64-byte push equals pushdata2 64-byte push", .unlocking_hex = pushdata1_64, .locking_hex = pushdata2_64_equal, .expected = .{ .success = true } },
    });
}

test "go direct parser rows: compact bad-op precedence after conditionals" {
    const allocator = std.testing.allocator;
    const post_genesis_flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0xd0002));

    try runRows(allocator, post_genesis_flags, &[_]GoRow{
        .{
            .name = "row 131 untaken if keeps verif inert in else form",
            .unlocking_hex = "00",
            .locking_hex = "6365675168",
            .expected = .{ .success = true },
        },
        .{
            .name = "row 135 top-level ver is a bad opcode after genesis",
            .unlocking_hex = "51",
            .locking_hex = "62",
            .expected = .{ .err = error.UnknownOpcode },
        },
        .{
            .name = "row 137 top-level reserved1 is a bad opcode after genesis",
            .unlocking_hex = "51",
            .locking_hex = "89",
            .expected = .{ .err = error.UnknownOpcode },
        },
    });
}

test "go direct parser rows: untaken non-minimal pushes are ignored under minimaldata" {
    const allocator = std.testing.allocator;
    var flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    flags.minimal_data = true;

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "row 687 untaken pushdata1 zero-length is ignored under minimaldata", .unlocking_hex = "00", .locking_hex = "634c006851", .expected = .{ .success = true } },
        .{ .name = "row 688 untaken pushdata2 zero-length is ignored under minimaldata", .unlocking_hex = "00", .locking_hex = "634d00006851", .expected = .{ .success = true } },
    });
}
