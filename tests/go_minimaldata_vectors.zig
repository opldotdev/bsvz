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

fn numericOpDrop1Hex(allocator: std.mem.Allocator, op: bsvz.script.opcode.Opcode) ![]u8 {
    return builders.scriptHexFromBytes(allocator, &[_]u8{
        @intFromEnum(op),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_DROP),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_1),
    });
}

fn expectMinimalDataUnary(
    allocator: std.mem.Allocator,
    flags: bsvz.script.engine.ExecutionFlags,
    op: bsvz.script.opcode.Opcode,
    name: []const u8,
) !void {
    const locking_hex = try numericOpDrop1Hex(allocator, op);
    defer allocator.free(locking_hex);

    try harness.runCase(allocator, .{
        .name = name,
        .unlocking_hex = "020000",
        .locking_hex = locking_hex,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
}

fn expectMinimalDataBinary(
    allocator: std.mem.Allocator,
    flags: bsvz.script.engine.ExecutionFlags,
    op: bsvz.script.opcode.Opcode,
    name_left: []const u8,
    name_right: []const u8,
) !void {
    const locking_hex = try numericOpDrop1Hex(allocator, op);
    defer allocator.free(locking_hex);

    try harness.runCase(allocator, .{
        .name = name_left,
        .unlocking_hex = "00020000",
        .locking_hex = locking_hex,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try harness.runCase(allocator, .{
        .name = name_right,
        .unlocking_hex = "02000000",
        .locking_hex = locking_hex,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
}

fn scriptHexForOps(allocator: std.mem.Allocator, ops: []const bsvz.script.opcode.Opcode) ![]u8 {
    return builders.scriptHexForOps(allocator, ops);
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

test "go direct script rows: minimaldata push forms" {
    const allocator = std.testing.allocator;

    var flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    flags.minimal_data = true;

    try harness.runCase(allocator, .{
        .name = "empty vector minimally represented by op_0",
        .unlocking_hex = "4c00",
        .locking_hex = "7551",
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try harness.runCase(allocator, .{
        .name = "negative one minimally represented by op_1negate",
        .unlocking_hex = "0181",
        .locking_hex = "7551",
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try harness.runCase(allocator, .{
        .name = "one minimally represented by op_1",
        .unlocking_hex = "0101",
        .locking_hex = "7551",
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    const direct_smallint_cases = [_]struct {
        name: []const u8,
        unlocking_hex: []const u8,
    }{
        .{ .name = "two minimally represented by op_2", .unlocking_hex = "0102" },
        .{ .name = "three minimally represented by op_3", .unlocking_hex = "0103" },
        .{ .name = "four minimally represented by op_4", .unlocking_hex = "0104" },
        .{ .name = "five minimally represented by op_5", .unlocking_hex = "0105" },
        .{ .name = "six minimally represented by op_6", .unlocking_hex = "0106" },
        .{ .name = "seven minimally represented by op_7", .unlocking_hex = "0107" },
        .{ .name = "eight minimally represented by op_8", .unlocking_hex = "0108" },
        .{ .name = "nine minimally represented by op_9", .unlocking_hex = "0109" },
        .{ .name = "ten minimally represented by op_10", .unlocking_hex = "010a" },
        .{ .name = "eleven minimally represented by op_11", .unlocking_hex = "010b" },
        .{ .name = "twelve minimally represented by op_12", .unlocking_hex = "010c" },
        .{ .name = "thirteen minimally represented by op_13", .unlocking_hex = "010d" },
        .{ .name = "fourteen minimally represented by op_14", .unlocking_hex = "010e" },
        .{ .name = "fifteen minimally represented by op_15", .unlocking_hex = "010f" },
        .{ .name = "sixteen minimally represented by op_16", .unlocking_hex = "0110" },
    };

    inline for (direct_smallint_cases) |case| {
        try harness.runCase(allocator, .{
            .name = case.name,
            .unlocking_hex = case.unlocking_hex,
            .locking_hex = "7551",
            .flags = flags,
            .expected = .{ .err = error.MinimalData },
        });
    }

    const push_72 = try std.mem.concat(allocator, u8, &[_][]const u8{
        "4c48",
        "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
    });
    defer allocator.free(push_72);

    try harness.runCase(allocator, .{
        .name = "pushdata1 of 72 bytes is non-minimal",
        .unlocking_hex = push_72,
        .locking_hex = "7551",
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
}

test "go direct script rows: minimaldata numeric arguments" {
    const allocator = std.testing.allocator;

    var flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    flags.minimal_data = true;

    const locking_not_drop_1 = try builders.scriptHexFromBytes(allocator, &[_]u8{
        @intFromEnum(bsvz.script.opcode.Opcode.OP_NOT),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_DROP),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_1),
    });
    defer allocator.free(locking_not_drop_1);

    try harness.runCase(allocator, .{
        .name = "numeric minimaldata rejects direct-pushed zero",
        .unlocking_hex = "0100",
        .locking_hex = locking_not_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try harness.runCase(allocator, .{
        .name = "numeric minimaldata rejects negative zero",
        .unlocking_hex = "0180",
        .locking_hex = locking_not_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try expectMinimalDataUnary(allocator, flags, .OP_1ADD, "1add rejects non-minimal operand");
    try expectMinimalDataUnary(allocator, flags, .OP_1SUB, "1sub rejects non-minimal operand");
    try expectMinimalDataUnary(allocator, flags, .OP_NEGATE, "negate rejects non-minimal operand");
    try expectMinimalDataUnary(allocator, flags, .OP_ABS, "abs rejects non-minimal operand");
    try expectMinimalDataUnary(allocator, flags, .OP_0NOTEQUAL, "0notequal rejects non-minimal operand");

    const locking_pick_drop = try builders.scriptHexFromBytes(allocator, &[_]u8{
        @intFromEnum(bsvz.script.opcode.Opcode.OP_PICK),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_DROP),
    });
    defer allocator.free(locking_pick_drop);

    try harness.runCase(allocator, .{
        .name = "pick rejects non-minimal numeric index",
        .unlocking_hex = "51020000",
        .locking_hex = locking_pick_drop,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    const locking_roll_drop_1 = try builders.scriptHexFromBytes(allocator, &[_]u8{
        @intFromEnum(bsvz.script.opcode.Opcode.OP_ROLL),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_DROP),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_1),
    });
    defer allocator.free(locking_roll_drop_1);

    try harness.runCase(allocator, .{
        .name = "roll rejects non-minimal numeric index",
        .unlocking_hex = "51020000",
        .locking_hex = locking_roll_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try expectMinimalDataBinary(allocator, flags, .OP_ADD, "add rejects non-minimal left operand", "add rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_SUB, "sub rejects non-minimal left operand", "sub rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_BOOLAND, "booland rejects non-minimal left operand", "booland rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_BOOLOR, "boolor rejects non-minimal left operand", "boolor rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_NUMEQUAL, "numequal rejects non-minimal left operand", "numequal rejects non-minimal right operand");

    const locking_numequalverify_1 = try builders.scriptHexFromBytes(allocator, &[_]u8{
        @intFromEnum(bsvz.script.opcode.Opcode.OP_NUMEQUALVERIFY),
        @intFromEnum(bsvz.script.opcode.Opcode.OP_1),
    });
    defer allocator.free(locking_numequalverify_1);

    try harness.runCase(allocator, .{
        .name = "numequalverify rejects non-minimal operand",
        .unlocking_hex = "00020000",
        .locking_hex = locking_numequalverify_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try expectMinimalDataBinary(allocator, flags, .OP_NUMNOTEQUAL, "numnotequal rejects non-minimal left operand", "numnotequal rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_LESSTHAN, "lessthan rejects non-minimal left operand", "lessthan rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_GREATERTHAN, "greaterthan rejects non-minimal left operand", "greaterthan rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_LESSTHANOREQUAL, "lessthanorequal rejects non-minimal left operand", "lessthanorequal rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_GREATERTHANOREQUAL, "greaterthanorequal rejects non-minimal left operand", "greaterthanorequal rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_MIN, "min rejects non-minimal left operand", "min rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_MAX, "max rejects non-minimal left operand", "max rejects non-minimal right operand");
    try expectMinimalDataBinary(allocator, flags, .OP_MUL, "mul rejects non-minimal left operand", "mul rejects non-minimal right operand");

    const locking_within_drop_1 = try numericOpDrop1Hex(allocator, .OP_WITHIN);
    defer allocator.free(locking_within_drop_1);

    try harness.runCase(allocator, .{
        .name = "within rejects non-minimal operand",
        .unlocking_hex = "0200000000",
        .locking_hex = locking_within_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
    try harness.runCase(allocator, .{
        .name = "within rejects non-minimal middle operand",
        .unlocking_hex = "0002000000",
        .locking_hex = locking_within_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
    try harness.runCase(allocator, .{
        .name = "within rejects non-minimal top operand",
        .unlocking_hex = "0000020000",
        .locking_hex = locking_within_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    try runRows(allocator, flags, &[_]GoRow{
        .{
            .name = "row 944 mul rejects non-minimal left operand under minimaldata",
            .unlocking_hex = "03ff0000",
            .locking_hex = "529502fe0187",
            .expected = .{ .err = error.MinimalData },
        },
    });
}

test "go direct script rows: minimaldata multisig counts" {
    const allocator = std.testing.allocator;

    var flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    flags.minimal_data = true;

    const checkmultisig_drop_1 = try scriptHexForOps(allocator, &[_]bsvz.script.opcode.Opcode{
        .OP_CHECKMULTISIG,
        .OP_DROP,
        .OP_1,
    });
    defer allocator.free(checkmultisig_drop_1);

    try harness.runCase(allocator, .{
        .name = "checkmultisig rejects non-minimal key count",
        .unlocking_hex = "0000020000",
        .locking_hex = checkmultisig_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
    try harness.runCase(allocator, .{
        .name = "checkmultisig rejects non-minimal signature count",
        .unlocking_hex = "0002000000",
        .locking_hex = checkmultisig_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
    try harness.runCase(allocator, .{
        .name = "checkmultisig rejects non-minimal signature count with one pubkey",
        .unlocking_hex = "000200000051",
        .locking_hex = checkmultisig_drop_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });

    const checkmultisigverify_1 = try scriptHexForOps(allocator, &[_]bsvz.script.opcode.Opcode{
        .OP_CHECKMULTISIGVERIFY,
        .OP_1,
    });
    defer allocator.free(checkmultisigverify_1);

    try harness.runCase(allocator, .{
        .name = "checkmultisigverify rejects non-minimal key count",
        .unlocking_hex = "0000020000",
        .locking_hex = checkmultisigverify_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
    try harness.runCase(allocator, .{
        .name = "checkmultisigverify rejects non-minimal signature count",
        .unlocking_hex = "0002000000",
        .locking_hex = checkmultisigverify_1,
        .flags = flags,
        .expected = .{ .err = error.MinimalData },
    });
}

test "go direct script rows: minimaldata ignored in untaken branches" {
    const allocator = std.testing.allocator;
    var flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    flags.minimal_data = true;

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "1negate-equivalent push is ignored in untaken branch", .unlocking_hex = "00", .locking_hex = "6301816851", .expected = .{ .success = true } },
        .{ .name = "op_1-equivalent push is ignored in untaken branch", .unlocking_hex = "00", .locking_hex = "6301016851", .expected = .{ .success = true } },
    });
}
