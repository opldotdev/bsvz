const std = @import("std");
const bsvz = @import("bsvz");
const harness = @import("support/go_script_harness.zig");

const Opcode = bsvz.script.opcode.Opcode;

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

fn encodeLowerAlloc(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, bytes.len * 2);
    return try bsvz.primitives.hex.encodeLower(bytes, out);
}

fn scriptHexFromBytes(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    return encodeLowerAlloc(allocator, bytes);
}

fn appendAsmInt(
    bytes: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    value: i64,
) !void {
    switch (value) {
        0 => try bytes.append(allocator, @intFromEnum(Opcode.OP_0)),
        -1 => try bytes.append(allocator, @intFromEnum(Opcode.OP_1NEGATE)),
        1...16 => |small| {
            const op_value = @intFromEnum(Opcode.OP_1) + @as(u8, @intCast(small - 1));
            try bytes.append(allocator, op_value);
        },
        else => {
            const encoded = try bsvz.script.ScriptNum.encode(allocator, value);
            defer allocator.free(encoded);

            if (encoded.len > 75) return error.InvalidPushData;
            try bytes.append(allocator, @intCast(encoded.len));
            try bytes.appendSlice(allocator, encoded);
        },
    }
}

fn scriptHexForAsmIntsAndOps(
    allocator: std.mem.Allocator,
    ints: []const i64,
    ops: []const Opcode,
) ![]u8 {
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);

    for (ints) |value| try appendAsmInt(&bytes, allocator, value);
    for (ops) |op| try bytes.append(allocator, @intFromEnum(op));

    return scriptHexFromBytes(allocator, bytes.items);
}

test "go numeric rows: exact stack-shape result rows" {
    const allocator = std.testing.allocator;

    try runRows(allocator, (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0)), &[_]GoRow{
        .{ .name = "ifdup over zero preserves false stack shape", .unlocking_hex = "0073", .locking_hex = "7451880087", .expected = .{ .success = true } },
        .{ .name = "ifdup over one duplicates true value", .unlocking_hex = "5173", .locking_hex = "74528851885187", .expected = .{ .success = true } },
        .{ .name = "drop over zero leaves empty depth", .unlocking_hex = "0075", .locking_hex = "740087", .expected = .{ .success = true } },
        .{ .name = "nip drops the second stack item", .unlocking_hex = "0051", .locking_hex = "77", .expected = .{ .success = true } },
        .{ .name = "swap reverses the top two items", .unlocking_hex = "5100", .locking_hex = "7c51880087", .expected = .{ .success = true } },
    });
}

test "go numeric rows: exact arithmetic result rows" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    const row252_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 2, -2 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row252_unlocking);
    const row252_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row252_locking);

    const row254_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ -1, -1 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row254_unlocking);
    const row254_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{-2}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row254_locking);

    const row257_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 1, 1 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row257_unlocking);
    const row257_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row257_locking);

    const row258_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{1}, &[_]Opcode{.OP_1ADD});
    defer allocator.free(row258_unlocking);
    const row258_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row258_locking);

    const row259_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{111}, &[_]Opcode{.OP_1SUB});
    defer allocator.free(row259_unlocking);
    const row259_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{110}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row259_locking);

    const row261_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_ABS});
    defer allocator.free(row261_unlocking);
    const row261_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row261_locking);

    const row262_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{16}, &[_]Opcode{.OP_ABS});
    defer allocator.free(row262_unlocking);
    const row262_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{16}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row262_locking);

    const row263_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{-16}, &[_]Opcode{.OP_ABS});
    defer allocator.free(row263_unlocking);
    const row263_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{-16}, &[_]Opcode{ .OP_NEGATE, .OP_EQUAL });
    defer allocator.free(row263_locking);

    const row278_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 2_147_483_647, 2_147_483_647 }, &[_]Opcode{.OP_SUB});
    defer allocator.free(row278_unlocking);
    const row278_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row278_locking);

    const row279_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2_147_483_647}, &[_]Opcode{ .OP_DUP, .OP_ADD });
    defer allocator.free(row279_unlocking);
    const row279_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{4_294_967_294}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row279_locking);

    const row280_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2_147_483_647}, &[_]Opcode{ .OP_NEGATE, .OP_DUP, .OP_ADD });
    defer allocator.free(row280_unlocking);
    const row280_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{-4_294_967_294}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row280_locking);

    const row322_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2_147_483_647}, &[_]Opcode{ .OP_DUP, .OP_ADD });
    defer allocator.free(row322_unlocking);
    const row322_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{4_294_967_294}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row322_locking);

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "add cancels two and negative two to zero", .unlocking_hex = row252_unlocking, .locking_hex = row252_locking, .expected = .{ .success = true } },
        .{ .name = "add cancels positive and negative max int32", .unlocking_hex = "04ffffff7f04ffffffff93", .locking_hex = "0087", .expected = .{ .success = true } },
        .{ .name = "add keeps negative totals exact", .unlocking_hex = row254_unlocking, .locking_hex = row254_locking, .expected = .{ .success = true } },
        .{ .name = "add then sub lands exactly on one hundred", .unlocking_hex = "016f5193010c94", .locking_hex = "016487", .expected = .{ .success = true } },
        .{ .name = "abs keeps zero at zero", .unlocking_hex = "0090", .locking_hex = "0087", .expected = .{ .success = true } },
        .{ .name = "abs keeps positive sixteen unchanged", .unlocking_hex = "6090", .locking_hex = "6087", .expected = .{ .success = true } },
        .{ .name = "add one and one yields two", .unlocking_hex = row257_unlocking, .locking_hex = row257_locking, .expected = .{ .success = true } },
        .{ .name = "1add over one yields two", .unlocking_hex = row258_unlocking, .locking_hex = row258_locking, .expected = .{ .success = true } },
        .{ .name = "abs of negative sixteen matches negate oracle", .unlocking_hex = row263_unlocking, .locking_hex = row263_locking, .expected = .{ .success = true } },
        .{ .name = "subtracting equal max int32 values yields zero", .unlocking_hex = row278_unlocking, .locking_hex = row278_locking, .expected = .{ .success = true } },
        .{ .name = "duplicate add allows greater-than-32-bit equality", .unlocking_hex = row279_unlocking, .locking_hex = row279_locking, .expected = .{ .success = true } },
        .{ .name = "negate duplicate add preserves large negative equality", .unlocking_hex = row280_unlocking, .locking_hex = row280_locking, .expected = .{ .success = true } },
        .{ .name = "1sub decrements exactly", .unlocking_hex = row259_unlocking, .locking_hex = row259_locking, .expected = .{ .success = true } },
        .{ .name = "duplicate add supports greater-than-32-bit equality via helper-built script", .unlocking_hex = row322_unlocking, .locking_hex = row322_locking, .expected = .{ .success = true } },
    });
}

test "go numeric rows: exact unary arithmetic result-shape rows" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    const row525_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_1ADD});
    defer allocator.free(row525_unlocking);

    const row526_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2}, &[_]Opcode{.OP_1SUB});
    defer allocator.free(row526_unlocking);

    const row527_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{-1}, &[_]Opcode{.OP_NEGATE});
    defer allocator.free(row527_unlocking);

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "1add over zero leaves a truthy result", .unlocking_hex = row525_unlocking, .locking_hex = "", .expected = .{ .success = true } },
        .{ .name = "1sub over two leaves a truthy result", .unlocking_hex = row526_unlocking, .locking_hex = "", .expected = .{ .success = true } },
        .{ .name = "negate over negative one leaves a truthy result", .unlocking_hex = row527_unlocking, .locking_hex = "", .expected = .{ .success = true } },
    });
}

test "go numeric rows: exact false and overflow result rows" {
    const allocator = std.testing.allocator;
    const flags = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));

    const row1030_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 0, 1 }, &[_]Opcode{});
    defer allocator.free(row1030_unlocking);
    const row1030_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row1030_locking);

    const row1031_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 1, 1 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row1031_unlocking);
    const row1031_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{0}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row1031_locking);

    const row1032_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 11, 1, 12 }, &[_]Opcode{ .OP_ADD, .OP_SUB });
    defer allocator.free(row1032_unlocking);
    const row1032_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{11}, &[_]Opcode{.OP_EQUAL});
    defer allocator.free(row1032_locking);

    const row1033_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ 2_147_483_648, 0 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row1033_unlocking);
    const row1034_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{ -2_147_483_648, 0 }, &[_]Opcode{.OP_ADD});
    defer allocator.free(row1034_unlocking);
    const row1035_unlocking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{2_147_483_647}, &[_]Opcode{ .OP_DUP, .OP_ADD });
    defer allocator.free(row1035_unlocking);
    const row1035_locking = try scriptHexForAsmIntsAndOps(allocator, &[_]i64{4_294_967_294}, &[_]Opcode{.OP_NUMEQUAL});
    defer allocator.free(row1035_locking);

    try runRows(allocator, flags, &[_]GoRow{
        .{ .name = "equal not errors on empty stack", .unlocking_hex = "", .locking_hex = "8791", .expected = .{ .err = error.StackUnderflow } },
        .{ .name = "equal not errors on single stack item", .unlocking_hex = "00", .locking_hex = "8791", .expected = .{ .err = error.StackUnderflow } },
        .{ .name = "go row 1228: equal over zero and one yields false", .unlocking_hex = row1030_unlocking, .locking_hex = row1030_locking, .expected = .{ .success = false } },
        .{ .name = "go row 1229: add then equal against zero yields false", .unlocking_hex = row1031_unlocking, .locking_hex = row1031_locking, .expected = .{ .success = false } },
        .{ .name = "go row 1230: chained arithmetic equal against eleven yields false", .unlocking_hex = row1032_unlocking, .locking_hex = row1032_locking, .expected = .{ .success = false } },
        .{ .name = "go row 1232: add rejects positive five-byte operand", .unlocking_hex = row1033_unlocking, .locking_hex = "61", .expected = .{ .err = error.NumberTooBig } },
        .{ .name = "go row 1233: add rejects negative five-byte operand", .unlocking_hex = row1034_unlocking, .locking_hex = "61", .expected = .{ .err = error.NumberTooBig } },
        .{ .name = "go row 1234: numnotequal comparison over overflowing arithmetic errors first", .unlocking_hex = row1035_unlocking, .locking_hex = row1035_locking, .expected = .{ .err = error.NumberTooBig } },
        .{ .name = "go row 1235: not rejects non-numeric raw bytes", .unlocking_hex = "0661626364656691", .locking_hex = "0087", .expected = .{ .err = error.NumberTooBig } },
    });
}

test "go numeric rows: exact stack underflow result rows" {
    const allocator = std.testing.allocator;

    try runRows(allocator, (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0)), &[_]GoRow{
        .{ .name = "nip requires two stack items", .unlocking_hex = "51", .locking_hex = "77", .expected = .{ .err = error.StackUnderflow } },
        .{ .name = "go row 1417: rot requires three stack items", .unlocking_hex = "5151", .locking_hex = "7b", .expected = .{ .err = error.StackUnderflow } },
        .{ .name = "tuck requires two stack items", .unlocking_hex = "51", .locking_hex = "7d", .expected = .{ .err = error.StackUnderflow } },
    });
}
