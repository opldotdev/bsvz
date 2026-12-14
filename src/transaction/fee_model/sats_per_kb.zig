//! Satoshis-per-kilobyte fee model.

const std = @import("std");
const primitives = @import("../../primitives/lib.zig");
const Transaction = @import("../transaction.zig").Transaction;
const errors = @import("errors.zig");

/// Errors from fee computation: `NoUnlockingScript`, or `Overflow` when the
/// size or fee does not fit in u64.
pub const Error = errors.Error || error{
    Overflow,
};

/// Fee model charging a fixed rate per 1000 bytes.
pub const SatoshisPerKilobyte = struct {
    /// Rate in satoshis per 1000 bytes.
    satoshis: u64,

    /// Estimates the serialized size of `tx` and returns the rounded-up fee.
    /// Fails with `NoUnlockingScript` when an input script is empty.
    pub fn computeFee(self: *const SatoshisPerKilobyte, tx: *const Transaction) Error!u64 {
        var size: u64 = 4;
        size = try addU64(size, try lenU64(primitives.varint.VarInt.encodedLen(try lenU64(tx.inputs.len))));
        for (tx.inputs) |input| {
            size = try addU64(size, 40);
            const script_len = input.unlocking_script.bytes.len;
            if (script_len == 0) return error.NoUnlockingScript;
            size = try addU64(size, try lenU64(primitives.varint.VarInt.encodedLen(try lenU64(script_len))));
            size = try addU64(size, try lenU64(script_len));
        }
        size = try addU64(size, try lenU64(primitives.varint.VarInt.encodedLen(try lenU64(tx.outputs.len))));
        for (tx.outputs) |out| {
            size = try addU64(size, 8);
            const script_len = out.locking_script.bytes.len;
            size = try addU64(size, try lenU64(primitives.varint.VarInt.encodedLen(try lenU64(script_len))));
            size = try addU64(size, try lenU64(script_len));
        }
        size = try addU64(size, 4);
        return calculateFee(size, self.satoshis);
    }
};

/// Fee for `tx_size_bytes` at `satoshis_per_kb`, rounded up to whole
/// satoshis. Fails with `Overflow` when the result does not fit in u64.
pub fn calculateFee(tx_size_bytes: u64, satoshis_per_kb: u64) Error!u64 {
    const product = @as(u128, tx_size_bytes) * @as(u128, satoshis_per_kb);
    const fee = (product + 999) / 1000;
    return std.math.cast(u64, fee) orelse return error.Overflow;
}

fn lenU64(value: usize) Error!u64 {
    return std.math.cast(u64, value) orelse return error.Overflow;
}

fn addU64(a: u64, b: u64) Error!u64 {
    const sum = @addWithOverflow(a, b);
    if (sum[1] != 0) return error.Overflow;
    return sum[0];
}

test "calculate fee matches sats per kb table" {
    const cases = [_]struct {
        size: u64,
        sats_per_kb: u64,
        expected: u64,
    }{
        .{ .size = 240, .sats_per_kb = 100, .expected = 24 },
        .{ .size = 240, .sats_per_kb = 1, .expected = 1 },
        .{ .size = 240, .sats_per_kb = 10, .expected = 3 },
        .{ .size = 250, .sats_per_kb = 500, .expected = 125 },
        .{ .size = 1000, .sats_per_kb = 100, .expected = 100 },
        .{ .size = 1500, .sats_per_kb = 100, .expected = 150 },
        .{ .size = 1500, .sats_per_kb = 500, .expected = 750 },
    };

    for (cases) |case| {
        const fee = try calculateFee(case.size, case.sats_per_kb);
        try std.testing.expectEqual(case.expected, fee);
    }
}

test "compute fee matches serialized transaction size and rate" {
    const Script = @import("../../script/script.zig").Script;
    const Input = @import("../input.zig").Input;
    const Output = @import("../output.zig").Output;

    const inputs = [_]Input{
        .{
            .previous_outpoint = .{ .txid = .zero(), .index = 1 },
            .unlocking_script = Script.init(&[_]u8{ 0x51, 0x51 }),
            .sequence = 0xffff_ffff,
        },
        .{
            .previous_outpoint = .{ .txid = .zero(), .index = 2 },
            .unlocking_script = Script.init(&[_]u8{ 0x47, 0x30 }),
            .sequence = 0,
        },
    };
    const outputs = [_]Output{
        .{ .satoshis = 1000, .locking_script = Script.init(&[_]u8{ 0x76, 0xa9, 0x14, 0x88, 0xac }) },
        .{ .satoshis = 0, .locking_script = Script.init(&[_]u8{0x6a}) },
    };
    const tx = Transaction.initBorrowed(&inputs, &outputs);

    // 4 + varint(2) + (40 + 1 + 2) * 2 + varint(2) + (8 + 1 + 5) + (8 + 1 + 1) + 4
    try std.testing.expectEqual(@as(usize, 120), tx.serializedLen());

    const model = SatoshisPerKilobyte{ .satoshis = 500 };
    try std.testing.expectEqual(@as(u64, 60), try model.computeFee(&tx));

    const exact = SatoshisPerKilobyte{ .satoshis = 1000 };
    try std.testing.expectEqual(@as(u64, 120), try exact.computeFee(&tx));
    try std.testing.expectEqual(
        try calculateFee(@intCast(tx.serializedLen()), 500),
        try model.computeFee(&tx),
    );
}

test "compute fee accounts for multi-byte varints on large scripts" {
    const Script = @import("../../script/script.zig").Script;
    const Input = @import("../input.zig").Input;
    const Output = @import("../output.zig").Output;

    const long_script = @as([253]u8, @splat(0x51));
    const inputs = [_]Input{.{
        .previous_outpoint = .{ .txid = .zero(), .index = 0 },
        .unlocking_script = Script.init(&long_script),
        .sequence = 0,
    }};
    const outputs = [_]Output{.{
        .satoshis = 0,
        .locking_script = Script.init(&long_script),
    }};
    const tx = Transaction.initBorrowed(&inputs, &outputs);

    // 4 + 1 + (40 + 3 + 253) + 1 + (8 + 3 + 253) + 4
    try std.testing.expectEqual(@as(usize, 570), tx.serializedLen());

    const model = SatoshisPerKilobyte{ .satoshis = 1000 };
    try std.testing.expectEqual(@as(u64, 570), try model.computeFee(&tx));
}

test "compute fee rejects inputs without an unlocking script" {
    const Input = @import("../input.zig").Input;
    const Output = @import("../output.zig").Output;

    const inputs = [_]Input{Input.empty()};
    const outputs = [_]Output{Output.empty()};
    const tx = Transaction.initBorrowed(&inputs, &outputs);

    const model = SatoshisPerKilobyte{ .satoshis = 1000 };
    try std.testing.expectError(error.NoUnlockingScript, model.computeFee(&tx));
}

test "compute fee handles a transaction with no inputs or outputs" {
    const Input = @import("../input.zig").Input;
    const Output = @import("../output.zig").Output;

    const tx = Transaction.initBorrowed(&[_]Input{}, &[_]Output{});
    const model = SatoshisPerKilobyte{ .satoshis = 1000 };

    // version (4) + input count (1) + output count (1) + lock time (4)
    try std.testing.expectEqual(@as(u64, 10), try model.computeFee(&tx));
}
