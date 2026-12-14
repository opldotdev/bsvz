//! Fee helpers: input/output totals, effective fee, and change distribution
//! across the change outputs of a transaction.

const std = @import("std");
const primitives = @import("../primitives/lib.zig");
const util = @import("../util.zig");
const Transaction = @import("transaction.zig").Transaction;
const Output = @import("output.zig").Output;

/// How leftover change is split between change outputs: `equal` divides it
/// evenly (remainder to the first), `random` draws amounts uniformly.
pub const ChangeDistribution = enum(u8) {
    equal = 1,
    random = 2,
};

/// Errors from fee computation and change distribution.
pub const Error = error{
    EmptyPreviousOutput,
    InsufficientInputs,
    RandomFailed,
    NegativeSatoshis,
    Overflow,
};

/// Computes the fee and fills the change outputs of `tx` in place.
///
/// `model` must expose `computeFee(tx) !u64`. If change cannot cover every
/// change output, those outputs are dropped and the fee is recomputed. Owned
/// outputs are freed and replaced, so `tx` must own its output buffers.
pub fn fee(tx: *Transaction, allocator: std.mem.Allocator, model: anytype, dist: ChangeDistribution) !void {
    const sats_in = try totalInputSatoshis(tx);

    while (true) {
        const fee_sats = try model.computeFee(tx);

        var sats_out: u64 = 0;
        var change_outs: usize = 0;
        for (tx.outputs) |out| {
            const sat = try toU64(out.satoshis);
            if (out.change) {
                change_outs += 1;
            } else {
                sats_out = try addU64(sats_out, sat);
            }
        }

        const required = try addU64(sats_out, fee_sats);
        if (sats_in < required) return error.InsufficientInputs;

        const change = sats_in - required;
        if (change_outs == 0) return;

        const change_count = std.math.cast(u64, change_outs) orelse return error.Overflow;
        if (change_count > change) {
            try removeChangeOutputs(tx, allocator);
            continue;
        }

        switch (dist) {
            .random => try distributeRandomChange(tx, allocator, change, change_outs),
            .equal => {
                const per = change / change_count;
                const remainder = change % change_count;
                try distributeEqualChange(tx, allocator, per, remainder);
            },
        }
        return;
    }
}

/// Effective fee: input value minus output value.
/// Fails with `InsufficientInputs` when outputs exceed inputs.
pub fn getFee(tx: *const Transaction) !u64 {
    const total_in = try totalInputSatoshis(tx);
    const total_out = try totalOutputSatoshis(tx);
    if (total_in < total_out) return error.InsufficientInputs;
    return total_in - total_out;
}

/// Sum of the source-output values of all inputs.
/// Fails with `EmptyPreviousOutput` when an input has no source output.
pub fn totalInputSatoshis(tx: *const Transaction) !u64 {
    var total: u64 = 0;
    for (tx.inputs) |input| {
        const src = @import("transaction.zig").sourceOutputForInput(&input) orelse return error.EmptyPreviousOutput;
        const sat = try toU64(src.satoshis);
        total = try addU64(total, sat);
    }
    return total;
}

/// Sum of all output values.
pub fn totalOutputSatoshis(tx: *const Transaction) !u64 {
    var total: u64 = 0;
    for (tx.outputs) |out| {
        const sat = try toU64(out.satoshis);
        total = try addU64(total, sat);
    }
    return total;
}

fn toU64(value: primitives.money.Satoshis) !u64 {
    if (value < 0) return error.NegativeSatoshis;
    return std.math.cast(u64, value) orelse return error.Overflow;
}

fn addU64(a: u64, b: u64) !u64 {
    const sum = @addWithOverflow(a, b);
    if (sum[1] != 0) return error.Overflow;
    return sum[0];
}

fn distributeEqualChange(tx: *Transaction, allocator: std.mem.Allocator, per: u64, remainder: u64) !void {
    const per_i64 = std.math.cast(primitives.money.Satoshis, per) orelse return error.Overflow;
    const remainder_i64 = std.math.cast(primitives.money.Satoshis, remainder) orelse return error.Overflow;

    const new_outputs = try allocator.alloc(Output, tx.outputs.len);
    errdefer allocator.free(new_outputs);
    var initialized: usize = 0;
    errdefer for (new_outputs[0..initialized]) |*out| out.deinit(allocator);

    var change_index: usize = 0;
    for (tx.outputs, 0..) |out, i| {
        new_outputs[i] = try out.clone(allocator);
        initialized += 1;
        if (new_outputs[i].change) {
            const extra: i64 = if (change_index == 0) remainder_i64 else 0;
            const amount = @addWithOverflow(per_i64, extra);
            if (amount[1] != 0) return error.Overflow;
            new_outputs[i].satoshis = amount[0];
            change_index += 1;
        }
    }

    swapOutputs(tx, allocator, new_outputs);
}

fn distributeRandomChange(tx: *Transaction, allocator: std.mem.Allocator, change: u64, change_count: usize) !void {
    const new_outputs = try allocator.alloc(Output, tx.outputs.len);
    errdefer allocator.free(new_outputs);
    var initialized: usize = 0;
    errdefer for (new_outputs[0..initialized]) |*out| out.deinit(allocator);

    var remaining = change;
    var remaining_changes = change_count;
    for (tx.outputs, 0..) |out, i| {
        new_outputs[i] = try out.clone(allocator);
        initialized += 1;
        if (!new_outputs[i].change) continue;
        remaining_changes -= 1;
        const amount = if (remaining_changes == 0) remaining else try randomUpToInclusive(remaining);
        new_outputs[i].satoshis = std.math.cast(primitives.money.Satoshis, amount) orelse return error.Overflow;
        remaining -= amount;
    }

    swapOutputs(tx, allocator, new_outputs);
}

/// Replace the transaction outputs, freeing the previous owned array.
fn swapOutputs(tx: *Transaction, allocator: std.mem.Allocator, new_outputs: []Output) void {
    for (tx.outputs) |out| {
        var mut = out;
        mut.deinit(allocator);
    }
    allocator.free(tx.outputs);
    tx.outputs = new_outputs;
}

fn randomU64() !u64 {
    var buf: [8]u8 = undefined;
    try util.randomBytes(&buf);
    return std.mem.readInt(u64, &buf, .little);
}

/// Value in [0, max]. Not security sensitive (change split only).
fn randomUpToInclusive(max: u64) !u64 {
    if (max == std.math.maxInt(u64)) return randomU64();
    return (try randomU64()) % (max + 1);
}

fn removeChangeOutputs(tx: *Transaction, allocator: std.mem.Allocator) !void {
    const old_outputs = tx.outputs;
    const new_len = old_outputs.len - countChangeOutputs(old_outputs);
    const new_outputs = try allocator.alloc(Output, new_len);
    errdefer allocator.free(new_outputs);
    var idx: usize = 0;
    errdefer for (new_outputs[0..idx]) |*out| out.deinit(allocator);
    for (old_outputs) |out| {
        if (!out.change) {
            new_outputs[idx] = try out.clone(allocator);
            idx += 1;
        }
    }
    for (old_outputs) |out| {
        var mut = out;
        mut.deinit(allocator);
    }
    allocator.free(old_outputs);
    tx.outputs = new_outputs;
}

fn countChangeOutputs(outputs: []const Output) usize {
    var total: usize = 0;
    for (outputs) |out| {
        if (out.change) total += 1;
    }
    return total;
}

test "total satoshis and fee compute" {
    const allocator = std.testing.allocator;
    const inputs = try allocator.alloc(@import("input.zig").Input, 1);
    inputs[0] = .{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
            .index = 0,
        },
        .unlocking_script = .{ .bytes = &[_]u8{0x51} },
        .sequence = 0xffffffff,
        .source_output = .{
            .satoshis = 1500,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        },
    };

    const outputs = try allocator.alloc(Output, 2);
    outputs[0] = .{
        .satoshis = 500,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
    };
    outputs[1] = .{
        .satoshis = 0,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
        .change = true,
    };

    var tx = Transaction{
        .version = 1,
        .inputs = inputs,
        .outputs = outputs,
        .lock_time = 0,
        .owns_buffers = true,
    };
    defer tx.deinit(allocator);

    var fee_model = @import("fee_model/sats_per_kb.zig").SatoshisPerKilobyte{
        .satoshis = 1000,
    };

    try fee(&tx, allocator, &fee_model, .equal);

    const total_in = try totalInputSatoshis(&tx);
    const total_out = try totalOutputSatoshis(&tx);
    try std.testing.expectEqual(total_in, total_out + try getFee(&tx));
}

test "fee distributes remainder to first change output" {
    const allocator = std.testing.allocator;
    const inputs = try allocator.alloc(@import("input.zig").Input, 1);
    const outputs = try allocator.alloc(Output, 3);

    var tx = Transaction{
        .version = 1,
        .inputs = inputs,
        .outputs = outputs,
        .lock_time = 0,
        .owns_buffers = true,
    };
    defer tx.deinit(allocator);

    inputs[0] = .{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
            .index = 0,
        },
        .unlocking_script = .{ .bytes = &[_]u8{0x51} },
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1003,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        },
    };
    outputs[0] = .{ .satoshis = 1000, .locking_script = .{ .bytes = &[_]u8{0x51} } };
    outputs[1] = .{ .satoshis = 0, .locking_script = .{ .bytes = &[_]u8{0x51} }, .change = true };
    outputs[2] = .{ .satoshis = 0, .locking_script = .{ .bytes = &[_]u8{0x51} }, .change = true };

    const ZeroFeeModel = struct {
        pub fn computeFee(_: @This(), _: *Transaction) !u64 {
            return 0;
        }
    };
    try fee(&tx, allocator, ZeroFeeModel{}, .equal);

    try std.testing.expectEqual(@as(i64, 2), tx.outputs[1].satoshis);
    try std.testing.expectEqual(@as(i64, 1), tx.outputs[2].satoshis);
}

test "random change distribution preserves the total" {
    const allocator = std.testing.allocator;
    const inputs = try allocator.alloc(@import("input.zig").Input, 1);
    const outputs = try allocator.alloc(Output, 3);

    var tx = Transaction{
        .version = 1,
        .inputs = inputs,
        .outputs = outputs,
        .lock_time = 0,
        .owns_buffers = true,
    };
    defer tx.deinit(allocator);

    inputs[0] = .{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
            .index = 0,
        },
        .unlocking_script = .{ .bytes = &[_]u8{0x51} },
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1003,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        },
    };
    outputs[0] = .{ .satoshis = 1000, .locking_script = .{ .bytes = &[_]u8{0x51} } };
    outputs[1] = .{ .satoshis = 0, .locking_script = .{ .bytes = &[_]u8{0x51} }, .change = true };
    outputs[2] = .{ .satoshis = 0, .locking_script = .{ .bytes = &[_]u8{0x51} }, .change = true };

    const ZeroFeeModel = struct {
        pub fn computeFee(_: @This(), _: *Transaction) !u64 {
            return 0;
        }
    };
    try fee(&tx, allocator, ZeroFeeModel{}, .random);

    var change_total: i64 = 0;
    for (tx.outputs) |out| {
        if (out.change) change_total += out.satoshis;
    }
    try std.testing.expectEqual(@as(i64, 3), change_total);
}
