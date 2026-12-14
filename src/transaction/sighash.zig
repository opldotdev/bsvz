//! Signature hash (sighash) computation for legacy, BIP143 (FORKID) and
//! Chronicle (OTDA) digests, including preimage formatting.

const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const Script = @import("../script/script.zig").Script;
const primitives = @import("../primitives/lib.zig");
const Transaction = @import("transaction.zig").Transaction;
const Output = @import("output.zig").Output;

/// Errors from preimage and digest formatting.
pub const Error = error{
    InputIndexOutOfRange,
    OutputIndexOutOfRange,
    EndOfStream,
};

/// Sighash scope bits and helpers.
pub const SigHashType = struct {
    /// Sign all outputs.
    pub const all: u32 = 0x01;
    /// Sign no outputs.
    pub const none: u32 = 0x02;
    /// Sign the output matching the input index.
    pub const single: u32 = 0x03;
    /// Replay-protected BIP143 algorithm.
    pub const forkid: u32 = 0x40;
    /// Chronicle (OTDA) bit: when set alongside `forkid`, the original
    /// transaction digest algorithm (pre-BIP143) is used instead of BIP143.
    pub const chronicle: u32 = 0x20;
    /// Sign only the current input.
    pub const anyone_can_pay: u32 = 0x80;
    /// Mask selecting the base type (ALL, NONE or SINGLE).
    pub const output_mask: u32 = 0x1f;

    /// Base type bits of `scope` (ALL, NONE or SINGLE).
    pub fn baseType(scope: u32) u32 {
        return scope & output_mask;
    }

    /// True when the FORKID bit is set.
    pub fn hasForkId(scope: u32) bool {
        return (scope & forkid) != 0;
    }

    /// True when the Chronicle (OTDA) bit is set.
    pub fn hasChronicle(scope: u32) bool {
        return (scope & chronicle) != 0;
    }

    /// True when the ANYONECANPAY bit is set.
    pub fn hasAnyoneCanPay(scope: u32) bool {
        return (scope & anyone_can_pay) != 0;
    }
};

/// Serializes the signature preimage for input `input_index` of `tx`.
///
/// Returns a newly allocated buffer owned by the caller. Uses BIP143 when
/// FORKID is set without Chronicle, the legacy algorithm otherwise. Fails with
/// `InputIndexOutOfRange` when the index is invalid.
pub fn formatPreimage(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
) ![]u8 {
    if (input_index >= tx.inputs.len) return error.InputIndexOutOfRange;

    // BIP143 only when FORKID is set WITHOUT the Chronicle bit (node
    // SignatureHash dispatcher: `hasForkId() && !hasChronicle()`).
    if (SigHashType.hasForkId(scope) and !SigHashType.hasChronicle(scope)) {
        return formatForkIdPreimage(allocator, tx, input_index, subscript, satoshis, scope);
    }

    return formatLegacyPreimage(allocator, tx, input_index, subscript, scope);
}

fn formatForkIdPreimage(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
) ![]u8 {
    std.debug.assert(SigHashType.hasForkId(scope));

    const hash_prevouts = try hashPrevouts(allocator, tx, scope);
    const hash_sequence = try hashSequence(allocator, tx, scope);
    const hash_outputs = try hashOutputs(allocator, tx, input_index, scope);

    const script_len = subscript.bytes.len;
    const preimage_len = 4 + 32 + 32 + 36 + primitives.varint.VarInt.encodedLen(script_len) + script_len + 8 + 4 + 32 + 4 + 4;
    var out = try allocator.alloc(u8, preimage_len);
    errdefer allocator.free(out);

    var cursor: usize = 0;
    std.mem.writeInt(i32, out[cursor..][0..4], tx.version, .little);
    cursor += 4;

    @memcpy(out[cursor..][0..32], &hash_prevouts.bytes);
    cursor += 32;
    @memcpy(out[cursor..][0..32], &hash_sequence.bytes);
    cursor += 32;

    const input = tx.inputs[input_index];
    @memcpy(out[cursor..][0..32], &input.previous_outpoint.txid.bytes);
    cursor += 32;
    std.mem.writeInt(u32, out[cursor..][0..4], input.previous_outpoint.index, .little);
    cursor += 4;

    cursor += try primitives.varint.VarInt.encodeInto(out[cursor..], script_len);
    @memcpy(out[cursor..][0..script_len], subscript.bytes);
    cursor += script_len;

    std.mem.writeInt(i64, out[cursor..][0..8], satoshis, .little);
    cursor += 8;
    std.mem.writeInt(u32, out[cursor..][0..4], input.sequence, .little);
    cursor += 4;

    @memcpy(out[cursor..][0..32], &hash_outputs.bytes);
    cursor += 32;
    std.mem.writeInt(u32, out[cursor..][0..4], tx.lock_time, .little);
    cursor += 4;
    std.mem.writeInt(u32, out[cursor..][0..4], scope, .little);
    cursor += 4;

    std.debug.assert(cursor == preimage_len);
    return out;
}

fn formatLegacyPreimage(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    scope: u32,
) ![]u8 {
    const base_type = SigHashType.baseType(scope);
    if (base_type == SigHashType.single and input_index >= tx.outputs.len) {
        return allocator.dupe(u8, &legacySingleBugBytes());
    }

    const normalized_subscript = try stripCodeSeparators(allocator, subscript.bytes);
    defer allocator.free(normalized_subscript);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var int_buf_4: [4]u8 = undefined;
    std.mem.writeInt(i32, &int_buf_4, tx.version, .little);
    try out.appendSlice(allocator, &int_buf_4);

    if (SigHashType.hasAnyoneCanPay(scope)) {
        try appendVarInt(&out, 1, allocator);
        try appendLegacyInput(&out, allocator, tx.inputs[input_index], normalized_subscript, tx.inputs[input_index].sequence);
    } else {
        try appendVarInt(&out, tx.inputs.len, allocator);
        for (tx.inputs, 0..) |input, index| {
            const input_script = if (index == input_index) normalized_subscript else "";
            const sequence = if (index == input_index or (base_type != SigHashType.none and base_type != SigHashType.single))
                input.sequence
            else
                0;
            try appendLegacyInput(&out, allocator, input, input_script, sequence);
        }
    }

    switch (base_type) {
        SigHashType.none => try appendVarInt(&out, 0, allocator),
        SigHashType.single => {
            try appendVarInt(&out, input_index + 1, allocator);
            for (0..input_index) |_| try appendLegacySinglePlaceholderOutput(&out, allocator);
            try appendLegacyOutput(&out, allocator, tx.outputs[input_index]);
        },
        else => {
            try appendVarInt(&out, tx.outputs.len, allocator);
            for (tx.outputs) |output| try appendLegacyOutput(&out, allocator, output);
        },
    }

    std.mem.writeInt(u32, &int_buf_4, tx.lock_time, .little);
    try out.appendSlice(allocator, &int_buf_4);
    std.mem.writeInt(u32, &int_buf_4, scope, .little);
    try out.appendSlice(allocator, &int_buf_4);

    return out.toOwnedSlice(allocator);
}

/// Signature hash for input `input_index` of `tx`.
///
/// `allocator` is unused but kept for API symmetry. Returns the consensus
/// SINGLE sentinel when the input index has no matching output in legacy mode.
pub fn digest(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
) !crypto.Hash256 {
    _ = allocator;
    if (!SigHashType.hasForkId(scope) and SigHashType.baseType(scope) == SigHashType.single and input_index >= tx.outputs.len) {
        return .{ .bytes = legacySingleBugBytes() };
    }

    if (input_index >= tx.inputs.len) return error.InputIndexOutOfRange;

    // BIP143 only when FORKID is set WITHOUT the Chronicle bit (node
    // SignatureHash dispatcher). FORKID|CHRONICLE (0x60) selects the
    // original digest.
    if (SigHashType.hasForkId(scope) and !SigHashType.hasChronicle(scope)) {
        return digestForkId(tx, input_index, subscript, satoshis, scope);
    }

    return digestLegacy(tx, input_index, subscript, scope);
}

/// BIP143 hash of all previous outpoints; zero under ANYONECANPAY.
/// `allocator` is unused but kept for API symmetry.
pub fn hashPrevouts(allocator: std.mem.Allocator, tx: *const Transaction, scope: u32) !crypto.Hash256 {
    _ = allocator;
    if (SigHashType.hasAnyoneCanPay(scope)) return crypto.Hash256.zero();
    var state = std.crypto.hash.sha2.Sha256.init(.{});
    var index_buf: [4]u8 = undefined;
    for (tx.inputs) |input| {
        state.update(&input.previous_outpoint.txid.bytes);
        std.mem.writeInt(u32, &index_buf, input.previous_outpoint.index, .little);
        state.update(&index_buf);
    }
    return finalizeDoubleSha256(&state);
}

/// BIP143 hash of all input sequences; zero for NONE, SINGLE or ANYONECANPAY.
/// `allocator` is unused but kept for API symmetry.
pub fn hashSequence(allocator: std.mem.Allocator, tx: *const Transaction, scope: u32) !crypto.Hash256 {
    _ = allocator;
    const base_type = SigHashType.baseType(scope);
    if (SigHashType.hasAnyoneCanPay(scope) or base_type == SigHashType.single or base_type == SigHashType.none) {
        return crypto.Hash256.zero();
    }
    var state = std.crypto.hash.sha2.Sha256.init(.{});
    var sequence_buf: [4]u8 = undefined;
    for (tx.inputs) |input| {
        std.mem.writeInt(u32, &sequence_buf, input.sequence, .little);
        state.update(&sequence_buf);
    }
    return finalizeDoubleSha256(&state);
}

/// BIP143 hash of all outputs, or of the matching output for SINGLE; zero for
/// NONE. The caller frees any temporary serialization.
pub fn hashOutputs(allocator: std.mem.Allocator, tx: *const Transaction, input_index: usize, scope: u32) !crypto.Hash256 {
    const base_type = SigHashType.baseType(scope);
    if (base_type == SigHashType.none) return crypto.Hash256.zero();

    if (base_type == SigHashType.single) {
        if (input_index >= tx.outputs.len) return crypto.Hash256.zero();

        const output = tx.outputs[input_index];
        const buf = try output.serialize(allocator);
        defer allocator.free(buf);
        return crypto.hash.hash256(buf);
    }

    return Output.hashAll(allocator, tx.outputs);
}

fn digestForkId(
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
) !crypto.Hash256 {
    const hash_prevouts = try hashPrevouts(std.heap.page_allocator, tx, scope);
    const hash_sequence = try hashSequence(std.heap.page_allocator, tx, scope);
    const hash_outputs = try hashOutputs(std.heap.page_allocator, tx, input_index, scope);
    const input = tx.inputs[input_index];

    var state = std.crypto.hash.sha2.Sha256.init(.{});
    var int_buf_4: [4]u8 = undefined;
    var int_buf_8: [8]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    std.mem.writeInt(i32, &int_buf_4, tx.version, .little);
    state.update(&int_buf_4);
    state.update(&hash_prevouts.bytes);
    state.update(&hash_sequence.bytes);
    state.update(&input.previous_outpoint.txid.bytes);
    std.mem.writeInt(u32, &int_buf_4, input.previous_outpoint.index, .little);
    state.update(&int_buf_4);
    const script_varint_len = try primitives.varint.VarInt.encodeInto(&varint_buf, subscript.bytes.len);
    state.update(varint_buf[0..script_varint_len]);
    state.update(subscript.bytes);
    std.mem.writeInt(i64, &int_buf_8, satoshis, .little);
    state.update(&int_buf_8);
    std.mem.writeInt(u32, &int_buf_4, input.sequence, .little);
    state.update(&int_buf_4);
    state.update(&hash_outputs.bytes);
    std.mem.writeInt(u32, &int_buf_4, tx.lock_time, .little);
    state.update(&int_buf_4);
    std.mem.writeInt(u32, &int_buf_4, scope, .little);
    state.update(&int_buf_4);
    return finalizeDoubleSha256(&state);
}

fn digestLegacy(
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    scope: u32,
) !crypto.Hash256 {
    const base_type = SigHashType.baseType(scope);
    if (base_type == SigHashType.single and input_index >= tx.outputs.len) {
        return .{ .bytes = legacySingleBugBytes() };
    }
    var state = std.crypto.hash.sha2.Sha256.init(.{});
    var int_buf_4: [4]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    std.mem.writeInt(i32, &int_buf_4, tx.version, .little);
    state.update(&int_buf_4);

    if (SigHashType.hasAnyoneCanPay(scope)) {
        const input = tx.inputs[input_index];
        const input_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, 1);
        state.update(varint_buf[0..input_count_len]);
        try updateLegacyInput(&state, input, subscript.bytes, input.sequence);
    } else {
        const input_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, tx.inputs.len);
        state.update(varint_buf[0..input_count_len]);
        for (tx.inputs, 0..) |input, index| {
            const input_script = if (index == input_index) subscript.bytes else "";
            const sequence = if (index == input_index or (base_type != SigHashType.none and base_type != SigHashType.single))
                input.sequence
            else
                0;
            try updateLegacyInput(&state, input, input_script, sequence);
        }
    }

    switch (base_type) {
        SigHashType.none => {
            const output_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, 0);
            state.update(varint_buf[0..output_count_len]);
        },
        SigHashType.single => {
            const output_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, input_index + 1);
            state.update(varint_buf[0..output_count_len]);
            for (0..input_index) |_| updateLegacySinglePlaceholderOutput(&state);
            updateLegacyOutput(&state, tx.outputs[input_index]);
        },
        else => {
            const output_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, tx.outputs.len);
            state.update(varint_buf[0..output_count_len]);
            for (tx.outputs) |output| updateLegacyOutput(&state, output);
        },
    }

    std.mem.writeInt(u32, &int_buf_4, tx.lock_time, .little);
    state.update(&int_buf_4);
    std.mem.writeInt(u32, &int_buf_4, scope, .little);
    state.update(&int_buf_4);
    return finalizeDoubleSha256(&state);
}

fn updateLegacyInput(
    state: *std.crypto.hash.sha2.Sha256,
    input: @import("input.zig").Input,
    script_bytes: []const u8,
    sequence: u32,
) !void {
    var int_buf_4: [4]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    state.update(&input.previous_outpoint.txid.bytes);
    std.mem.writeInt(u32, &int_buf_4, input.previous_outpoint.index, .little);
    state.update(&int_buf_4);
    const varint_len = try primitives.varint.VarInt.encodeInto(&varint_buf, script_bytes.len);
    state.update(varint_buf[0..varint_len]);
    state.update(script_bytes);
    std.mem.writeInt(u32, &int_buf_4, sequence, .little);
    state.update(&int_buf_4);
}

fn updateLegacyOutput(state: *std.crypto.hash.sha2.Sha256, output: Output) void {
    var int_buf_8: [8]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    std.mem.writeInt(i64, &int_buf_8, output.satoshis, .little);
    state.update(&int_buf_8);
    const varint_len = primitives.varint.VarInt.encodeInto(&varint_buf, output.locking_script.bytes.len) catch unreachable;
    state.update(varint_buf[0..varint_len]);
    state.update(output.locking_script.bytes);
}

fn updateLegacySinglePlaceholderOutput(state: *std.crypto.hash.sha2.Sha256) void {
    const satoshis = @as([8]u8, @splat(0xff));
    state.update(&satoshis);
    state.update(&[_]u8{0x00});
}

fn finalizeDoubleSha256(state: *std.crypto.hash.sha2.Sha256) crypto.Hash256 {
    var first: [32]u8 = undefined;
    state.final(&first);
    return crypto.hash.sha256(&first);
}

fn legacySingleBugBytes() [32]u8 {
    var bytes = @as([32]u8, @splat(0));
    bytes[0] = 0x01;
    return bytes;
}

fn appendVarInt(list: *std.ArrayListUnmanaged(u8), value: usize, allocator: std.mem.Allocator) !void {
    var buf: [9]u8 = undefined;
    const len = try primitives.varint.VarInt.encodeInto(&buf, value);
    try list.appendSlice(allocator, buf[0..len]);
}

fn appendLegacyInput(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, input: @import("input.zig").Input, script_bytes: []const u8, sequence: u32) !void {
    try list.appendSlice(allocator, &input.previous_outpoint.txid.bytes);

    var int_buf_4: [4]u8 = undefined;
    std.mem.writeInt(u32, &int_buf_4, input.previous_outpoint.index, .little);
    try list.appendSlice(allocator, &int_buf_4);

    try appendVarInt(list, script_bytes.len, allocator);
    try list.appendSlice(allocator, script_bytes);

    std.mem.writeInt(u32, &int_buf_4, sequence, .little);
    try list.appendSlice(allocator, &int_buf_4);
}

fn appendLegacyOutput(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, output: Output) !void {
    var int_buf_8: [8]u8 = undefined;
    std.mem.writeInt(i64, &int_buf_8, output.satoshis, .little);
    try list.appendSlice(allocator, &int_buf_8);
    try appendVarInt(list, output.locking_script.bytes.len, allocator);
    try list.appendSlice(allocator, output.locking_script.bytes);
}

fn appendLegacySinglePlaceholderOutput(list: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    const satoshis = @as([8]u8, @splat(0xff));
    try list.appendSlice(allocator, &satoshis);
    try list.append(allocator, 0x00);
}

fn stripCodeSeparators(allocator: std.mem.Allocator, script_bytes: []const u8) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var cursor: usize = 0;
    while (cursor < script_bytes.len) {
        const byte = script_bytes[cursor];
        cursor += 1;

        if (byte >= 0x01 and byte <= 0x4b) {
            if (byte > script_bytes.len - cursor) return error.EndOfStream;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor .. cursor + byte]);
            cursor += byte;
            continue;
        }

        if (byte == @intFromEnum(@import("../script/opcode.zig").Opcode.OP_PUSHDATA1)) {
            if (1 > script_bytes.len - cursor) return error.EndOfStream;
            const len = script_bytes[cursor];
            if (len > script_bytes.len - cursor - 1) return error.EndOfStream;
            try out.append(allocator, byte);
            try out.append(allocator, script_bytes[cursor]);
            try out.appendSlice(allocator, script_bytes[cursor + 1 .. cursor + 1 + len]);
            cursor += 1 + len;
            continue;
        }

        if (byte == @intFromEnum(@import("../script/opcode.zig").Opcode.OP_PUSHDATA2)) {
            if (2 > script_bytes.len - cursor) return error.EndOfStream;
            const len = std.mem.readInt(u16, script_bytes[cursor..][0..2], .little);
            if (len > script_bytes.len - cursor - 2) return error.EndOfStream;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor..][0..2]);
            try out.appendSlice(allocator, script_bytes[cursor + 2 .. cursor + 2 + len]);
            cursor += 2 + len;
            continue;
        }

        if (byte == @intFromEnum(@import("../script/opcode.zig").Opcode.OP_PUSHDATA4)) {
            if (4 > script_bytes.len - cursor) return error.EndOfStream;
            const len = std.mem.readInt(u32, script_bytes[cursor..][0..4], .little);
            if (len > script_bytes.len - cursor - 4) return error.EndOfStream;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor..][0..4]);
            try out.appendSlice(allocator, script_bytes[cursor + 4 .. cursor + 4 + len]);
            cursor += 4 + len;
            continue;
        }

        if (byte != @intFromEnum(@import("../script/opcode.zig").Opcode.OP_CODESEPARATOR)) {
            try out.append(allocator, byte);
        }
    }

    return out.toOwnedSlice(allocator);
}

test "forkid sighash preimage matches the parser layout" {
    const allocator = std.testing.allocator;
    const tx = Transaction{
        .version = 2,
        .inputs = &[_]@import("input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
                    .index = 7,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 5_000,
                .locking_script = .{ .bytes = &[_]u8{ 0x51, 0x21 } },
            },
        },
        .lock_time = 123,
    };

    const subscript = Script.init(&[_]u8{ 0x76, 0xa9, 0x14, 0x88, 0xac });
    const scope = SigHashType.forkid | SigHashType.all;
    const preimage = try formatPreimage(allocator, &tx, 0, subscript, 9_999, scope);
    defer allocator.free(preimage);

    const parsed = try @import("preimage.zig").Preimage.parse(preimage);
    try std.testing.expectEqual(tx.version, parsed.version);
    try std.testing.expectEqual(@as(u32, 7), parsed.outpoint.index);
    try std.testing.expectEqual(@as(i64, 9_999), parsed.satoshis);
    try std.testing.expectEqual(tx.lock_time, parsed.lockTime());
    try std.testing.expectEqual(scope, parsed.sighash_type);
}

test "sighash helper hashes respond to scope flags" {
    const allocator = std.testing.allocator;
    const tx = Transaction{
        .version = 1,
        .inputs = &[_]@import("input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x01)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 11,
            },
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x02)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 22,
            },
        },
        .outputs = &[_]Output{
            .{ .satoshis = 1, .locking_script = .{ .bytes = &[_]u8{0x51} } },
            .{ .satoshis = 2, .locking_script = .{ .bytes = &[_]u8{0x52} } },
        },
        .lock_time = 0,
    };

    try std.testing.expect(!(try hashPrevouts(allocator, &tx, SigHashType.forkid | SigHashType.all)).eql(crypto.Hash256.zero()));
    try std.testing.expect((try hashPrevouts(allocator, &tx, SigHashType.forkid | SigHashType.all | SigHashType.anyone_can_pay)).eql(crypto.Hash256.zero()));
    try std.testing.expect((try hashSequence(allocator, &tx, SigHashType.forkid | SigHashType.none)).eql(crypto.Hash256.zero()));
    try std.testing.expect((try hashOutputs(allocator, &tx, 1, SigHashType.forkid | SigHashType.none)).eql(crypto.Hash256.zero()));
    try std.testing.expect(!(try hashOutputs(allocator, &tx, 1, SigHashType.forkid | SigHashType.single)).eql(crypto.Hash256.zero()));
}

test "forkid sighash matches the replay-protected single anyone-can-pay vector" {
    const allocator = std.testing.allocator;
    const raw_tx = try primitives.hex.decode(
        allocator,
        "0100000002e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc0010000000000ffffffff80e68831516392fcd100d186b3c2c7b95c80b53c77e77c35ba03a66b429a2a1b0000000000ffffffff0280969800000000001976a914de4b231626ef508c9a74a8517e6783c0546d6b2888ac80969800000000001976a9146648a8cd4531e1ec47f35916de8e259237294d1e88ac00000000",
    );
    defer allocator.free(raw_tx);

    const tx = try Transaction.parse(allocator, raw_tx);
    defer tx.deinit(allocator);

    const subscript_bytes = try primitives.hex.decode(
        allocator,
        "0063ab68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98ac",
    );
    defer allocator.free(subscript_bytes);
    const subscript = Script.init(subscript_bytes);

    const preimage = try formatPreimage(
        allocator,
        &tx,
        0,
        subscript,
        16_777_215,
        SigHashType.forkid | SigHashType.single | SigHashType.anyone_can_pay,
    );
    defer allocator.free(preimage);

    const expected_hash_outputs = try primitives.hex.decode(
        allocator,
        "b258eaf08c39fbe9fbac97c15c7e7adeb8df142b0df6f83e017f349c2b6fe3d2",
    );
    defer allocator.free(expected_hash_outputs);
    const expected_preimage = try primitives.hex.decode(
        allocator,
        "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e9b542c5176808107ff1df906f46bb1f2583b16112b95ee5380665ba7fcfc00100000000270063ab68210392972e2eb617b2388771abe27235fd5ac44af8e61693261550447a4c3e39da98acffffff0000000000ffffffffb258eaf08c39fbe9fbac97c15c7e7adeb8df142b0df6f83e017f349c2b6fe3d200000000c3000000",
    );
    defer allocator.free(expected_preimage);
    const expected_digest = try primitives.hex.decode(
        allocator,
        "7dc5b40f14d8e45a9f301969573beb318c4cae1feffb35577a6523564439a19b",
    );
    defer allocator.free(expected_digest);

    try std.testing.expect((try hashPrevouts(allocator, &tx, SigHashType.forkid | SigHashType.single | SigHashType.anyone_can_pay)).eql(crypto.Hash256.zero()));
    try std.testing.expect((try hashSequence(allocator, &tx, SigHashType.forkid | SigHashType.single | SigHashType.anyone_can_pay)).eql(crypto.Hash256.zero()));
    try std.testing.expectEqualSlices(u8, expected_hash_outputs, &(try hashOutputs(allocator, &tx, 0, SigHashType.forkid | SigHashType.single | SigHashType.anyone_can_pay)).bytes);
    try std.testing.expectEqualSlices(u8, expected_preimage, preimage);
    try std.testing.expectEqualSlices(u8, expected_digest, &crypto.hash.hash256(preimage).bytes);
}

test "legacy sighash preimage matches the Go SDK single-input all vector" {
    const allocator = std.testing.allocator;
    const raw_tx = try primitives.hex.decode(
        allocator,
        "010000000193a35408b6068499e0d5abd799d3e827d9bfe70c9b75ebe209c91d25072326510000000000ffffffff02404b4c00000000001976a91404ff367be719efa79d76e4416ffb072cd53b208888acde94a905000000001976a91404d03f746652cfcb6cb55119ab473a045137d26588ac00000000",
    );
    defer allocator.free(raw_tx);

    const expected_preimage = try primitives.hex.decode(
        allocator,
        "010000000193a35408b6068499e0d5abd799d3e827d9bfe70c9b75ebe209c91d2507232651000000001976a914c0a3c167a28cabb9fbb495affa0761e6e74ac60d88acffffffff02404b4c00000000001976a91404ff367be719efa79d76e4416ffb072cd53b208888acde94a905000000001976a91404d03f746652cfcb6cb55119ab473a045137d26588ac0000000001000000",
    );
    defer allocator.free(expected_preimage);

    const tx = try Transaction.parse(allocator, raw_tx);
    defer tx.deinit(allocator);

    const subscript = Script.init(try primitives.hex.decode(
        allocator,
        "76a914c0a3c167a28cabb9fbb495affa0761e6e74ac60d88ac",
    ));
    defer allocator.free(subscript.bytes);

    const preimage = try formatPreimage(allocator, &tx, 0, subscript, 100_000_000, SigHashType.all);
    defer allocator.free(preimage);

    try std.testing.expectEqualSlices(u8, expected_preimage, preimage);
}

test "legacy sighash digest matches the Go SDK two-input all vector" {
    const allocator = std.testing.allocator;
    const raw_tx = try primitives.hex.decode(
        allocator,
        "01000000027e2705da59f7112c7337d79840b56fff582b8f3a0e9df8eb19e282377bebb1bc0100000000ffffffffdebe6fe5ad8e9220a10fcf6340f7fca660d87aeedf0f74a142fba6de1f68d8490000000000ffffffff0300e1f505000000001976a9142987362cf0d21193ce7e7055824baac1ee245d0d88ac00e1f505000000001976a9143ca26faa390248b7a7ac45be53b0e4004ad7952688ac34657fe2000000001976a914eb0bd5edba389198e73f8efabddfc61666969ff788ac00000000",
    );
    defer allocator.free(raw_tx);
    const expected_digest = try primitives.hex.decode(
        allocator,
        "4c8ee5be8b0b4a822284248e3854bda603e6eca5e2db73498759cd3f7c25d329",
    );
    defer allocator.free(expected_digest);

    const tx = try Transaction.parse(allocator, raw_tx);
    defer tx.deinit(allocator);

    const subscript = Script.init(try primitives.hex.decode(
        allocator,
        "76a914eb0bd5edba389198e73f8efabddfc61666969ff788ac",
    ));
    defer allocator.free(subscript.bytes);

    const actual = try digest(allocator, &tx, 1, subscript, 2_000_000_000, SigHashType.all);
    try std.testing.expectEqualSlices(u8, expected_digest, &actual.bytes);
}

test "legacy sighash returns the consensus single out-of-range sentinel" {
    const allocator = std.testing.allocator;
    const tx = Transaction{
        .version = 1,
        .inputs = &[_]@import("input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x01)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x02)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffd,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 5_000,
                .locking_script = .{ .bytes = &[_]u8{0x51} },
            },
        },
        .lock_time = 0,
    };

    const subscript = Script.init(&[_]u8{0x51});
    const expected = legacySingleBugBytes();
    const preimage = try formatPreimage(allocator, &tx, 1, subscript, 0, SigHashType.single);
    defer allocator.free(preimage);
    const actual = try digest(allocator, &tx, 1, subscript, 0, SigHashType.single);

    try std.testing.expectEqualSlices(u8, &expected, preimage);
    try std.testing.expectEqualSlices(u8, &expected, &actual.bytes);

    // FORKID | CHRONICLE also uses the legacy preimage format, so the
    // out-of-range SINGLE sentinel must apply there too instead of indexing
    // tx.outputs out of bounds.
    const chronicle_scope = SigHashType.forkid | SigHashType.chronicle | SigHashType.single;
    const chronicle_digest = try digest(allocator, &tx, 1, subscript, 0, chronicle_scope);
    try std.testing.expectEqualSlices(u8, &expected, &chronicle_digest.bytes);
}

test "legacy sighash strips OP_CODESEPARATOR from the subscript" {
    const allocator = std.testing.allocator;
    const tx = Transaction{
        .version = 1,
        .inputs = &[_]@import("input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
                    .index = 7,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 123,
                .locking_script = .{ .bytes = &[_]u8{0x51} },
            },
        },
        .lock_time = 9,
    };

    const preimage = try formatPreimage(allocator, &tx, 0, Script.init(&[_]u8{ 0x51, 0xab, 0x52 }), 0, SigHashType.all);
    defer allocator.free(preimage);

    try std.testing.expect(std.mem.indexOf(u8, preimage, &[_]u8{ 0x02, 0x51, 0x52 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, preimage, &[_]u8{0xab}) == null);
}

test "sighash digests match an independent reference for every base type" {
    const allocator = std.testing.allocator;

    const inputs = [_]@import("input.zig").Input{
        .{
            .previous_outpoint = .{ .txid = .{ .bytes = @as([32]u8, @splat(0x11)) }, .index = 0 },
            .unlocking_script = .{ .bytes = "" },
            .sequence = 0xffff_ffff,
        },
        .{
            .previous_outpoint = .{ .txid = .{ .bytes = @as([32]u8, @splat(0x22)) }, .index = 1 },
            .unlocking_script = .{ .bytes = "" },
            .sequence = 0xffff_fffe,
        },
    };
    const outputs = [_]Output{
        .{ .satoshis = 1_000, .locking_script = .{ .bytes = &[_]u8{0x51} } },
        .{ .satoshis = 2_000, .locking_script = .{ .bytes = &[_]u8{ 0x6a, 0x01, 0xaa } } },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 42,
    };

    var subscript_bytes: [25]u8 = undefined;
    subscript_bytes[0] = 0x76;
    subscript_bytes[1] = 0xa9;
    subscript_bytes[2] = 0x14;
    for (0..20) |i| subscript_bytes[3 + i] = @intCast(i);
    subscript_bytes[23] = 0x88;
    subscript_bytes[24] = 0xac;
    const subscript = Script.init(&subscript_bytes);

    // Reference values computed independently (Python) for this fixture:
    // legacy for 0x01/02/03/81/82/83 and 0x61/62/63/e1/e2/e3 (Chronicle uses
    // the legacy preimage), BIP143 for 0x41/42/43/c1/c2/c3.
    const Case = struct { scope: u32, expected: []const u8 };
    const cases = [_]Case{
        .{ .scope = 0x01, .expected = "b24889e00df4003055cc54d58e7889050916e654a4ac7c09454ee6237711b388" },
        .{ .scope = 0x02, .expected = "67af5b617a3aa0a8a159415bc0ecb7af88e279496a77e731566515ce0b2491cb" },
        .{ .scope = 0x03, .expected = "63ba98947a7df7b64b6463a28a4644ea1b8173447b676d888a8ecd9b5bae98be" },
        .{ .scope = 0x81, .expected = "c3fdf46b62bf6d225fdecc3b06be561a2f7645830a8918186db5070541ed2889" },
        .{ .scope = 0x82, .expected = "3ddde42f2bc2b49a92bbd24ea301b5bdbddc493896fea5fa0942f6ee050507de" },
        .{ .scope = 0x83, .expected = "664342c0235fcaef823278463d0a2b2585f99d304316fa26cc3df2bc22c973b4" },
        .{ .scope = 0x41, .expected = "34243e0f587d0353596c19283bbee86e90cc6b8892dd90730532c4ba0da62ac2" },
        .{ .scope = 0x42, .expected = "b600fa61fa349cf6596c4788a2cb60d89d72eff13897d9fc07884b159189cf0b" },
        .{ .scope = 0x43, .expected = "a9c129bd94bad816a101e1457a2bba73ec650d9b26290b92beee3b3f2b123c1d" },
        .{ .scope = 0xc1, .expected = "2956dd13999f03abd53c67397ad87b6d6c2363aa5267d8e21ac7e7b10d669af3" },
        .{ .scope = 0xc2, .expected = "fb7f612eeb74ea0cfd1035cdeb6a24d4871fbb90d700cf3780721f560c2e8f1f" },
        .{ .scope = 0xc3, .expected = "85070079d2e6e68c4279fcf220328b4273e571c600154b69a59e305ea9c8129d" },
        .{ .scope = 0x61, .expected = "08f9e4b1a53eb5280650d264a64112a8af5c21a5ebc9b63a137e52035a4ffba4" },
        .{ .scope = 0x62, .expected = "c25be725a2f935c77d0e53c4def655c470d1cbbddcbc6fceeadc7a82bf4d39fb" },
        .{ .scope = 0x63, .expected = "0b17c2b5c7f1f0326d449a1e83bbab3915480860280f38b1709b5bf121cdc748" },
        .{ .scope = 0xe1, .expected = "c6997c3f9035af8c7a74657a40812551e476f66d4da2ef4fe62e95d3c0357606" },
        .{ .scope = 0xe2, .expected = "116e00636f1ea385f5564227b149647cb7d713022364026d1c01e2b9ec8e946e" },
        .{ .scope = 0xe3, .expected = "8e93a55312704edff952c1a141ef576bae5626f19bf36de44b7fa3763c809785" },
    };

    for (cases) |case| {
        const actual = try digest(allocator, &tx, 0, subscript, 12_345, case.scope);
        var hex_buf: [64]u8 = undefined;
        const actual_hex = try primitives.hex.encodeLower(&actual.bytes, &hex_buf);
        try std.testing.expectEqualStrings(case.expected, actual_hex);
    }
}
