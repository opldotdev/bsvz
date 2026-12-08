const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const Script = @import("../script/script.zig").Script;
const primitives = @import("../primitives/lib.zig");
const Transaction = @import("transaction.zig").Transaction;
const Output = @import("output.zig").Output;

pub const Error = error{
    InputIndexOutOfRange,
    OutputIndexOutOfRange,
    EndOfStream,
};

pub const SigHashType = struct {
    pub const all: u32 = 0x01;
    pub const none: u32 = 0x02;
    pub const single: u32 = 0x03;
    /// SIGHASH_CHRONICLE: signs with the original digest after Chronicle.
    pub const chronicle: u32 = 0x20;
    pub const forkid: u32 = 0x40;
    pub const anyone_can_pay: u32 = 0x80;
    pub const output_mask: u32 = 0x1f;

    pub fn baseType(scope: u32) u32 {
        return scope & output_mask;
    }

    pub fn hasForkId(scope: u32) bool {
        return (scope & forkid) != 0;
    }

    pub fn hasAnyoneCanPay(scope: u32) bool {
        return (scope & anyone_can_pay) != 0;
    }

    pub fn hasChronicle(scope: u32) bool {
        return (scope & chronicle) != 0;
    }

    /// The node's SigHashType::isDefined: the type without CHRONICLE, FORKID
    /// and ANYONECANPAY is ALL, NONE or SINGLE.
    pub fn isDefined(scope: u32) bool {
        const base = scope & ~(chronicle | forkid | anyone_can_pay);
        return base >= all and base <= single;
    }

    /// The node's SignatureHash choice: the BIP143 digest when the spend
    /// enables SIGHASH_FORKID and the type has FORKID without CHRONICLE;
    /// otherwise the original digest.
    pub fn usesBip143(scope: u32, enable_forkid: bool) bool {
        return enable_forkid and hasForkId(scope) and !hasChronicle(scope);
    }
};

pub fn formatPreimage(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
    /// The spend's SIGHASH_FORKID flag (`ExecutionFlags.enable_sighash_forkid`).
    enable_forkid: bool,
) ![]u8 {
    if (input_index >= tx.inputs.len) return error.InputIndexOutOfRange;

    if (SigHashType.usesBip143(scope, enable_forkid)) {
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

    const script_code = try allocator.alloc(u8, legacyScriptCodeCapacity(subscript.bytes));
    defer allocator.free(script_code);
    var script_code_sink: BufferSink = .{ .buffer = script_code };
    try serializeLegacyScriptCode(&script_code_sink, subscript.bytes);
    const serialized_script_code = script_code_sink.written();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var int_buf_4: [4]u8 = undefined;
    std.mem.writeInt(i32, &int_buf_4, tx.version, .little);
    try out.appendSlice(allocator, &int_buf_4);

    if (SigHashType.hasAnyoneCanPay(scope)) {
        try appendVarInt(&out, 1, allocator);
        try appendLegacyInput(&out, allocator, tx.inputs[input_index], serialized_script_code, tx.inputs[input_index].sequence);
    } else {
        try appendVarInt(&out, tx.inputs.len, allocator);
        for (tx.inputs, 0..) |input, index| {
            const input_script = if (index == input_index) serialized_script_code else &[_]u8{0};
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

pub fn digest(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    input_index: usize,
    subscript: Script,
    satoshis: primitives.money.Satoshis,
    scope: u32,
    /// The spend's SIGHASH_FORKID flag (`ExecutionFlags.enable_sighash_forkid`).
    enable_forkid: bool,
) !crypto.Hash256 {
    _ = allocator;
    const bip143 = SigHashType.usesBip143(scope, enable_forkid);
    if (!bip143 and SigHashType.baseType(scope) == SigHashType.single and input_index >= tx.outputs.len) {
        return .{ .bytes = legacySingleBugBytes() };
    }

    if (input_index >= tx.inputs.len) return error.InputIndexOutOfRange;

    if (bip143) {
        return digestForkId(tx, input_index, subscript, satoshis, scope);
    }

    return digestLegacy(tx, input_index, subscript, scope);
}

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
    var state = std.crypto.hash.sha2.Sha256.init(.{});
    var int_buf_4: [4]u8 = undefined;
    var varint_buf: [9]u8 = undefined;

    std.mem.writeInt(i32, &int_buf_4, tx.version, .little);
    state.update(&int_buf_4);

    if (SigHashType.hasAnyoneCanPay(scope)) {
        const input = tx.inputs[input_index];
        const input_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, 1);
        state.update(varint_buf[0..input_count_len]);
        try updateLegacyInput(&state, input, subscript.bytes, true, input.sequence);
    } else {
        const input_count_len = try primitives.varint.VarInt.encodeInto(&varint_buf, tx.inputs.len);
        state.update(varint_buf[0..input_count_len]);
        for (tx.inputs, 0..) |input, index| {
            const sequence = if (index == input_index or (base_type != SigHashType.none and base_type != SigHashType.single))
                input.sequence
            else
                0;
            try updateLegacyInput(&state, input, if (index == input_index) subscript.bytes else "", index == input_index, sequence);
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
    signing: bool,
    sequence: u32,
) !void {
    var int_buf_4: [4]u8 = undefined;

    state.update(&input.previous_outpoint.txid.bytes);
    std.mem.writeInt(u32, &int_buf_4, input.previous_outpoint.index, .little);
    state.update(&int_buf_4);
    if (signing) {
        try serializeLegacyScriptCode(state, script_bytes);
    } else {
        state.update(&[_]u8{0});
    }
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

fn appendVarInt(list: *std.ArrayList(u8), value: usize, allocator: std.mem.Allocator) !void {
    var buf: [9]u8 = undefined;
    const len = try primitives.varint.VarInt.encodeInto(&buf, value);
    try list.appendSlice(allocator, buf[0..len]);
}

/// `serialized_script` is the script field as written: its length prefix and its bytes.
fn appendLegacyInput(list: *std.ArrayList(u8), allocator: std.mem.Allocator, input: @import("input.zig").Input, serialized_script: []const u8, sequence: u32) !void {
    try list.appendSlice(allocator, &input.previous_outpoint.txid.bytes);

    var int_buf_4: [4]u8 = undefined;
    std.mem.writeInt(u32, &int_buf_4, input.previous_outpoint.index, .little);
    try list.appendSlice(allocator, &int_buf_4);

    try list.appendSlice(allocator, serialized_script);

    std.mem.writeInt(u32, &int_buf_4, sequence, .little);
    try list.appendSlice(allocator, &int_buf_4);
}

fn appendLegacyOutput(list: *std.ArrayList(u8), allocator: std.mem.Allocator, output: Output) !void {
    var int_buf_8: [8]u8 = undefined;
    std.mem.writeInt(i64, &int_buf_8, output.satoshis, .little);
    try list.appendSlice(allocator, &int_buf_8);
    try appendVarInt(list, output.locking_script.bytes.len, allocator);
    try list.appendSlice(allocator, output.locking_script.bytes);
}

fn appendLegacySinglePlaceholderOutput(list: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
    const satoshis = @as([8]u8, @splat(0xff));
    try list.appendSlice(allocator, &satoshis);
    try list.append(allocator, 0x00);
}

const op_pushdata1: u8 = 0x4c;
const op_pushdata2: u8 = 0x4d;
const op_pushdata4: u8 = 0x4e;
const op_codeseparator: u8 = 0xab;

const LegacyOp = struct {
    op: u8,
    /// The position after the instruction, or where the node's iterator stops
    /// when it cannot read it.
    next: usize,
    ok: bool,
};

/// The node's CScript::GetOp2 (script.h:163-198). On failure the position is
/// unchanged at the end of the script, otherwise just past the opcode and the
/// length bytes it could read.
fn legacyGetOp(script: []const u8, start: usize) LegacyOp {
    if (start >= script.len) return .{ .op = 0, .next = start, .ok = false };
    var pc = start;
    const op = script[pc];
    pc += 1;
    if (op > op_pushdata4) return .{ .op = op, .next = pc, .ok = true };

    var size: usize = op;
    const size_len: usize = switch (op) {
        op_pushdata1 => 1,
        op_pushdata2 => 2,
        op_pushdata4 => 4,
        else => 0,
    };
    if (size_len > 0) {
        if (script.len - pc < size_len) return .{ .op = op, .next = pc, .ok = false };
        size = switch (size_len) {
            1 => script[pc],
            2 => std.mem.readInt(u16, script[pc..][0..2], .little),
            else => std.mem.readInt(u32, script[pc..][0..4], .little),
        };
        pc += size_len;
    }
    if (script.len - pc < size) return .{ .op = op, .next = pc, .ok = false };
    return .{ .op = op, .next = pc + size, .ok = true };
}

fn legacyScriptCodeCapacity(script: []const u8) usize {
    return 9 + script.len;
}

/// The node's CTransactionSignatureSerializer::SerializeScriptCode
/// (script_interpreter.cpp:1862-1892): the OP_CODESEPARATORs read while
/// decoding are left out and the length prefix is the script's length minus
/// their number. Decoding stops at an instruction it cannot read; the bytes
/// read up to there are written while the prefix still counts the whole
/// script. A malformed script code is never an error.
fn serializeLegacyScriptCode(sink: anytype, script: []const u8) !void {
    var separators: usize = 0;
    var pc: usize = 0;
    while (true) {
        const step = legacyGetOp(script, pc);
        if (!step.ok) break;
        if (step.op == op_codeseparator) separators += 1;
        pc = step.next;
    }
    var varint_buf: [9]u8 = undefined;
    const varint_len = try primitives.varint.VarInt.encodeInto(&varint_buf, script.len - separators);
    sink.update(varint_buf[0..varint_len]);

    var begin: usize = 0;
    pc = 0;
    while (true) {
        const step = legacyGetOp(script, pc);
        pc = step.next;
        if (!step.ok) break;
        if (step.op == op_codeseparator) {
            sink.update(script[begin .. pc - 1]);
            begin = pc;
        }
    }
    if (begin != script.len) sink.update(script[begin..pc]);
}

const BufferSink = struct {
    buffer: []u8,
    len: usize = 0,

    fn update(self: *BufferSink, bytes: []const u8) void {
        @memcpy(self.buffer[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    fn written(self: *const BufferSink) []const u8 {
        return self.buffer[0..self.len];
    }
};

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
    const preimage = try formatPreimage(allocator, &tx, 0, subscript, 9_999, scope, true);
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
        true,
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

    const preimage = try formatPreimage(allocator, &tx, 0, subscript, 100_000_000, SigHashType.all, true);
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

    const actual = try digest(allocator, &tx, 1, subscript, 2_000_000_000, SigHashType.all, true);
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
    const preimage = try formatPreimage(allocator, &tx, 1, subscript, 0, SigHashType.single, true);
    defer allocator.free(preimage);
    const actual = try digest(allocator, &tx, 1, subscript, 0, SigHashType.single, true);

    try std.testing.expectEqualSlices(u8, &expected, preimage);
    try std.testing.expectEqualSlices(u8, &expected, &actual.bytes);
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

    const preimage = try formatPreimage(allocator, &tx, 0, Script.init(&[_]u8{ 0x51, 0xab, 0x52 }), 0, SigHashType.all, true);
    defer allocator.free(preimage);

    try std.testing.expect(std.mem.indexOf(u8, preimage, &[_]u8{ 0x02, 0x51, 0x52 }) != null);
    try std.testing.expect(std.mem.indexOf(u8, preimage, &[_]u8{0xab}) == null);
}

fn sighashTestTx() Transaction {
    return .{
        .version = 1,
        .inputs = &[_]@import("input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x31)) },
                    .index = 2,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_ffff,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 777,
                .locking_script = .{ .bytes = &[_]u8{0x51} },
            },
        },
        .lock_time = 0,
    };
}

test "legacy preimage writes a malformed script code as the node serialises it" {
    // go-sdk TestTx_CalcInputPreimageLegacyFull_NodeSerializeScriptCode: the length prefix
    // counts the whole script minus the OP_CODESEPARATORs read; the bytes stop where
    // CScript::GetOp gives up.
    const allocator = std.testing.allocator;
    const tx = sighashTestTx();
    const rows = [_]struct { subscript: []const u8, want: []const u8 }{
        .{ .subscript = "51ab52ab", .want = "025152" },
        .{ .subscript = "", .want = "00" },
        .{ .subscript = "ac6a4c", .want = "03ac6a4c" },
        .{ .subscript = "ac6a4c0501", .want = "05ac6a4c05" },
        .{ .subscript = "abac6a4dff", .want = "04ac6a4d" },
        .{ .subscript = "ac4d0300aa", .want = "05ac4d0300" },
        .{ .subscript = "acab4e010203", .want = "05ac4e" },
        .{ .subscript = "4e05000000abab", .want = "074e05000000" },
        .{ .subscript = "05aabb", .want = "0305" },
        .{ .subscript = "6aab4c", .want = "026a4c" },
    };
    for (rows) |row| {
        const subscript = try primitives.hex.decode(allocator, row.subscript);
        defer allocator.free(subscript);
        const want = try primitives.hex.decode(allocator, row.want);
        defer allocator.free(want);

        const preimage = try formatPreimage(allocator, &tx, 0, Script.init(subscript), 777, SigHashType.all, true);
        defer allocator.free(preimage);
        // version(4) + input count(1) + txid(32) + index(4)
        try std.testing.expectEqualSlices(u8, want, preimage[41 .. 41 + want.len]);
        try std.testing.expectEqualSlices(u8, &[_]u8{ 0xff, 0xff, 0xff, 0xff }, preimage[41 + want.len .. 41 + want.len + 4]);

        const expected = crypto.hash.hash256(preimage);
        const actual = try digest(allocator, &tx, 0, Script.init(subscript), 777, SigHashType.all, true);
        try std.testing.expectEqualSlices(u8, &expected.bytes, &actual.bytes);
    }
}

test "the digest is BIP143 only with the spend's FORKID flag, the FORKID bit and no CHRONICLE bit" {
    const allocator = std.testing.allocator;
    const tx = sighashTestTx();
    const subscript = Script.init(&[_]u8{ 0x51, 0xab, 0x52 });
    const all_forkid = SigHashType.all | SigHashType.forkid;

    const bip143 = try digest(allocator, &tx, 0, subscript, 777, all_forkid, true);
    const bip143_preimage = try formatPreimage(allocator, &tx, 0, subscript, 777, all_forkid, true);
    defer allocator.free(bip143_preimage);
    try std.testing.expectEqualSlices(u8, &crypto.hash.hash256(bip143_preimage).bytes, &bip143.bytes);

    const cases = [_]struct { scope: u32, enable_forkid: bool }{
        .{ .scope = all_forkid, .enable_forkid = false },
        .{ .scope = all_forkid | SigHashType.chronicle, .enable_forkid = true },
        .{ .scope = SigHashType.all | SigHashType.chronicle, .enable_forkid = true },
        .{ .scope = SigHashType.all, .enable_forkid = true },
    };
    for (cases) |case| {
        const original = try digest(allocator, &tx, 0, subscript, 777, case.scope, case.enable_forkid);
        const preimage = try formatPreimage(allocator, &tx, 0, subscript, 777, case.scope, case.enable_forkid);
        defer allocator.free(preimage);
        // The original layout: the script code field right after the outpoint.
        try std.testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0x51, 0x52 }, preimage[41..44]);
        try std.testing.expectEqualSlices(u8, &crypto.hash.hash256(preimage).bytes, &original.bytes);
        try std.testing.expect(!std.mem.eql(u8, &bip143.bytes, &original.bytes));
    }
}

test "SigHashType.isDefined masks CHRONICLE, FORKID and ANYONECANPAY" {
    try std.testing.expect(SigHashType.isDefined(0x21));
    try std.testing.expect(SigHashType.isDefined(0xe3));
    try std.testing.expect(!SigHashType.isDefined(0x20));
    try std.testing.expect(!SigHashType.isDefined(0x04));
    try std.testing.expect(!SigHashType.isDefined(0x00));
}
