const std = @import("std");
const context = @import("context.zig");
const crypto = @import("../crypto/lib.zig");
const errors = @import("errors.zig");
const hash = @import("../crypto/hash.zig");
const limits = @import("limits.zig");
const num = @import("num.zig");
const opcode = @import("opcode.zig");
const parser = @import("parser.zig");
const chunk = @import("chunk.zig");
const Script = @import("script.zig").Script;
const sighash = @import("../transaction/sighash.zig");
const Input = @import("../transaction/input.zig").Input;
const Output = @import("../transaction/output.zig").Output;
const Transaction = @import("../transaction/transaction.zig").Transaction;

pub const Error = errors.ScriptError || sighash.Error || num.Error || error{
    OutOfMemory,
};

const ActiveScript = enum {
    unlocking,
    locking,
};

const secp256k1_half_order_be = [_]u8{
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
    0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
};

const lock_time_threshold: i64 = 500_000_000;
const max_tx_in_sequence_num: u32 = 0xffff_ffff;
const sequence_locktime_disabled: u32 = 1 << 31;
const sequence_locktime_is_seconds: u32 = 1 << 22;
const sequence_locktime_mask: u32 = 0x0000_ffff;

pub const ExecutionContext = context.ExecutionContext;
pub const ExecutionFlags = context.ExecutionFlags;
pub const ActivationHeights = context.ActivationHeights;
pub const ExecutionState = context.ExecutionState;
pub const ExecutionResult = context.ExecutionResult;
pub const ExecutionTrace = context.ExecutionTrace;
pub const ScriptPhase = context.ScriptPhase;

pub fn isTruthy(item: []const u8) bool {
    if (item.len == 0) return false;

    for (item, 0..) |byte, index| {
        if (byte != 0) {
            return !(index == item.len - 1 and byte == 0x80);
        }
    }

    return false;
}

pub fn parseScript(allocator: std.mem.Allocator, bytes: []const u8) Error![]chunk.ScriptChunk {
    return parser.parseAlloc(allocator, Script.init(bytes));
}

pub fn serializeScript(allocator: std.mem.Allocator, chunks: []const chunk.ScriptChunk) Error![]u8 {
    return parser.serializeAlloc(allocator, chunks);
}

pub fn isPushOnly(script: Script) Error!bool {
    return parser.isPushOnly(script);
}

pub fn isPayToScriptHash(script: Script) bool {
    return script.bytes.len == 23 and
        script.bytes[0] == @intFromEnum(opcode.Opcode.OP_HASH160) and
        script.bytes[1] == 0x14 and
        script.bytes[22] == @intFromEnum(opcode.Opcode.OP_EQUAL);
}

pub fn executeScript(ctx: ExecutionContext, script: Script) Error!ExecutionResult {
    var state: ExecutionState = .{};
    errdefer state.deinit(ctx.allocator);

    try executeIntoState(ctx, &state, .locking, script, null);
    if (state.condition_stack.items.len != 0) return error.UnbalancedConditionals;
    const success = state.stack.items.len != 0 and isTruthy(state.stack.items[state.stack.items.len - 1]);

    return .{
        .success = success,
        .state = state,
    };
}

pub fn executeUnlockingScript(ctx: ExecutionContext, state: *ExecutionState, script: Script) Error!void {
    try executeIntoState(ctx, state, .unlocking, script, null);
}

pub fn executeLockingScript(ctx: ExecutionContext, state: *ExecutionState, script: Script) Error!void {
    try executeIntoState(ctx, state, .locking, script, null);
}

pub fn executeUnlockingScriptTraced(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    trace: *ExecutionTrace,
) Error!void {
    try executeIntoState(ctx, state, .unlocking, script, trace);
}

pub fn executeLockingScriptTraced(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    trace: *ExecutionTrace,
) Error!void {
    try executeIntoState(ctx, state, .locking, script, trace);
}

/// The node's VerifyScript for one input; see thread.zig.
pub fn verifyScripts(ctx: ExecutionContext, unlocking_script: Script, locking_script: Script) Error!bool {
    return @import("thread.zig").verifyScripts(ctx, unlocking_script, locking_script);
}

/// The transaction version the node's checker reports: 0 without a transaction.
pub fn txVersion(ctx: ExecutionContext) i32 {
    const tx = ctx.tx orelse return 0;
    return tx.version;
}

/// The node's EnforceNonMalleability for this spend.
fn enforceNonMalleability(ctx: ExecutionContext) bool {
    return ctx.flags.enforceNonMalleability(txVersion(ctx));
}

/// MINIMALDATA as the node applies it (requireMinimal).
fn requireMinimal(ctx: ExecutionContext) bool {
    return ctx.flags.minimal_data and enforceNonMalleability(ctx);
}

fn executeIntoState(
    ctx: ExecutionContext,
    state: *ExecutionState,
    active_script: ActiveScript,
    script: Script,
    trace: ?*ExecutionTrace,
) Error!void {
    // go-sdk thread.go apply(): "UTXOAfterChronicle requires UTXOAfterGenesis".
    if (ctx.flags.utxo_after_chronicle and !ctx.flags.utxo_after_genesis) return error.InvalidFlags;
    try checkScriptSize(ctx, script);
    const after_chronicle = ctx.flags.afterChronicle();

    var cursor: usize = 0;
    var early_return_after_genesis = false;
    state.last_code_separator = 0;
    // The node counts operations per script (nOpCount in EvalScript).
    state.ops_executed = 0;

    while (cursor < script.bytes.len) {
        const opcode_offset = cursor;
        const byte = script.bytes[cursor];
        if (trace) |execution_trace| {
            try execution_trace.appendSnapshot(
                ctx.allocator,
                switch (active_script) {
                    .unlocking => .unlocking,
                    .locking => .locking,
                },
                opcode_offset,
                byte,
                shouldExecute(state),
                early_return_after_genesis,
                state,
            );
        }
        cursor += 1;

        if (byte >= 0x01 and byte <= 0x4b) {
            try handlePushData(ctx, state, script, &cursor, byte, byte);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_0)) {
            if (!early_return_after_genesis and shouldExecute(state)) try pushBool(ctx, state, false);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA1)) {
            const len = try readPushLength(u8, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA2)) {
            const len = try readPushLength(u16, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA4)) {
            const len = try readPushLength(u32, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte);
            continue;
        }

        const op = opcode.Opcode.fromByte(byte);
        if (op.smallIntegerValue()) |small_int| {
            if (!early_return_after_genesis and shouldExecute(state)) try pushNum(ctx, state, small_int);
            continue;
        }
        // The node counts every opcode above OP_16 it reads, executed or not
        // (OP_RESERVED is below OP_16 and is not counted).
        if (byte > @intFromEnum(opcode.Opcode.OP_16)) try countOp(ctx, state);

        switch (op) {
            .OP_IF, .OP_NOTIF => {
                if (shouldExecute(state)) {
                    if (state.stack.items.len == 0) return error.UnbalancedConditionals;
                    const cond_bytes = try popOwned(state);
                    defer ctx.allocator.free(cond_bytes);
                    if (ctx.flags.minimal_if and enforceNonMalleability(ctx)) {
                        if (cond_bytes.len > 1) return error.MinimalIf;
                        if (cond_bytes.len == 1 and cond_bytes[0] != 0x01) return error.MinimalIf;
                    }
                    const cond = isTruthy(cond_bytes);
                    try state.condition_stack.append(ctx.allocator, if (op == .OP_IF) cond else !cond);
                } else {
                    try state.condition_stack.append(ctx.allocator, false);
                }
                try state.else_seen_stack.append(ctx.allocator, false);
                continue;
            },
            .OP_ELSE => {
                if (state.condition_stack.items.len == 0) return error.UnbalancedConditionals;
                const last_index = state.condition_stack.items.len - 1;
                if (state.else_seen_stack.items[last_index] and ctx.flags.utxo_after_genesis) {
                    return error.UnbalancedConditionals;
                }
                const parent_exec = if (last_index == 0) true else allTrue(state.condition_stack.items[0..last_index]);
                state.condition_stack.items[last_index] = parent_exec and !state.condition_stack.items[last_index];
                state.else_seen_stack.items[last_index] = true;
                continue;
            },
            .OP_ENDIF => {
                if (state.condition_stack.items.len == 0) return error.UnbalancedConditionals;
                _ = state.condition_stack.pop();
                _ = state.else_seen_stack.pop();
                continue;
            },
            // Chronicle: OP_VERIF / OP_VERNOTIF are OP_IF / OP_NOTIF on "the
            // top item is the 4-byte little-endian tx version". Before
            // Chronicle they fall through to the always-illegal handling below.
            // Source: go-sdk operations.go opcodeVerConditional /
            // resolveVerCondition / txVersionMatchesBytes.
            .OP_VERIF, .OP_VERNOTIF => if (after_chronicle) {
                if (!early_return_after_genesis and shouldExecute(state)) {
                    if (state.stack.items.len == 0) return error.UnbalancedConditionals;
                    const item = try popOwned(state);
                    defer ctx.allocator.free(item);
                    const matches = txVersionMatches(ctx, item);
                    try state.condition_stack.append(ctx.allocator, if (op == .OP_VERIF) matches else !matches);
                } else {
                    try state.condition_stack.append(ctx.allocator, false);
                }
                try state.else_seen_stack.append(ctx.allocator, false);
                continue;
            },
            else => {},
        }

        if (!shouldExecute(state)) {
            if (!ctx.flags.utxo_after_genesis and (op == .OP_VERIF or op == .OP_VERNOTIF)) {
                return error.UnknownOpcode;
            }
            // Pre-Genesis, raw 0x8d/0x8e bytes (2MUL/2DIV) stay invalid even in
            // untaken branches. Keep this phase-agnostic rather than treating it
            // as an unlocking-script quirk.
            if (!ctx.flags.utxo_after_genesis and (byte == 0x8d or byte == 0x8e)) {
                return error.UnknownOpcode;
            }
            continue;
        }
        if (early_return_after_genesis and op != .OP_RETURN) continue;

        switch (op) {
            .OP_0, .OP_PUSHDATA1, .OP_PUSHDATA2, .OP_PUSHDATA4, .OP_1NEGATE, .OP_1, .OP_2, .OP_3, .OP_4, .OP_5, .OP_6, .OP_7, .OP_8, .OP_9, .OP_10, .OP_11, .OP_12, .OP_13, .OP_14, .OP_15, .OP_16, .OP_IF, .OP_NOTIF, .OP_ELSE, .OP_ENDIF => unreachable,
            .OP_NOP => {},
            .OP_SUBSTR,
            .OP_LEFT,
            .OP_RIGHT,
            .OP_LSHIFTNUM,
            .OP_RSHIFTNUM,
            => {
                if (after_chronicle) {
                    try executeChronicleNopReplacement(ctx, state, op);
                } else if (ctx.flags.discourage_upgradable_nops) {
                    return error.DiscourageUpgradableNops;
                }
            },
            .OP_NOP1,
            .OP_NOP9,
            .OP_NOP10,
            => {
                if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
            },
            .OP_CHECKLOCKTIMEVERIFY => {
                if (!ctx.flags.verify_check_locktime or ctx.flags.utxo_after_genesis) {
                    if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                } else {
                    try executeCheckLockTimeVerify(ctx, state);
                }
            },
            .OP_CHECKSEQUENCEVERIFY => {
                if (!ctx.flags.verify_check_sequence or ctx.flags.utxo_after_genesis) {
                    if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                } else {
                    try executeCheckSequenceVerify(ctx, state);
                }
            },
            // Chronicle: OP_VER pushes the tx version as 4 bytes little-endian.
            // Source: go-sdk operations.go opcodeVer (reserved pre-Chronicle,
            // and an error without a transaction).
            .OP_VER => {
                if (!after_chronicle) return error.UnknownOpcode;
                const tx = ctx.tx orelse return error.MissingChecksigContext;
                var version_bytes: [4]u8 = undefined;
                std.mem.writeInt(i32, &version_bytes, tx.version, .little);
                try pushCopy(ctx, state, &version_bytes);
            },
            // Reached for OP_VERIF / OP_VERNOTIF only before Chronicle.
            .OP_RESERVED,
            .OP_VERIF,
            .OP_VERNOTIF,
            .OP_RESERVED1,
            .OP_RESERVED2,
            => return error.UnknownOpcode,
            .OP_VERIFY => {
                const value = try popOwned(state);
                defer ctx.allocator.free(value);
                if (!isTruthy(value)) return error.VerifyFailed;
            },
            .OP_RETURN => {
                if (!shouldExecute(state)) continue;
                if (!ctx.flags.utxo_after_genesis) return error.ReturnEncountered;
                if (state.condition_stack.items.len == 0) return;
                early_return_after_genesis = true;
                continue;
            },
            .OP_CODESEPARATOR => {
                state.last_code_separator = cursor;
            },
            .OP_TOALTSTACK => {
                const item = try popOwned(state);
                try state.alt_stack.append(ctx.allocator, item);
                try checkStackSize(ctx, state);
            },
            .OP_FROMALTSTACK => {
                if (state.alt_stack.items.len == 0) return error.AltStackUnderflow;
                const item = state.alt_stack.pop() orelse unreachable;
                try state.stack.append(ctx.allocator, item);
                try checkStackSize(ctx, state);
            },
            .OP_2DROP => {
                const a = try popOwned(state);
                defer ctx.allocator.free(a);
                const b = try popOwned(state);
                defer ctx.allocator.free(b);
            },
            .OP_2DUP => {
                const a = try peek(state, 1);
                const b = try peek(state, 0);
                try pushCopy(ctx, state, a);
                try pushCopy(ctx, state, b);
            },
            .OP_3DUP => {
                const a = try peek(state, 2);
                const b = try peek(state, 1);
                const c = try peek(state, 0);
                try pushCopy(ctx, state, a);
                try pushCopy(ctx, state, b);
                try pushCopy(ctx, state, c);
            },
            .OP_2OVER => {
                const a = try peek(state, 3);
                const b = try peek(state, 2);
                try pushCopy(ctx, state, a);
                try pushCopy(ctx, state, b);
            },
            .OP_2ROT => {
                if (state.stack.items.len < 6) return error.StackUnderflow;
                const index = state.stack.items.len - 6;
                const a = state.stack.orderedRemove(index);
                const b = state.stack.orderedRemove(index);
                try state.stack.append(ctx.allocator, a);
                try state.stack.append(ctx.allocator, b);
                try checkStackSize(ctx, state);
            },
            .OP_2SWAP => {
                if (state.stack.items.len < 4) return error.StackUnderflow;
                const len = state.stack.items.len;
                const a = state.stack.items[len - 4];
                const b = state.stack.items[len - 3];
                const c = state.stack.items[len - 2];
                const d = state.stack.items[len - 1];
                state.stack.items[len - 4] = c;
                state.stack.items[len - 3] = d;
                state.stack.items[len - 2] = a;
                state.stack.items[len - 1] = b;
            },
            .OP_IFDUP => {
                const top = try peek(state, 0);
                if (isTruthy(top)) try pushCopy(ctx, state, top);
            },
            .OP_DEPTH => {
                try pushNum(ctx, state, @intCast(state.stack.items.len));
            },
            .OP_DROP => {
                const value = try popOwned(state);
                defer ctx.allocator.free(value);
            },
            .OP_DUP => {
                try pushCopy(ctx, state, try peek(state, 0));
            },
            .OP_NIP => {
                if (state.stack.items.len < 2) return error.StackUnderflow;
                const value = state.stack.orderedRemove(state.stack.items.len - 2);
                ctx.allocator.free(value);
            },
            .OP_OVER => {
                try pushCopy(ctx, state, try peek(state, 1));
            },
            .OP_PICK => {
                const n = try popIndex(ctx, state);
                try pushCopy(ctx, state, try peek(state, n));
            },
            .OP_ROLL => {
                const n = try popIndex(ctx, state);
                if (n >= state.stack.items.len) return error.StackUnderflow;
                const index = state.stack.items.len - 1 - n;
                const item = state.stack.orderedRemove(index);
                try state.stack.append(ctx.allocator, item);
            },
            .OP_ROT => {
                if (state.stack.items.len < 3) return error.StackUnderflow;
                const index = state.stack.items.len - 3;
                const item = state.stack.orderedRemove(index);
                try state.stack.append(ctx.allocator, item);
            },
            .OP_SWAP => {
                if (state.stack.items.len < 2) return error.StackUnderflow;
                const len = state.stack.items.len;
                std.mem.swap([]u8, &state.stack.items[len - 1], &state.stack.items[len - 2]);
            },
            .OP_TUCK => {
                if (state.stack.items.len < 2) return error.StackUnderflow;
                try ensureCanGrow(ctx, state, 1);
                const copy = try ctx.allocator.dupe(u8, state.stack.items[state.stack.items.len - 1]);
                errdefer ctx.allocator.free(copy);
                try state.stack.insert(ctx.allocator, state.stack.items.len - 2, copy);
                if (state.stack.items.len + state.alt_stack.items.len > state.max_stack_depth) {
                    state.max_stack_depth = state.stack.items.len + state.alt_stack.items.len;
                }
            },
            .OP_CAT => {
                const right = try popOwned(state);
                defer ctx.allocator.free(right);
                const left = try popOwned(state);
                defer ctx.allocator.free(left);
                var out = try ctx.allocator.alloc(u8, left.len + right.len);
                @memcpy(out[0..left.len], left);
                @memcpy(out[left.len..], right);
                try pushOwned(ctx, state, out);
            },
            .OP_SPLIT => {
                const position = try popIndex(ctx, state);
                const data = try popOwned(state);
                defer ctx.allocator.free(data);
                if (position > data.len) return error.InvalidSplitPosition;
                try pushCopy(ctx, state, data[0..position]);
                try pushCopy(ctx, state, data[position..]);
            },
            .OP_NUM2BIN => {
                if (state.stack.items.len < 2) return error.StackUnderflow;
                // PUSH_SIZE for a size below 0 or above INT32_MAX, and above the
                // element limit before Genesis, before anything is allocated.
                const size = try popElementSize(ctx, state);
                if (size > std.math.maxInt(i32)) return error.NumberTooBig;
                if (size > ctx.flags.maxElementSize()) return error.NumberTooBig;
                const value_bytes = try popOwned(state);
                defer ctx.allocator.free(value_bytes);
                // Go/BSV NUM2BIN decodes the source value using its current byte length
                // rather than the general numeric-op width cap.
                var value = try num.ScriptNum.decodeOwned(ctx.allocator, value_bytes);
                defer value.deinit();
                const encoded = try value.num2binOwned(ctx.allocator, size);
                try pushOwned(ctx, state, encoded);
            },
            .OP_BIN2NUM => {
                const value_bytes = try popOwned(state);
                defer ctx.allocator.free(value_bytes);
                var value = try num.ScriptNum.bin2num(ctx.allocator, value_bytes);
                defer value.deinit();
                const minimal = try value.encodeOwned(ctx.allocator);
                defer ctx.allocator.free(minimal);
                if (minimal.len > ctx.flags.maxScriptNumberLength()) return error.NumberTooBig;
                try pushCopy(ctx, state, minimal);
            },
            .OP_SIZE => {
                try pushNum(ctx, state, @intCast((try peek(state, 0)).len));
            },
            .OP_INVERT => {
                const data = try popOwned(state);
                defer ctx.allocator.free(data);
                var out = try ctx.allocator.alloc(u8, data.len);
                for (data, 0..) |byte_value, index| out[index] = ~byte_value;
                try pushOwned(ctx, state, out);
            },
            .OP_AND, .OP_OR, .OP_XOR => {
                const right = try popOwned(state);
                defer ctx.allocator.free(right);
                const left = try popOwned(state);
                defer ctx.allocator.free(left);
                if (left.len != right.len) return error.InvalidOperandSize;
                var out = try ctx.allocator.alloc(u8, left.len);
                for (left, right, 0..) |left_byte, right_byte, index| {
                    out[index] = switch (op) {
                        .OP_AND => left_byte & right_byte,
                        .OP_OR => left_byte | right_byte,
                        .OP_XOR => left_byte ^ right_byte,
                        else => unreachable,
                    };
                }
                try pushOwned(ctx, state, out);
            },
            .OP_EQUAL => {
                const right = try popOwned(state);
                defer ctx.allocator.free(right);
                const left = try popOwned(state);
                defer ctx.allocator.free(left);
                try pushBool(ctx, state, std.mem.eql(u8, left, right));
            },
            .OP_EQUALVERIFY => {
                const right = try popOwned(state);
                defer ctx.allocator.free(right);
                const left = try popOwned(state);
                defer ctx.allocator.free(left);
                if (!std.mem.eql(u8, left, right)) return error.VerifyFailed;
            },
            .OP_1ADD, .OP_1SUB, .OP_NEGATE, .OP_ABS, .OP_NOT, .OP_0NOTEQUAL => {
                var value = try popNum(ctx, state);
                defer value.deinit();
                if (op == .OP_NOT or op == .OP_0NOTEQUAL) {
                    try pushBool(ctx, state, if (op == .OP_NOT) value.isZero() else !value.isZero());
                } else {
                    var out = switch (op) {
                        .OP_1ADD => try value.add(&num.ScriptNum.fromInt(1), ctx.allocator),
                        .OP_1SUB => try value.sub(&num.ScriptNum.fromInt(1), ctx.allocator),
                        .OP_NEGATE => try value.negate(ctx.allocator),
                        .OP_ABS => try value.abs(ctx.allocator),
                        else => unreachable,
                    };
                    defer out.deinit();
                    try checkResultLength(ctx, &out);
                    try pushScriptNum(ctx, state, &out);
                }
            },
            // Disabled before Chronicle (UnknownOpcode, as for any other
            // disabled opcode); re-enabled by it. OP_2MUL multiplies by 2 and
            // OP_2DIV divides by 2 truncating toward zero, both exact over
            // bignums. Source: go-sdk thread.go executeOpcode (IsDisabled
            // skipped when afterChronicle) and operations.go opcode2Mul /
            // opcode2Div (ScriptNumber.Mul / .Div, the latter big.Int.Quo).
            .OP_2MUL, .OP_2DIV => {
                if (!after_chronicle) return error.UnknownOpcode;
                var value = try popNum(ctx, state);
                defer value.deinit();
                const two = num.ScriptNum.fromInt(2);
                var out = if (op == .OP_2MUL)
                    try value.mul(&two, ctx.allocator)
                else
                    try value.divTrunc(&two, ctx.allocator);
                defer out.deinit();
                try checkResultLength(ctx, &out);
                try pushScriptNum(ctx, state, &out);
            },
            .OP_ADD, .OP_SUB, .OP_MUL, .OP_DIV, .OP_MOD => {
                var operands = try popNums(ctx, state, 2);
                defer for (&operands) |*operand| operand.deinit();
                const left = &operands[0];
                const right = &operands[1];
                if (right.isZero() and (op == .OP_DIV or op == .OP_MOD)) return error.DivisionByZero;
                // The node's OP_MUL fails in OpenSSL's BN_mul before any size check
                // for some operands above 8 MiB (SCRIPT_ERR_BIG_INT).
                if (op == .OP_MUL and ctx.flags.utxo_after_genesis and num.ScriptNum.bnMulFails(left, right)) {
                    return error.NumberTooBig;
                }
                var out = switch (op) {
                    .OP_ADD => try left.add(right, ctx.allocator),
                    .OP_SUB => try left.sub(right, ctx.allocator),
                    .OP_MUL => try left.mul(right, ctx.allocator),
                    .OP_DIV => try left.divTrunc(right, ctx.allocator),
                    .OP_MOD => try left.mod(right, ctx.allocator),
                    else => unreachable,
                };
                defer out.deinit();
                try checkResultLength(ctx, &out);
                try pushScriptNum(ctx, state, &out);
            },
            .OP_LSHIFT, .OP_RSHIFT => {
                if (state.stack.items.len < 2) return error.StackUnderflow;
                var count = try popNum(ctx, state);
                defer count.deinit();
                if (count.isNegative()) return error.NegativeShift;
                const data = try popOwned(state);
                defer ctx.allocator.free(data);
                // A count of at least the data's bit length fills it with zeros,
                // whatever the count's width.
                const bits = data.len * 8;
                const shift: usize = switch (count) {
                    .small => |small| @min(@as(usize, @intCast(small)), bits),
                    .big => |big_value| big_value.toInt(usize) catch bits,
                };
                const out = try shiftBytes(ctx.allocator, data, @min(shift, bits), op == .OP_LSHIFT);
                try pushOwned(ctx, state, out);
            },
            .OP_BOOLAND, .OP_BOOLOR => {
                var operands = try popNums(ctx, state, 2);
                defer for (&operands) |*operand| operand.deinit();
                const left = &operands[0];
                const right = &operands[1];
                try pushBool(ctx, state, switch (op) {
                    .OP_BOOLAND => !left.isZero() and !right.isZero(),
                    .OP_BOOLOR => !left.isZero() or !right.isZero(),
                    else => unreachable,
                });
            },
            .OP_NUMEQUAL, .OP_NUMNOTEQUAL, .OP_LESSTHAN, .OP_GREATERTHAN, .OP_LESSTHANOREQUAL, .OP_GREATERTHANOREQUAL => {
                var operands = try popNums(ctx, state, 2);
                defer for (&operands) |*operand| operand.deinit();
                const ordering = operands[0].order(&operands[1]);
                try pushBool(ctx, state, switch (op) {
                    .OP_NUMEQUAL => ordering == .eq,
                    .OP_NUMNOTEQUAL => ordering != .eq,
                    .OP_LESSTHAN => ordering == .lt,
                    .OP_GREATERTHAN => ordering == .gt,
                    .OP_LESSTHANOREQUAL => ordering != .gt,
                    .OP_GREATERTHANOREQUAL => ordering != .lt,
                    else => unreachable,
                });
            },
            .OP_NUMEQUALVERIFY => {
                var operands = try popNums(ctx, state, 2);
                defer for (&operands) |*operand| operand.deinit();
                if (!operands[0].eql(&operands[1])) return error.VerifyFailed;
            },
            .OP_MIN, .OP_MAX => {
                var operands = try popNums(ctx, state, 2);
                defer for (&operands) |*operand| operand.deinit();
                const left = &operands[0];
                const right = &operands[1];
                const chosen = if (op == .OP_MIN)
                    (if (left.order(right) == .gt) right else left)
                else
                    (if (left.order(right) == .lt) right else left);
                try pushScriptNum(ctx, state, chosen);
            },
            .OP_WITHIN => {
                var operands = try popNums(ctx, state, 3);
                defer for (&operands) |*operand| operand.deinit();
                const value = &operands[0];
                try pushBool(ctx, state, value.order(&operands[1]) != .lt and value.order(&operands[2]) == .lt);
            },
            .OP_RIPEMD160, .OP_SHA1, .OP_SHA256, .OP_HASH160, .OP_HASH256 => {
                const data = try popOwned(state);
                defer ctx.allocator.free(data);
                try pushOwned(ctx, state, try hashOp(ctx.allocator, op, data));
            },
            .OP_CHECKSIG, .OP_CHECKSIGVERIFY => {
                const pubkey_bytes = try popOwned(state);
                defer ctx.allocator.free(pubkey_bytes);
                const sig_bytes = try popOwned(state);
                defer ctx.allocator.free(sig_bytes);
                const valid = try verifyChecksig(ctx, active_script, script, state.last_code_separator, sig_bytes, pubkey_bytes);
                if (!valid and ctx.flags.null_fail and sig_bytes.len != 0 and enforceNonMalleability(ctx)) return error.NullFail;
                if (op == .OP_CHECKSIGVERIFY) {
                    if (!valid) return error.VerifyFailed;
                } else {
                    try pushBool(ctx, state, valid);
                }
            },
            .OP_CHECKMULTISIG, .OP_CHECKMULTISIGVERIFY => {
                const valid = try verifyCheckmultisig(ctx, state, active_script, script);
                if (op == .OP_CHECKMULTISIGVERIFY) {
                    if (!valid) return error.VerifyFailed;
                } else {
                    try pushBool(ctx, state, valid);
                }
            },
            _ => return error.UnknownOpcode,
        }
    }
}

fn readPushLength(comptime Int: type, bytes: []const u8, cursor: *usize) Error!usize {
    if (bytes.len < cursor.* + @sizeOf(Int)) return error.InvalidPushData;
    const value = std.mem.readInt(Int, bytes[cursor.*..][0..@sizeOf(Int)], .little);
    cursor.* += @sizeOf(Int);
    return std.math.cast(usize, value) orelse error.Overflow;
}

fn allTrue(values: []const bool) bool {
    for (values) |value| {
        if (!value) return false;
    }
    return true;
}

fn handlePushData(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    cursor: *usize,
    len: usize,
    push_opcode: u8,
) Error!void {
    if (len > ctx.flags.maxElementSize()) return error.ElementTooBig;
    if (script.bytes.len < cursor.* + len) return error.InvalidPushData;

    if (shouldExecute(state)) {
        const data = script.bytes[cursor.* .. cursor.* + len];
        if (requireMinimal(ctx) and !isMinimalPush(push_opcode, data)) return error.MinimalData;
        try pushCopy(ctx, state, data);
    }

    cursor.* += len;
}

fn shouldExecute(state: *const ExecutionState) bool {
    return allTrue(state.condition_stack.items);
}

fn countOp(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    state.ops_executed += 1;
    if (state.ops_executed > ctx.flags.maxOps()) return error.OpCountLimitExceeded;
}

fn checkStackSize(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    const depth = state.stack.items.len + state.alt_stack.items.len;
    if (depth > ctx.flags.maxStackItems()) return error.StackSizeLimitExceeded;
    if (depth > state.max_stack_depth) state.max_stack_depth = depth;
}

fn ensureCanGrow(ctx: ExecutionContext, state: *const ExecutionState, extra_items: usize) Error!void {
    const depth = state.stack.items.len + state.alt_stack.items.len;
    const next_depth = depth + extra_items;
    if (next_depth > ctx.flags.maxStackItems()) return error.StackSizeLimitExceeded;
}

fn checkScriptSize(ctx: ExecutionContext, script: Script) Error!void {
    if (script.bytes.len > ctx.flags.maxScriptSize()) return error.ScriptTooBig;
}

fn pushOwned(ctx: ExecutionContext, state: *ExecutionState, item: []u8) Error!void {
    errdefer ctx.allocator.free(item);
    if (item.len > ctx.flags.maxElementSize()) return error.ElementTooBig;
    try ensureCanGrow(ctx, state, 1);
    try state.stack.append(ctx.allocator, item);
    const depth = state.stack.items.len + state.alt_stack.items.len;
    if (depth > state.max_stack_depth) state.max_stack_depth = depth;
}

fn pushCopy(ctx: ExecutionContext, state: *ExecutionState, item: []const u8) Error!void {
    const duped = try ctx.allocator.dupe(u8, item);
    try pushOwned(ctx, state, duped);
}

fn pushBool(ctx: ExecutionContext, state: *ExecutionState, value: bool) Error!void {
    const bytes = if (value) try ctx.allocator.dupe(u8, &[_]u8{0x01}) else try ctx.allocator.alloc(u8, 0);
    try pushOwned(ctx, state, bytes);
}

fn pushNum(ctx: ExecutionContext, state: *ExecutionState, value: i64) Error!void {
    const encoded = try num.ScriptNum.encode(ctx.allocator, value);
    try pushOwned(ctx, state, encoded);
}

fn pushScriptNum(ctx: ExecutionContext, state: *ExecutionState, value: *const num.ScriptNum) Error!void {
    const encoded = try value.encodeOwned(ctx.allocator);
    try pushOwned(ctx, state, encoded);
}

fn popOwned(state: *ExecutionState) Error![]u8 {
    if (state.stack.items.len == 0) return error.StackUnderflow;
    return state.stack.pop() orelse unreachable;
}

fn peek(state: *const ExecutionState, offset: usize) Error![]const u8 {
    if (state.stack.items.len <= offset) return error.StackUnderflow;
    return state.stack.items[state.stack.items.len - 1 - offset];
}

fn popNum(ctx: ExecutionContext, state: *ExecutionState) Error!num.ScriptNum {
    const value_bytes = try popOwned(state);
    defer ctx.allocator.free(value_bytes);
    return decodeScriptNum(ctx, value_bytes);
}

/// The node's (x1 x2 -- out) and (x min max -- out) operands: the stack check
/// first, then each item read as a number from the deepest up, then popped.
fn popNums(ctx: ExecutionContext, state: *ExecutionState, comptime count: usize) Error![count]num.ScriptNum {
    if (state.stack.items.len < count) return error.StackUnderflow;
    const first = state.stack.items.len - count;
    var values: [count]num.ScriptNum = undefined;
    var decoded: usize = 0;
    errdefer for (values[0..decoded]) |*value| value.deinit();
    while (decoded < count) : (decoded += 1) {
        values[decoded] = try decodeScriptNum(ctx, state.stack.items[first + decoded]);
    }
    for (0..count) |_| ctx.allocator.free(try popOwned(state));
    return values;
}

fn decodeScriptNum(ctx: ExecutionContext, value_bytes: []const u8) Error!num.ScriptNum {
    if (value_bytes.len > ctx.flags.maxScriptNumberLength()) return error.NumberTooBig;
    if (requireMinimal(ctx)) {
        return num.ScriptNum.decodeMinimalOwned(ctx.allocator, value_bytes) catch |err| switch (err) {
            error.NonMinimalEncoding => error.MinimalData,
            error.InvalidEncoding => error.InvalidEncoding,
            error.Overflow => error.Overflow,
            error.OutOfMemory => error.OutOfMemory,
        };
    }
    return num.ScriptNum.decodeOwned(ctx.allocator, value_bytes);
}

fn decodeScriptNumWithMaxLen(ctx: ExecutionContext, value_bytes: []const u8, max_len: usize) Error!num.ScriptNum {
    if (value_bytes.len > max_len) return error.NumberTooBig;
    if (requireMinimal(ctx)) {
        return num.ScriptNum.decodeMinimalOwned(ctx.allocator, value_bytes) catch |err| switch (err) {
            error.NonMinimalEncoding => error.MinimalData,
            error.InvalidEncoding => error.InvalidEncoding,
            error.Overflow => error.Overflow,
            error.OutOfMemory => error.OutOfMemory,
        };
    }
    return num.ScriptNum.decodeOwned(ctx.allocator, value_bytes);
}

fn popIndex(ctx: ExecutionContext, state: *ExecutionState) Error!usize {
    var value = try popNum(ctx, state);
    defer value.deinit();
    return value.toIndex() catch error.InvalidStackIndex;
}

/// A CHECKMULTISIG count: a script number of at most 4 bytes in every era
/// (CScriptNum::MAXIMUM_ELEMENT_SIZE); a negative count is `negative_error`.
fn popMultisigCount(ctx: ExecutionContext, state: *ExecutionState, negative_error: Error) Error!usize {
    const bytes = try popOwned(state);
    defer ctx.allocator.free(bytes);
    var value = try decodeScriptNumWithMaxLen(ctx, bytes, 4);
    defer value.deinit();
    if (value.isNegative()) return negative_error;
    return std.math.cast(usize, try scriptNumToI64(&value)) orelse negative_error;
}

/// The node's int64 CScriptNum (`CScriptNum{elem, requireMinimal, max}`) read
/// through getint(): longer than the era's number length is
/// SCRIPTNUM_OVERFLOW, a non-minimal encoding under MINIMALDATA is
/// MINIMALDATA, a value int64 cannot hold (bsv::deserialize<int64_t>) is
/// SCRIPTNUM_OVERFLOW, and the result is clamped to int32.
fn popInt32Clamped(ctx: ExecutionContext, state: *ExecutionState) Error!i32 {
    const bytes = try popOwned(state);
    defer ctx.allocator.free(bytes);
    if (bytes.len > ctx.flags.maxScriptNumberLength()) return error.NumberTooBig;
    if (requireMinimal(ctx)) {
        var minimal = num.ScriptNum.decodeMinimalOwned(ctx.allocator, bytes) catch |err| switch (err) {
            error.NonMinimalEncoding => return error.MinimalData,
            else => |e| return e,
        };
        minimal.deinit();
    }
    const value = deserializeInt64(bytes) orelse return error.NumberTooBig;
    return @intCast(std.math.clamp(value, std.math.minInt(i32), std.math.maxInt(i32)));
}

/// bsv::deserialize<int64_t> (int_serialization.h): null for more than 9
/// bytes, or for 9 bytes whose last byte carries magnitude bits or whose
/// magnitude is out of range for its sign.
fn deserializeInt64(bytes: []const u8) ?i64 {
    if (bytes.len == 0) return 0;
    if (bytes.len > 9) return null;
    if (bytes.len == 9 and (bytes[8] & 0x7f) != 0) return null;

    var magnitude: u64 = 0;
    const magnitude_len = if (bytes.len == 9) 8 else bytes.len;
    for (bytes[0..magnitude_len], 0..) |byte, index| {
        const part: u64 = if (index == bytes.len - 1) byte & 0x7f else byte;
        magnitude |= part << @intCast(8 * index);
    }
    const negative = (bytes[bytes.len - 1] & 0x80) != 0;
    if (bytes.len == 9) {
        // Only INT64_MIN needs the extra sign byte as a negative number.
        if (magnitude == @as(u64, 1) << 63) return if (negative) std.math.minInt(i64) else null;
        if (magnitude > std.math.maxInt(i64)) return null;
    }
    const signed: i64 = @intCast(magnitude);
    return if (negative) -signed else signed;
}

fn popElementSize(ctx: ExecutionContext, state: *ExecutionState) Error!usize {
    var value = try popNum(ctx, state);
    defer value.deinit();
    const signed = scriptNumToI64(&value) catch return error.NumberTooBig;
    if (signed < 0) return error.NumberTooBig;
    return std.math.cast(usize, signed) orelse error.NumberTooBig;
}

/// The shift-count operand of OP_LSHIFTNUM/OP_RSHIFTNUM, which must fit a
/// C `int` (`bsv::bint::operator<<=`/`operator>>=(const bint&)`,
/// big_int.cpp: `if(n > INT_MAX) throw big_int_error()`, mapped to
/// SCRIPT_ERR_BIG_INT / error.NumberTooBig here). A count that doesn't fit
/// fails outright; it is not saturated or clamped.
fn shiftCountBits(shift_num: *const num.ScriptNum) Error!usize {
    const bits_i32: i32 = switch (shift_num.*) {
        .small => |small| std.math.cast(i32, small) orelse return error.NumberTooBig,
        .big => |big_value| big_value.toInt(i32) catch return error.NumberTooBig,
    };
    return @intCast(bits_i32);
}

/// The script-number encoded byte length of `value`, i.e. what SV Node's
/// `CScriptNum::serialized_size()` / `bsv::bint::serialized_size()` return,
/// used by OP_LSHIFTNUM's MaxScriptNumLength checks.
fn scriptNumEncodedLen(ctx: ExecutionContext, value: *const num.ScriptNum) Error!usize {
    const encoded = try value.encodeOwned(ctx.allocator);
    defer ctx.allocator.free(encoded);
    return encoded.len;
}

/// After Genesis the node's big-number arithmetic fails with
/// SCRIPTNUM_OVERFLOW when a result is longer than the era's number length
/// (script_num.cpp operator+=, -=, *=).
fn checkResultLength(ctx: ExecutionContext, value: *const num.ScriptNum) Error!void {
    if (!ctx.flags.utxo_after_genesis) return;
    if (value.serializedSize() > ctx.flags.maxScriptNumberLength()) return error.NumberTooBig;
}

fn scriptNumToI64(value: *const num.ScriptNum) Error!i64 {
    return switch (value.*) {
        .small => |small| small,
        .big => |big_value| big_value.toInt(i64) catch error.Overflow,
    };
}

/// Whether `item` is exactly the 4-byte little-endian encoding of the tx
/// version; false without a transaction. Source: go-sdk operations.go
/// txVersionMatchesBytes.
fn txVersionMatches(ctx: ExecutionContext, item: []const u8) bool {
    const tx = ctx.tx orelse return false;
    if (item.len != 4) return false;
    var version_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &version_bytes, tx.version, .little);
    return std.mem.eql(u8, item, &version_bytes);
}

/// The Chronicle meanings of 0xb3..0xb7 (OP_NOP4..OP_NOP8). Source: go-sdk
/// operations.go opcodeSubstr, opcodeLeft, opcodeRight (opcodeSliceBytes)
/// and opcodeLShiftNum, opcodeRShiftNum (opcodeShiftNum); @bsv/sdk Spend.ts
/// agrees on SUBSTR/LEFT/RIGHT and on the shift of non-negative values.
fn executeChronicleNopReplacement(ctx: ExecutionContext, state: *ExecutionState, op: opcode.Opcode) Error!void {
    switch (op) {
        // OP_SUBSTR: [data begin len] -> [data[begin..begin+len]]. Fails
        // unless 0 <= begin < size and 0 <= len <= size - begin (so it
        // always fails on empty data), as go-sdk and @bsv/sdk both do.
        opcode.Opcode.OP_SUBSTR => {
            if (state.stack.items.len < 3) return error.StackUnderflow;
            const len: i64 = try popInt32Clamped(ctx, state);
            const begin: i64 = try popInt32Clamped(ctx, state);
            const data = try popOwned(state);
            defer ctx.allocator.free(data);
            const size: i64 = @intCast(data.len);
            if (begin < 0 or begin >= size or len < 0 or len > size - begin) return error.NumberTooBig;
            const start: usize = @intCast(begin);
            try pushCopy(ctx, state, data[start .. start + @as(usize, @intCast(len))]);
        },
        // OP_LEFT: [data len] -> [data[..len]]; OP_RIGHT: [data len] ->
        // [data[size-len..]]. Both need 0 <= len <= size.
        opcode.Opcode.OP_LEFT, opcode.Opcode.OP_RIGHT => {
            if (state.stack.items.len < 2) return error.StackUnderflow;
            const len: i64 = try popInt32Clamped(ctx, state);
            const data = try popOwned(state);
            defer ctx.allocator.free(data);
            if (len < 0 or len > @as(i64, @intCast(data.len))) return error.NumberTooBig;
            const n: usize = @intCast(len);
            try pushCopy(ctx, state, if (op == opcode.Opcode.OP_LEFT) data[0..n] else data[data.len - n ..]);
        },
        // OP_LSHIFTNUM / OP_RSHIFTNUM: [value n] -> [value << n] / [value >> n]
        // on script numbers (not bytes, unlike OP_LSHIFT / OP_RSHIFT).
        // Source: SV Node interpreter.cpp OP_LSHIFTNUM/OP_RSHIFTNUM cases.
        // Both operands are always decoded as bignum CScriptNums there
        // (`const CScriptNum n{s0, requireMinimal, max_len, true}`), so only
        // the bsv::bint shift path (script_num.cpp's "else [[likely]]"
        // branches, i.e. big_int.cpp's `bsv::bint::operator<<=`/`operator>>=`
        // taking a `const bint&`) ever runs; the int64 shift path in
        // script_num.cpp is dead code for these two opcodes. A negative n
        // fails with SCRIPT_ERR_INVALID_NUMBER_RANGE; a shift count greater
        // than INT_MAX fails outright (big_int.cpp: `if(n > INT_MAX) throw
        // big_int_error()`), it does not saturate. The right shift rounds
        // toward zero, not negative infinity (see ScriptNum.shiftRight).
        opcode.Opcode.OP_LSHIFTNUM, opcode.Opcode.OP_RSHIFTNUM => {
            if (state.stack.items.len < 2) return error.StackUnderflow;
            var shift_num = try popNum(ctx, state);
            defer shift_num.deinit();
            if (shift_num.isNegative()) return error.NegativeShift;
            const bits = try shiftCountBits(&shift_num);

            var value = try popNum(ctx, state);
            defer value.deinit();

            if (op == opcode.Opcode.OP_LSHIFTNUM) {
                // CScriptNum::operator<<='s bint branch (script_num.cpp)
                // enforces MaxScriptNumLength() both on a pre-shift size
                // estimate (current size plus the whole shift-count-in-bytes,
                // so even 0 << n overflows once n/8 exceeds the limit) and
                // on the shifted result.
                const max_len = ctx.flags.maxScriptNumberLength();
                const current_size = try scriptNumEncodedLen(ctx, &value);
                const shift_bytes = bits / 8;
                if (current_size + shift_bytes > max_len) return error.NumberTooBig;

                var out = try value.shiftLeft(bits, ctx.allocator);
                defer out.deinit();
                if (try scriptNumEncodedLen(ctx, &out) > max_len) return error.NumberTooBig;
                try pushScriptNum(ctx, state, &out);
            } else {
                // Right shift only ever shrinks the encoding, so
                // CScriptNum::operator>>= has no post-shift size check.
                var out = try value.shiftRight(bits, ctx.allocator);
                defer out.deinit();
                try pushScriptNum(ctx, state, &out);
            }
        },
        else => unreachable,
    }
}

fn verifyLockTime(tx_lock_time: i64, threshold: i64, lock_time: i64) Error!void {
    if ((tx_lock_time < threshold and lock_time >= threshold) or
        (tx_lock_time >= threshold and lock_time < threshold))
    {
        return error.UnsatisfiedLockTime;
    }

    if (lock_time > tx_lock_time) return error.UnsatisfiedLockTime;
}

fn executeCheckLockTimeVerify(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    const tx = ctx.tx orelse return error.MissingChecksigContext;
    if (ctx.input_index >= tx.inputs.len) return error.MissingChecksigContext;

    const operand = try peek(state, 0);
    var lock_time = try decodeScriptNumWithMaxLen(ctx, operand, 5);
    defer lock_time.deinit();

    if (lock_time.isNegative()) return error.NegativeLockTime;
    const lock_time_value = try scriptNumToI64(&lock_time);

    try verifyLockTime(tx.lock_time, lock_time_threshold, lock_time_value);

    if (tx.inputs[ctx.input_index].sequence == max_tx_in_sequence_num) {
        return error.UnsatisfiedLockTime;
    }
}

fn executeCheckSequenceVerify(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    const tx = ctx.tx orelse return error.MissingChecksigContext;
    if (ctx.input_index >= tx.inputs.len) return error.MissingChecksigContext;

    const operand = try peek(state, 0);
    var stack_sequence = try decodeScriptNumWithMaxLen(ctx, operand, 5);
    defer stack_sequence.deinit();

    if (stack_sequence.isNegative()) return error.NegativeLockTime;
    const sequence = try scriptNumToI64(&stack_sequence);
    const sequence_u64 = std.math.cast(u64, sequence) orelse return error.Overflow;
    if ((sequence_u64 & sequence_locktime_disabled) != 0) return;

    // The node compares the version as unsigned (static_cast<uint32_t>).
    if (@as(u32, @bitCast(tx.version)) < 2) return error.UnsatisfiedLockTime;

    const tx_sequence = tx.inputs[ctx.input_index].sequence;
    if ((tx_sequence & sequence_locktime_disabled) != 0) return error.UnsatisfiedLockTime;

    const lock_time_mask = sequence_locktime_is_seconds | sequence_locktime_mask;
    try verifyLockTime(
        @as(i64, @intCast(tx_sequence & lock_time_mask)),
        sequence_locktime_is_seconds,
        @as(i64, @intCast(sequence_u64 & @as(u64, lock_time_mask))),
    );
}

fn shiftBytes(allocator: std.mem.Allocator, data: []const u8, shift: usize, left: bool) Error![]u8 {
    var out = try allocator.alloc(u8, data.len);
    @memset(out, 0);
    if (data.len == 0 or shift == 0) {
        @memcpy(out, data);
        return out;
    }

    const byte_shift = shift / 8;
    const bit_shift = shift % 8;

    if (byte_shift >= data.len) return out;

    if (left) {
        const masks = [_]u8{ 0xFF, 0x7F, 0x3F, 0x1F, 0x0F, 0x07, 0x03, 0x01 };
        const mask = masks[bit_shift];
        const overflow_mask: u8 = ~mask;

        var idx = data.len;
        while (idx > 0) {
            idx -= 1;
            if (byte_shift <= idx) {
                const dest_index = idx - byte_shift;
                var value: u8 = data[idx] & mask;
                value <<= @intCast(bit_shift);
                out[dest_index] |= value;

                if (dest_index >= 1 and bit_shift != 0) {
                    var carry: u8 = data[idx] & overflow_mask;
                    carry >>= @intCast(8 - bit_shift);
                    out[dest_index - 1] |= carry;
                }
            }
        }
    } else {
        const masks = [_]u8{ 0xFF, 0xFE, 0xFC, 0xF8, 0xF0, 0xE0, 0xC0, 0x80 };
        const mask = masks[bit_shift];
        const overflow_mask: u8 = ~mask;

        for (data, 0..) |byte, index| {
            const dest_index = index + byte_shift;
            if (dest_index < data.len) {
                var value: u8 = byte & mask;
                value >>= @intCast(bit_shift);
                out[dest_index] |= value;
            }

            if (dest_index + 1 < data.len and bit_shift != 0) {
                var carry: u8 = byte & overflow_mask;
                carry <<= @intCast(8 - bit_shift);
                out[dest_index + 1] |= carry;
            }
        }
    }

    return out;
}

fn isMinimalPush(op_byte: u8, data: []const u8) bool {
    if (data.len == 0) return op_byte == @intFromEnum(opcode.Opcode.OP_0);

    if (data.len == 1) {
        const value = data[0];
        if (value >= 1 and value <= 16) {
            return op_byte == @intFromEnum(opcode.Opcode.OP_1) - 1 + value;
        }
        if (value == 0x81) return op_byte == @intFromEnum(opcode.Opcode.OP_1NEGATE);
    }

    if (data.len <= 75) return op_byte == data.len;
    if (data.len <= std.math.maxInt(u8)) return op_byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA1);
    if (data.len <= std.math.maxInt(u16)) return op_byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA2);
    return op_byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA4);
}

fn hashOp(allocator: std.mem.Allocator, op: opcode.Opcode, data: []const u8) Error![]u8 {
    return switch (op) {
        .OP_RIPEMD160 => try allocator.dupe(u8, &hash.ripemd160(data).bytes),
        .OP_SHA1 => blk: {
            var out: [20]u8 = undefined;
            std.crypto.hash.Sha1.hash(data, &out, .{});
            break :blk try allocator.dupe(u8, &out);
        },
        .OP_SHA256 => try allocator.dupe(u8, &hash.sha256(data).bytes),
        .OP_HASH160 => try allocator.dupe(u8, &hash.hash160(data).bytes),
        .OP_HASH256 => try allocator.dupe(u8, &hash.hash256(data).bytes),
        else => unreachable,
    };
}

/// The node's CHECKSIG (script_interpreter.cpp:1450-1508) up to its result;
/// the caller applies NULLFAIL.
fn verifyChecksig(
    ctx: ExecutionContext,
    active_script: ActiveScript,
    current_script: Script,
    last_code_separator: usize,
    sig_bytes: []const u8,
    pubkey_bytes: []const u8,
) Error!bool {
    try checkSignatureEncoding(ctx, sig_bytes);
    try checkPubKeyEncoding(ctx, pubkey_bytes);

    var script_code = try buildScriptCode(ctx, active_script, current_script, last_code_separator, &.{sig_bytes});
    defer script_code.deinit(ctx.allocator);
    return checkSig(ctx, script_code.bytes, sig_bytes, pubkey_bytes);
}

/// The node's CHECKMULTISIG (script_interpreter.cpp:1510-1655) up to its result.
fn verifyCheckmultisig(
    ctx: ExecutionContext,
    state: *ExecutionState,
    active_script: ActiveScript,
    current_script: Script,
) Error!bool {
    // The node's order: the key count, its range, the op count, then the
    // stack must hold the keys and the signature count; the signature count,
    // its range, then the stack must hold the signatures and the dummy. Only
    // then is anything sized by a count.
    const key_count = try popMultisigCount(ctx, state, error.InvalidMultisigKeyCount);
    if (key_count > ctx.flags.maxPubKeysPerMultisig()) return error.InvalidMultisigKeyCount;
    // The node adds the key count to the op count.
    state.ops_executed += key_count;
    if (state.ops_executed > ctx.flags.maxOps()) return error.OpCountLimitExceeded;
    if (state.stack.items.len < key_count or state.stack.items.len - key_count < 1) return error.StackUnderflow;

    const pubkeys = try ctx.allocator.alloc([]u8, key_count);
    defer ctx.allocator.free(pubkeys);
    for (pubkeys) |*slot| {
        slot.* = try popOwned(state);
    }
    defer {
        for (pubkeys) |item| ctx.allocator.free(item);
    }

    const signature_count = try popMultisigCount(ctx, state, error.InvalidMultisigSignatureCount);
    if (signature_count > key_count) return error.InvalidMultisigSignatureCount;
    if (state.stack.items.len < signature_count or state.stack.items.len - signature_count < 1) return error.StackUnderflow;

    const signatures = try ctx.allocator.alloc([]u8, signature_count);
    defer ctx.allocator.free(signatures);
    for (signatures) |*slot| {
        slot.* = try popOwned(state);
    }
    defer {
        for (signatures) |item| ctx.allocator.free(item);
    }

    // The node requires the dummy on the stack before it checks a signature.
    const dummy = try popOwned(state);
    defer ctx.allocator.free(dummy);

    // One scriptCode for every pair, cleaned of every signature, empty ones included.
    var script_code = try buildScriptCode(ctx, active_script, current_script, state.last_code_separator, signatures);
    defer script_code.deinit(ctx.allocator);

    var success = true;
    var key_index: usize = 0;
    var sig_index: usize = 0;
    var keys_left = pubkeys.len;
    var sigs_left = signatures.len;
    while (success and sigs_left > 0) {
        // The node checks the encodings of every pair it evaluates, in this order.
        try checkSignatureEncoding(ctx, signatures[sig_index]);
        try checkPubKeyEncoding(ctx, pubkeys[key_index]);

        if (try checkSig(ctx, script_code.bytes, signatures[sig_index], pubkeys[key_index])) {
            sig_index += 1;
            sigs_left -= 1;
        }
        key_index += 1;
        keys_left -= 1;

        // More signatures left than keys: too many have failed.
        if (sigs_left > keys_left) success = false;
    }

    // NULLFAIL while the arguments are cleaned up, then NULLDUMMY.
    if (!success) try enforceNullFail(ctx, signatures);
    if (ctx.flags.null_dummy and dummy.len != 0 and enforceNonMalleability(ctx)) return error.NullDummy;
    return success;
}

/// The node's TransactionSignatureChecker::CheckSig
/// (script_interpreter.cpp:2133-2164): false for an empty signature, a key
/// CPubKey cannot hold or parse, a signature its lax DER parser cannot read,
/// and a signature that does not verify.
fn checkSig(
    ctx: ExecutionContext,
    script_code: []const u8,
    sig_bytes: []const u8,
    pubkey_bytes: []const u8,
) Error!bool {
    if (sig_bytes.len == 0) return false;
    if (!isValidCheckSigPubKey(pubkey_bytes)) return false;
    const tx = ctx.tx orelse return error.MissingChecksigContext;

    const hash_type = sig_bytes[sig_bytes.len - 1];
    const digest = try sighash.digest(
        ctx.allocator,
        tx,
        ctx.input_index,
        Script.init(script_code),
        ctx.previous_satoshis,
        hash_type,
        ctx.flags.enable_sighash_forkid,
    );
    return crypto.verifyDigest256RelaxedSec1(pubkey_bytes, digest.bytes, sig_bytes[0 .. sig_bytes.len - 1]) catch false;
}

/// CPubKey::IsValid: 33 bytes with prefix 0x02/0x03, or 65 bytes with prefix
/// 0x04/0x06/0x07.
fn isValidCheckSigPubKey(pubkey: []const u8) bool {
    if (pubkey.len == 0) return false;
    return switch (pubkey[0]) {
        0x02, 0x03 => pubkey.len == 33,
        0x04, 0x06, 0x07 => pubkey.len == 65,
        else => false,
    };
}

fn enforceNullFail(ctx: ExecutionContext, signatures: []const []const u8) Error!void {
    if (!ctx.flags.null_fail or !enforceNonMalleability(ctx)) return;

    for (signatures) |candidate| {
        if (candidate.len != 0) return error.NullFail;
    }
}

/// The node's CheckPubKeyEncoding (script_interpreter.cpp:312-329).
fn checkPubKeyEncoding(ctx: ExecutionContext, pubkey: []const u8) Error!void {
    if (ctx.flags.strictEncoding() and !isCompressedOrUncompressedPubKey(pubkey)) {
        return error.InvalidPublicKeyEncoding;
    }
    // COMPRESSED_PUBKEYTYPE: only compressed keys (SCRIPT_ERR_NONCOMPRESSED_PUBKEY).
    if (ctx.flags.compressed_pubkey_type and !(pubkey.len == 33 and (pubkey[0] == 0x02 or pubkey[0] == 0x03))) {
        return error.InvalidPublicKeyEncoding;
    }
}

fn isCompressedOrUncompressedPubKey(pubkey: []const u8) bool {
    if (pubkey.len == 33 and (pubkey[0] == 0x02 or pubkey[0] == 0x03)) return true;
    return pubkey.len == 65 and pubkey[0] == 0x04;
}

/// The node's CheckSignatureEncoding (script_interpreter.cpp:265-310) for a
/// signature with its hash type byte.
fn checkSignatureEncoding(ctx: ExecutionContext, sig: []const u8) Error!void {
    // An empty signature is the compact way to fail a check.
    if (sig.len == 0) return;
    const flags = ctx.flags;
    const der = sig[0 .. sig.len - 1];

    if ((flags.der_signatures or flags.low_s or flags.strictEncoding()) and !isValidSignatureEncoding(der)) {
        return error.InvalidSignatureEncoding;
    }
    if (flags.low_s and !checkLowS(der) and enforceNonMalleability(ctx)) return error.HighS;

    if (flags.strictEncoding()) {
        const hash_type: u32 = sig[sig.len - 1];
        if (!sighash.SigHashType.isDefined(hash_type)) return error.InvalidSigHashType;
        const uses_forkid = sighash.SigHashType.hasForkId(hash_type);
        const uses_chronicle = sighash.SigHashType.hasChronicle(hash_type);
        if (!flags.enable_sighash_forkid and uses_forkid) return error.IllegalForkId;
        if (!flags.chronicle and uses_chronicle) return error.IllegalChronicle;
        // The node's MUST_USE_FORKID.
        if (flags.enable_sighash_forkid and !uses_forkid) return error.IllegalForkId;
    }
}

/// The node's IsValidSignatureEncoding (strict DER), on the signature
/// without its hash type byte.
fn isValidSignatureEncoding(sig: []const u8) bool {
    if (sig.len < 8) return false;
    if (sig.len > crypto.signature.max_der_signature_len) return false;
    if (sig[0] != 0x30) return false;
    if (sig[1] != sig.len - 2) return false;
    if (sig[2] != 0x02) return false;

    const r_len = sig[3];
    const s_type_offset = 4 + @as(usize, r_len);
    const s_len_offset = s_type_offset + 1;
    if (s_len_offset >= sig.len) return false;
    if (sig[s_type_offset] != 0x02) return false;

    const s_len = sig[s_len_offset];
    const s_offset = s_len_offset + 1;
    if (s_offset + s_len != sig.len) return false;
    if (r_len == 0 or s_len == 0) return false;

    const r_offset = 4;
    if ((sig[r_offset] & 0x80) != 0) return false;
    if (r_len > 1 and sig[r_offset] == 0x00 and (sig[r_offset + 1] & 0x80) == 0) return false;
    if ((sig[s_offset] & 0x80) != 0) return false;
    if (s_len > 1 and sig[s_offset] == 0x00 and (sig[s_offset + 1] & 0x80) == 0) return false;
    return true;
}

/// CPubKey::CheckLowS: the lax parse, then S compared with n/2. A signature
/// the parser replaces with zeros (R or S too wide or not below n) is low.
fn checkLowS(der: []const u8) bool {
    const parsed = crypto.parseDerLax(der) catch return false;
    return std.mem.order(u8, &parsed.s, &secp256k1_half_order_be) != .gt;
}

const ScriptCode = struct {
    bytes: []const u8,
    owned: bool,

    fn deinit(self: *ScriptCode, allocator: std.mem.Allocator) void {
        if (self.owned) allocator.free(self.bytes);
        self.* = undefined;
    }
};

/// The scriptCode a signature check hashes: the current script from the last
/// executed OP_CODESEPARATOR, followed by the locking script when the check
/// runs in the unlocking script under Chronicle rules (the node's
/// checksigData); then the node's CleanupScriptCode for each signature:
/// FindAndDelete of its push unless the spend enables SIGHASH_FORKID and the
/// signature uses it. An empty signature has hash type 0.
fn buildScriptCode(
    ctx: ExecutionContext,
    active_script: ActiveScript,
    current_script: Script,
    last_code_separator: usize,
    signatures: []const []const u8,
) Error!ScriptCode {
    const own_part = current_script.bytes[last_code_separator..];
    const checksig_data: []const u8 = if (active_script == .unlocking and ctx.flags.chronicle)
        if (ctx.previous_locking_script) |locking| locking.bytes else ""
    else
        "";

    var needs_cleanup = false;
    for (signatures) |sig| needs_cleanup = needs_cleanup or cleansScriptCode(ctx, sig);
    if (checksig_data.len == 0 and !needs_cleanup) return .{ .bytes = own_part, .owned = false };

    var code = try ctx.allocator.alloc(u8, own_part.len + checksig_data.len);
    errdefer ctx.allocator.free(code);
    @memcpy(code[0..own_part.len], own_part);
    @memcpy(code[own_part.len..], checksig_data);

    for (signatures) |sig| {
        if (!cleansScriptCode(ctx, sig)) continue;
        const pattern = try encodePushDataElement(ctx.allocator, sig);
        defer ctx.allocator.free(pattern);
        const cleaned = try findAndDelete(ctx.allocator, code, pattern);
        ctx.allocator.free(code);
        code = cleaned;
    }
    return .{ .bytes = code, .owned = true };
}

fn cleansScriptCode(ctx: ExecutionContext, sig: []const u8) bool {
    const hash_type: u32 = if (sig.len == 0) 0 else sig[sig.len - 1];
    return !ctx.flags.enable_sighash_forkid or !sighash.SigHashType.hasForkId(hash_type);
}

/// The node's CScript::FindAndDelete: at each instruction boundary, drop every
/// run of `pattern`; decoding stops at an instruction it cannot read and the
/// rest is kept as it is.
fn findAndDelete(allocator: std.mem.Allocator, script_bytes: []const u8, pattern: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var pc: usize = 0;
    var kept_from: usize = 0;
    while (true) {
        try out.appendSlice(allocator, script_bytes[kept_from..pc]);
        while (script_bytes.len - pc >= pattern.len and std.mem.eql(u8, script_bytes[pc..][0..pattern.len], pattern)) {
            pc += pattern.len;
        }
        kept_from = pc;
        pc = nextInstruction(script_bytes, pc) orelse break;
    }
    try out.appendSlice(allocator, script_bytes[kept_from..]);
    return out.toOwnedSlice(allocator);
}

/// The position after the instruction at `pc`, or null at the end of the
/// script or at an instruction that cannot be read (GetScriptOp).
fn nextInstruction(script_bytes: []const u8, start: usize) ?usize {
    if (start >= script_bytes.len) return null;
    var pc = start;
    const op = script_bytes[pc];
    pc += 1;
    if (op > @intFromEnum(opcode.Opcode.OP_PUSHDATA4)) return pc;

    var size: usize = op;
    const size_len: usize = switch (op) {
        @intFromEnum(opcode.Opcode.OP_PUSHDATA1) => 1,
        @intFromEnum(opcode.Opcode.OP_PUSHDATA2) => 2,
        @intFromEnum(opcode.Opcode.OP_PUSHDATA4) => 4,
        else => 0,
    };
    if (size_len > 0) {
        if (script_bytes.len - pc < size_len) return null;
        size = switch (size_len) {
            1 => script_bytes[pc],
            2 => std.mem.readInt(u16, script_bytes[pc..][0..2], .little),
            else => std.mem.readInt(u32, script_bytes[pc..][0..4], .little),
        };
        pc += size_len;
    }
    if (script_bytes.len - pc < size) return null;
    return pc + size;
}

fn encodePushDataElement(allocator: std.mem.Allocator, data: []const u8) Error![]u8 {
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);

    if (data.len == 0) {
        try bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
        return bytes.toOwnedSlice(allocator);
    }

    if (data.len <= 75) {
        try bytes.append(allocator, @intCast(data.len));
    } else if (data.len <= std.math.maxInt(u8)) {
        try bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_PUSHDATA1));
        try bytes.append(allocator, @intCast(data.len));
    } else if (data.len <= std.math.maxInt(u16)) {
        try bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_PUSHDATA2));
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(data.len), .little);
        try bytes.appendSlice(allocator, &len_buf);
    } else {
        try bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_PUSHDATA4));
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(data.len), .little);
        try bytes.appendSlice(allocator, &len_buf);
    }

    try bytes.appendSlice(allocator, data);
    return bytes.toOwnedSlice(allocator);
}

fn buildTwoOfTwoLockingScript(pubkey_a: crypto.PublicKey, pubkey_b: crypto.PublicKey) [71]u8 {
    var out: [71]u8 = undefined;
    out[0] = @intFromEnum(opcode.Opcode.OP_2);
    out[1] = 33;
    @memcpy(out[2..35], &pubkey_a.bytes);
    out[35] = 33;
    @memcpy(out[36..69], &pubkey_b.bytes);
    out[69] = @intFromEnum(opcode.Opcode.OP_2);
    out[70] = @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG);
    return out;
}

fn buildMultisigUnlockingScript(
    allocator: std.mem.Allocator,
    signatures: []const crypto.TxSignature,
) !Script {
    var total_len: usize = 1;
    var encoded_sigs: std.ArrayList([]u8) = .empty;
    defer {
        for (encoded_sigs.items) |encoded| allocator.free(encoded);
        encoded_sigs.deinit(allocator);
    }

    for (signatures) |signature| {
        const encoded = try signature.toChecksigFormat(allocator);
        errdefer allocator.free(encoded);
        try encoded_sigs.append(allocator, encoded);
        total_len += 1 + encoded.len;
    }

    var bytes = try allocator.alloc(u8, total_len);
    bytes[0] = @intFromEnum(opcode.Opcode.OP_0);

    var cursor: usize = 1;
    for (encoded_sigs.items) |encoded| {
        if (encoded.len > 75) return error.InvalidPushData;
        bytes[cursor] = @intCast(encoded.len);
        cursor += 1;
        @memcpy(bytes[cursor .. cursor + encoded.len], encoded);
        cursor += encoded.len;
    }

    return Script.init(bytes);
}

fn buildChecksigUnlockingScript(
    allocator: std.mem.Allocator,
    signatures: []const crypto.TxSignature,
) !Script {
    var total_len: usize = 0;
    var encoded_sigs: std.ArrayList([]u8) = .empty;
    defer {
        for (encoded_sigs.items) |encoded| allocator.free(encoded);
        encoded_sigs.deinit(allocator);
    }

    for (signatures) |signature| {
        const encoded = try signature.toChecksigFormat(allocator);
        errdefer allocator.free(encoded);
        try encoded_sigs.append(allocator, encoded);
        total_len += 1 + encoded.len;
    }

    var bytes = try allocator.alloc(u8, total_len);
    var cursor: usize = 0;
    for (encoded_sigs.items) |encoded| {
        if (encoded.len > 75) return error.InvalidPushData;
        bytes[cursor] = @intCast(encoded.len);
        cursor += 1;
        @memcpy(bytes[cursor .. cursor + encoded.len], encoded);
        cursor += encoded.len;
    }

    return Script.init(bytes);
}

fn runUnlockAndLock(
    ctx: ExecutionContext,
    unlocking_script: Script,
    locking_script: Script,
) Error!ExecutionState {
    var state: ExecutionState = .{};
    errdefer state.deinit(ctx.allocator);

    try executeUnlockingScript(ctx, &state, unlocking_script);
    state.clearAltStack(ctx.allocator);
    try executeLockingScript(ctx, &state, locking_script);
    if (state.condition_stack.items.len != 0) return error.UnbalancedConditionals;
    return state;
}

test "engine executes arithmetic and boolean flow" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_ADD),
        @intFromEnum(opcode.Opcode.OP_5),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var result = try executeScript(.{ .allocator = allocator }, script);
    defer result.deinit(allocator);

    try std.testing.expect(result.success);
    try std.testing.expectEqual(@as(usize, 1), result.state.stack.items.len);
    try std.testing.expect(isTruthy(result.state.stack.items[0]));
}

test "engine executes arithmetic over script numbers larger than i64" {
    const allocator = std.testing.allocator;
    const left_value: i128 = (@as(i128, 1) << 70) + 5;
    const right_value: i128 = (@as(i128, 1) << 69) + 7;
    const sum_value: i128 = left_value + right_value;

    const left = try num.ScriptNum.encode(allocator, left_value);
    defer allocator.free(left);
    const right = try num.ScriptNum.encode(allocator, right_value);
    defer allocator.free(right);
    const expected = try num.ScriptNum.encode(allocator, sum_value);
    defer allocator.free(expected);

    const left_push = try encodePushDataElement(allocator, left);
    defer allocator.free(left_push);
    const right_push = try encodePushDataElement(allocator, right);
    defer allocator.free(right_push);
    const expected_push = try encodePushDataElement(allocator, expected);
    defer allocator.free(expected_push);

    var script_bytes: std.ArrayList(u8) = .empty;
    defer script_bytes.deinit(allocator);
    try script_bytes.appendSlice(allocator, left_push);
    try script_bytes.appendSlice(allocator, right_push);
    try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_ADD));
    try script_bytes.appendSlice(allocator, expected_push);
    try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_NUMEQUAL));

    const script = Script.init(try script_bytes.toOwnedSlice(allocator));
    defer allocator.free(script.bytes);

    var result = try executeScript(.{ .allocator = allocator }, script);
    defer result.deinit(allocator);

    try std.testing.expect(result.success);
}

test "engine supports critical byte ops" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        0x01,                                    0x2a,
        @intFromEnum(opcode.Opcode.OP_1),        @intFromEnum(opcode.Opcode.OP_NUM2BIN),
        @intFromEnum(opcode.Opcode.OP_SIZE),     @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var result = try executeScript(.{ .allocator = allocator }, script);
    defer result.deinit(allocator);

    try std.testing.expect(result.success);
}

test "engine matches exact empty-input hash opcode vectors" {
    const allocator = std.testing.allocator;

    const Case = struct {
        op: opcode.Opcode,
        expected: []const u8,
    };

    const cases = [_]Case{
        .{ .op = .OP_RIPEMD160, .expected = &.{ 0x9c, 0x11, 0x85, 0xa5, 0xc5, 0xe9, 0xfc, 0x54, 0x61, 0x28, 0x08, 0x97, 0x7e, 0xe8, 0xf5, 0x48, 0xb2, 0x25, 0x8d, 0x31 } },
        .{ .op = .OP_SHA1, .expected = &.{ 0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09 } },
        .{ .op = .OP_SHA256, .expected = &.{ 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55 } },
        .{ .op = .OP_HASH160, .expected = &.{ 0xb4, 0x72, 0xa2, 0x66, 0xd0, 0xbd, 0x89, 0xc1, 0x37, 0x06, 0xa4, 0x13, 0x2c, 0xcf, 0xb1, 0x6f, 0x7c, 0x3b, 0x9f, 0xcb } },
        .{ .op = .OP_HASH256, .expected = &.{ 0x5d, 0xf6, 0xe0, 0xe2, 0x76, 0x13, 0x59, 0xd3, 0x0a, 0x82, 0x75, 0x05, 0x8e, 0x29, 0x9f, 0xcc, 0x03, 0x81, 0x53, 0x45, 0x45, 0xf5, 0x5c, 0xf4, 0x3e, 0x41, 0x98, 0x3f, 0x5d, 0x4c, 0x94, 0x56 } },
    };

    inline for (cases) |case| {
        const expected_push = try encodePushDataElement(allocator, case.expected);
        defer allocator.free(expected_push);

        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
        try script_bytes.append(allocator, @intFromEnum(case.op));
        try script_bytes.appendSlice(allocator, expected_push);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_EQUAL));

        const script = Script.init(try script_bytes.toOwnedSlice(allocator));
        defer allocator.free(script.bytes);

        var result = try executeScript(.{ .allocator = allocator }, script);
        defer result.deinit(allocator);
        try std.testing.expect(result.success);
    }
}

test "engine hash opcodes require a stack item" {
    const allocator = std.testing.allocator;

    const ops = [_]opcode.Opcode{
        .OP_RIPEMD160,
        .OP_SHA1,
        .OP_SHA256,
        .OP_HASH160,
        .OP_HASH256,
    };

    inline for (ops) |op| {
        try std.testing.expectError(error.StackUnderflow, executeScript(.{
            .allocator = allocator,
        }, Script.init(&[_]u8{@intFromEnum(op)})));
    }
}

test "engine matches go-sdk OP_LSHIFT vectors" {
    const allocator = std.testing.allocator;

    const Case = struct {
        initial: []const u8,
        shift: i64,
        expected: []const u8,
    };

    const cases = [_]Case{
        .{ .initial = &.{}, .shift = 0x00, .expected = &.{} },
        .{ .initial = &.{}, .shift = 0x11, .expected = &.{} },
        .{ .initial = &.{0xFF}, .shift = 0x00, .expected = &.{0xFF} },
        .{ .initial = &.{0xFF}, .shift = 0x01, .expected = &.{0xFE} },
        .{ .initial = &.{0xFF}, .shift = 0x07, .expected = &.{0x80} },
        .{ .initial = &.{0xFF}, .shift = 0x08, .expected = &.{0x00} },
        .{ .initial = &.{ 0x00, 0x80 }, .shift = 0x01, .expected = &.{ 0x01, 0x00 } },
        .{ .initial = &.{ 0x00, 0x80, 0x00 }, .shift = 0x01, .expected = &.{ 0x01, 0x00, 0x00 } },
        .{ .initial = &.{ 0x00, 0x00, 0x80 }, .shift = 0x01, .expected = &.{ 0x00, 0x01, 0x00 } },
        .{ .initial = &.{ 0x80, 0x00, 0x00 }, .shift = 0x01, .expected = &.{ 0x00, 0x00, 0x00 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x00, .expected = &.{ 0b10011111, 0b00010001, 0b11110101, 0b01010101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x01, .expected = &.{ 0b00111110, 0b00100011, 0b11101010, 0b10101010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x02, .expected = &.{ 0b01111100, 0b01000111, 0b11010101, 0b01010100 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x03, .expected = &.{ 0b11111000, 0b10001111, 0b10101010, 0b10101000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x04, .expected = &.{ 0b11110001, 0b00011111, 0b01010101, 0b01010000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x05, .expected = &.{ 0b11100010, 0b00111110, 0b10101010, 0b10100000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x06, .expected = &.{ 0b11000100, 0b01111101, 0b01010101, 0b01000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x07, .expected = &.{ 0b10001000, 0b11111010, 0b10101010, 0b10000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x08, .expected = &.{ 0b00010001, 0b11110101, 0b01010101, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x09, .expected = &.{ 0b00100011, 0b11101010, 0b10101010, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0A, .expected = &.{ 0b01000111, 0b11010101, 0b01010100, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0B, .expected = &.{ 0b10001111, 0b10101010, 0b10101000, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0C, .expected = &.{ 0b00011111, 0b01010101, 0b01010000, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0D, .expected = &.{ 0b00111110, 0b10101010, 0b10100000, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0E, .expected = &.{ 0b01111101, 0b01010101, 0b01000000, 0b00000000 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0F, .expected = &.{ 0b11111010, 0b10101010, 0b10000000, 0b00000000 } },
    };

    inline for (cases) |case| {
        const initial_push = try encodePushDataElement(allocator, case.initial);
        defer allocator.free(initial_push);
        const shift_encoded = try num.ScriptNum.encode(allocator, case.shift);
        defer allocator.free(shift_encoded);
        const shift_push = try encodePushDataElement(allocator, shift_encoded);
        defer allocator.free(shift_push);

        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);
        try script_bytes.appendSlice(allocator, initial_push);
        try script_bytes.appendSlice(allocator, shift_push);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_LSHIFT));

        const script = Script.init(try script_bytes.toOwnedSlice(allocator));
        defer allocator.free(script.bytes);

        var result = try executeScript(.{ .allocator = allocator }, script);
        defer result.deinit(allocator);

        try std.testing.expectEqual(@as(usize, 1), result.state.stack.items.len);
        try std.testing.expectEqualSlices(u8, case.expected, result.state.stack.items[0]);
    }
}

test "engine matches go-sdk OP_RSHIFT vectors" {
    const allocator = std.testing.allocator;

    const Case = struct {
        initial: []const u8,
        shift: i64,
        expected: []const u8,
    };

    const cases = [_]Case{
        .{ .initial = &.{}, .shift = 0x00, .expected = &.{} },
        .{ .initial = &.{}, .shift = 0x11, .expected = &.{} },
        .{ .initial = &.{0xFF}, .shift = 0x00, .expected = &.{0xFF} },
        .{ .initial = &.{0xFF}, .shift = 0x01, .expected = &.{0x7F} },
        .{ .initial = &.{0xFF}, .shift = 0x07, .expected = &.{0x01} },
        .{ .initial = &.{0xFF}, .shift = 0x08, .expected = &.{0x00} },
        .{ .initial = &.{ 0x01, 0x00 }, .shift = 0x01, .expected = &.{ 0x00, 0x80 } },
        .{ .initial = &.{ 0x01, 0x00, 0x00 }, .shift = 0x01, .expected = &.{ 0x00, 0x80, 0x00 } },
        .{ .initial = &.{ 0x00, 0x01, 0x00 }, .shift = 0x01, .expected = &.{ 0x00, 0x00, 0x80 } },
        .{ .initial = &.{ 0x00, 0x00, 0x01 }, .shift = 0x01, .expected = &.{ 0x00, 0x00, 0x00 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x00, .expected = &.{ 0b10011111, 0b00010001, 0b11110101, 0b01010101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x01, .expected = &.{ 0b01001111, 0b10001000, 0b11111010, 0b10101010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x02, .expected = &.{ 0b00100111, 0b11000100, 0b01111101, 0b01010101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x03, .expected = &.{ 0b00010011, 0b11100010, 0b00111110, 0b10101010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x04, .expected = &.{ 0b00001001, 0b11110001, 0b00011111, 0b01010101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x05, .expected = &.{ 0b00000100, 0b11111000, 0b10001111, 0b10101010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x06, .expected = &.{ 0b00000010, 0b01111100, 0b01000111, 0b11010101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x07, .expected = &.{ 0b00000001, 0b00111110, 0b00100011, 0b11101010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x08, .expected = &.{ 0b00000000, 0b10011111, 0b00010001, 0b11110101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x09, .expected = &.{ 0b00000000, 0b01001111, 0b10001000, 0b11111010 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0A, .expected = &.{ 0b00000000, 0b00100111, 0b11000100, 0b01111101 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0B, .expected = &.{ 0b00000000, 0b00010011, 0b11100010, 0b00111110 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0C, .expected = &.{ 0b00000000, 0b00001001, 0b11110001, 0b00011111 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0D, .expected = &.{ 0b00000000, 0b00000100, 0b11111000, 0b10001111 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0E, .expected = &.{ 0b00000000, 0b00000010, 0b01111100, 0b01000111 } },
        .{ .initial = &.{ 0x9F, 0x11, 0xF5, 0x55 }, .shift = 0x0F, .expected = &.{ 0b00000000, 0b00000001, 0b00111110, 0b00100011 } },
    };

    inline for (cases) |case| {
        const initial_push = try encodePushDataElement(allocator, case.initial);
        defer allocator.free(initial_push);
        const shift_encoded = try num.ScriptNum.encode(allocator, case.shift);
        defer allocator.free(shift_encoded);
        const shift_push = try encodePushDataElement(allocator, shift_encoded);
        defer allocator.free(shift_push);

        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);
        try script_bytes.appendSlice(allocator, initial_push);
        try script_bytes.appendSlice(allocator, shift_push);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_RSHIFT));

        const script = Script.init(try script_bytes.toOwnedSlice(allocator));
        defer allocator.free(script.bytes);

        var result = try executeScript(.{ .allocator = allocator }, script);
        defer result.deinit(allocator);

        try std.testing.expectEqual(@as(usize, 1), result.state.stack.items.len);
        try std.testing.expectEqualSlices(u8, case.expected, result.state.stack.items[0]);
    }
}

test "engine executes nested dispatch branches" {
    const allocator = std.testing.allocator;
    const select_first = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_DUP),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_DROP),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_DROP),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var first_result = try executeScript(.{ .allocator = allocator }, select_first);
    defer first_result.deinit(allocator);
    try std.testing.expect(first_result.success);

    const select_second = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_DUP),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_DROP),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_DROP),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var second_result = try executeScript(.{ .allocator = allocator }, select_second);
    defer second_result.deinit(allocator);
    try std.testing.expect(second_result.success);
}

test "engine matches go multiple else legacy and post-genesis behavior" {
    const allocator = std.testing.allocator;
    const multiple_else_false = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    });

    var legacy_false_result = try executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0)),
    }, multiple_else_false);
    defer legacy_false_result.deinit(allocator);
    try std.testing.expect(legacy_false_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, multiple_else_false));

    const multiple_else_true = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    });

    var legacy_true_result = try executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0)),
    }, multiple_else_true);
    defer legacy_true_result.deinit(allocator);
    try std.testing.expect(legacy_true_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, multiple_else_true));

    const multiple_else_add = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_ADD),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_EQUAL),
    });

    var legacy_add_result = try executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0)),
    }, multiple_else_add);
    defer legacy_add_result.deinit(allocator);
    try std.testing.expect(legacy_add_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, multiple_else_add));
}

test "engine supports skipped nested branches without executing side effects" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    });

    var result = try executeScript(.{ .allocator = allocator }, script);
    defer result.deinit(allocator);
    try std.testing.expect(result.success);
    try std.testing.expectEqual(@as(usize, 1), result.state.stack.items.len);
    try std.testing.expectEqualSlices(u8, &.{0x01}, result.state.stack.items[0]);
}

test "engine can enforce minimal-if semantics" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MinimalIf, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_if = true },
    }, Script.init(&[_]u8{
        0x01,
        0x02,
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    })));

    var true_result = try executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_if = true },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    }));
    defer true_result.deinit(allocator);
    try std.testing.expect(true_result.success);
}

test "engine supports altstack and deep stack access opcodes" {
    const allocator = std.testing.allocator;

    const altstack_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_TOALTSTACK),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_FROMALTSTACK),
        @intFromEnum(opcode.Opcode.OP_ADD),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var altstack_result = try executeScript(.{ .allocator = allocator }, altstack_script);
    defer altstack_result.deinit(allocator);
    try std.testing.expect(altstack_result.success);

    const deep_stack_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_PICK),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_NUMEQUALVERIFY),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_ROLL),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_NUMEQUAL),
    });

    var deep_stack_result = try executeScript(.{ .allocator = allocator }, deep_stack_script);
    defer deep_stack_result.deinit(allocator);
    try std.testing.expect(deep_stack_result.success);
}

fn appendEncodedPushForTest(
    allocator: std.mem.Allocator,
    bytes: *std.ArrayList(u8),
    item: []const u8,
) !void {
    const push = try encodePushDataElement(allocator, item);
    defer allocator.free(push);
    try bytes.appendSlice(allocator, push);
}

fn encodeScriptNumBytesForTest(allocator: std.mem.Allocator, value: i128) ![]u8 {
    var script_num = try num.ScriptNum.fromValue(allocator, value);
    defer script_num.deinit();
    return script_num.encodeOwned(allocator);
}

fn appendScriptNumPushForTest(
    allocator: std.mem.Allocator,
    bytes: *std.ArrayList(u8),
    value: i128,
) !void {
    const encoded = try encodeScriptNumBytesForTest(allocator, value);
    defer allocator.free(encoded);
    try appendEncodedPushForTest(allocator, bytes, encoded);
}

fn executeLockingScriptToStateForTest(
    allocator: std.mem.Allocator,
    script_bytes: []const u8,
) !ExecutionState {
    var state: ExecutionState = .{};
    errdefer state.deinit(allocator);
    try executeLockingScript(.{ .allocator = allocator }, &state, Script.init(script_bytes));
    return state;
}

fn expectExactStackItems(
    actual: []const []u8,
    expected: []const []const u8,
) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |want, got| {
        try std.testing.expectEqualSlices(u8, want, got);
    }
}

test "engine stack copy and permutation opcodes preserve exact byte order" {
    const allocator = std.testing.allocator;

    const empty = "";
    const negzero = &[_]u8{0x80};
    const a = &[_]u8{0xaa};
    const b = &[_]u8{0xbb};
    const c = &[_]u8{0xcc};
    const d = &[_]u8{0xdd};
    const e = &[_]u8{0xee};
    const f = &[_]u8{0xff};
    const depth_two = &[_]u8{0x02};

    const Case = struct {
        name: []const u8,
        initial: []const []const u8,
        ops: []const opcode.Opcode,
        expected_stack: []const []const u8,
        expected_alt_stack: []const []const u8 = &.{},
    };

    const cases = [_]Case{
        .{
            .name = "toaltstack moves the top item to altstack",
            .initial = &.{ a, b },
            .ops = &.{.OP_TOALTSTACK},
            .expected_stack = &.{a},
            .expected_alt_stack = &.{b},
        },
        .{
            .name = "fromaltstack restores the hidden top item",
            .initial = &.{ a, b },
            .ops = &.{ .OP_TOALTSTACK, .OP_FROMALTSTACK },
            .expected_stack = &.{ a, b },
        },
        .{
            .name = "2drop removes the top pair",
            .initial = &.{ a, b, c },
            .ops = &.{.OP_2DROP},
            .expected_stack = &.{a},
        },
        .{
            .name = "2dup copies the top pair in order",
            .initial = &.{ a, b },
            .ops = &.{.OP_2DUP},
            .expected_stack = &.{ a, b, a, b },
        },
        .{
            .name = "3dup copies the top triple in order",
            .initial = &.{ a, b, c },
            .ops = &.{.OP_3DUP},
            .expected_stack = &.{ a, b, c, a, b, c },
        },
        .{
            .name = "2over copies the lower pair to the top",
            .initial = &.{ a, b, c, d },
            .ops = &.{.OP_2OVER},
            .expected_stack = &.{ a, b, c, d, a, b },
        },
        .{
            .name = "2rot rotates the deepest pair to the top",
            .initial = &.{ a, b, c, d, e, f },
            .ops = &.{.OP_2ROT},
            .expected_stack = &.{ c, d, e, f, a, b },
        },
        .{
            .name = "2swap exchanges the top two pairs",
            .initial = &.{ a, b, c, d },
            .ops = &.{.OP_2SWAP},
            .expected_stack = &.{ c, d, a, b },
        },
        .{
            .name = "ifdup duplicates a truthy element",
            .initial = &.{a},
            .ops = &.{.OP_IFDUP},
            .expected_stack = &.{ a, a },
        },
        .{
            .name = "ifdup leaves negative zero unduplicated",
            .initial = &.{negzero},
            .ops = &.{.OP_IFDUP},
            .expected_stack = &.{negzero},
        },
        .{
            .name = "ifdup leaves the empty vector unduplicated",
            .initial = &.{empty},
            .ops = &.{.OP_IFDUP},
            .expected_stack = &.{empty},
        },
        .{
            .name = "depth appends the current stack depth",
            .initial = &.{ a, b },
            .ops = &.{.OP_DEPTH},
            .expected_stack = &.{ a, b, depth_two },
        },
        .{
            .name = "drop removes the top item",
            .initial = &.{ a, b },
            .ops = &.{.OP_DROP},
            .expected_stack = &.{a},
        },
        .{
            .name = "dup copies the top item",
            .initial = &.{a},
            .ops = &.{.OP_DUP},
            .expected_stack = &.{ a, a },
        },
        .{
            .name = "nip removes the second item from the top",
            .initial = &.{ a, b },
            .ops = &.{.OP_NIP},
            .expected_stack = &.{b},
        },
        .{
            .name = "over copies the second item to the top",
            .initial = &.{ a, b },
            .ops = &.{.OP_OVER},
            .expected_stack = &.{ a, b, a },
        },
        .{
            .name = "rot moves the third item to the top",
            .initial = &.{ a, b, c },
            .ops = &.{.OP_ROT},
            .expected_stack = &.{ b, c, a },
        },
        .{
            .name = "swap exchanges the top two items",
            .initial = &.{ a, b },
            .ops = &.{.OP_SWAP},
            .expected_stack = &.{ b, a },
        },
        .{
            .name = "tuck copies the top item below the second item",
            .initial = &.{ a, b },
            .ops = &.{.OP_TUCK},
            .expected_stack = &.{ b, a, b },
        },
    };

    for (cases) |case| {
        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);

        for (case.initial) |item| {
            try appendEncodedPushForTest(allocator, &script_bytes, item);
        }
        for (case.ops) |op| {
            try script_bytes.append(allocator, @intFromEnum(op));
        }

        var state = try executeLockingScriptToStateForTest(allocator, script_bytes.items);
        defer state.deinit(allocator);

        try expectExactStackItems(state.stack.items, case.expected_stack);
        try expectExactStackItems(state.alt_stack.items, case.expected_alt_stack);
    }
}

test "engine stack opcodes fail at the exact underflow boundary" {
    const allocator = std.testing.allocator;

    const a = &[_]u8{0xaa};
    const b = &[_]u8{0xbb};
    const c = &[_]u8{0xcc};
    const d = &[_]u8{0xdd};
    const e = &[_]u8{0xee};

    const Case = struct {
        name: []const u8,
        initial: []const []const u8,
        ops: []const opcode.Opcode,
        expected_err: anyerror,
    };

    const cases = [_]Case{
        .{ .name = "toaltstack requires one item", .initial = &.{}, .ops = &.{.OP_TOALTSTACK}, .expected_err = error.StackUnderflow },
        .{ .name = "fromaltstack requires a hidden alt item", .initial = &.{}, .ops = &.{.OP_FROMALTSTACK}, .expected_err = error.AltStackUnderflow },
        .{ .name = "2drop requires two items", .initial = &.{a}, .ops = &.{.OP_2DROP}, .expected_err = error.StackUnderflow },
        .{ .name = "2dup requires two items", .initial = &.{a}, .ops = &.{.OP_2DUP}, .expected_err = error.StackUnderflow },
        .{ .name = "3dup requires three items", .initial = &.{ a, b }, .ops = &.{.OP_3DUP}, .expected_err = error.StackUnderflow },
        .{ .name = "2over requires four items", .initial = &.{ a, b, c }, .ops = &.{.OP_2OVER}, .expected_err = error.StackUnderflow },
        .{ .name = "2rot requires six items", .initial = &.{ a, b, c, d, e }, .ops = &.{.OP_2ROT}, .expected_err = error.StackUnderflow },
        .{ .name = "2swap requires four items", .initial = &.{ a, b, c }, .ops = &.{.OP_2SWAP}, .expected_err = error.StackUnderflow },
        .{ .name = "ifdup requires one item", .initial = &.{}, .ops = &.{.OP_IFDUP}, .expected_err = error.StackUnderflow },
        .{ .name = "drop requires one item", .initial = &.{}, .ops = &.{.OP_DROP}, .expected_err = error.StackUnderflow },
        .{ .name = "dup requires one item", .initial = &.{}, .ops = &.{.OP_DUP}, .expected_err = error.StackUnderflow },
        .{ .name = "nip requires two items", .initial = &.{a}, .ops = &.{.OP_NIP}, .expected_err = error.StackUnderflow },
        .{ .name = "over requires two items", .initial = &.{a}, .ops = &.{.OP_OVER}, .expected_err = error.StackUnderflow },
        .{ .name = "rot requires three items", .initial = &.{ a, b }, .ops = &.{.OP_ROT}, .expected_err = error.StackUnderflow },
        .{ .name = "swap requires two items", .initial = &.{a}, .ops = &.{.OP_SWAP}, .expected_err = error.StackUnderflow },
        .{ .name = "tuck requires two items", .initial = &.{a}, .ops = &.{.OP_TUCK}, .expected_err = error.StackUnderflow },
    };

    for (cases) |case| {
        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);

        for (case.initial) |item| {
            try appendEncodedPushForTest(allocator, &script_bytes, item);
        }
        for (case.ops) |op| {
            try script_bytes.append(allocator, @intFromEnum(op));
        }

        var state: ExecutionState = .{};
        defer state.deinit(allocator);
        try std.testing.expectError(case.expected_err, executeLockingScript(
            .{ .allocator = allocator },
            &state,
            Script.init(script_bytes.items),
        ));
    }
}

test "engine verifies 2-of-2 checksig ordering with checkmultisig" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();

    const locking_script_bytes = buildTwoOfTwoLockingScript(public_key_a, public_key_b);
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x55)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_a,
        p2pkh_spend.default_scope,
    );
    const sig_b = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_b,
        p2pkh_spend.default_scope,
    );

    const unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ sig_a, sig_b });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = false,
            .der_signatures = false,
        },
    }, unlocking_script, locking_script));

    const wrong_unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ sig_b, sig_a });
    defer allocator.free(wrong_unlocking_script.bytes);

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
    }, wrong_unlocking_script, locking_script)));
}

test "engine checkmultisig exits early before touching later invalid pubkeys" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    _ = try private_key_b.publicKey();

    var invalid_pubkey = @as([33]u8, @splat(0));
    invalid_pubkey[0] = 0x05;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        33,
    } ++ invalid_pubkey ++ [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x56)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_a,
        p2pkh_spend.default_scope,
    );
    const sig_b = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_b,
        p2pkh_spend.default_scope,
    );

    const unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ sig_a, sig_b });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .strict_encoding = true },
    }, unlocking_script, locking_script)));
}

test "engine checkmultisig errors on the first checked invalid pubkey under strict policy" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    _ = try private_key_b.publicKey();

    var invalid_pubkey = @as([33]u8, @splat(0));
    invalid_pubkey[0] = 0x05;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        33,
    } ++ invalid_pubkey ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x57)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_a,
        p2pkh_spend.default_scope,
    );
    const sig_b = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_b,
        p2pkh_spend.default_scope,
    );

    const unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ sig_a, sig_b });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig errors on the first checked malformed signature under strict policy" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();

    const locking_script_bytes = buildTwoOfTwoLockingScript(public_key_a, public_key_b);
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x58)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key_a,
        p2pkh_spend.default_scope,
    );

    const invalid_sig_bytes = [_]u8{@intCast(p2pkh_spend.default_scope)};
    const valid_sig_bytes = try sig_a.toChecksigFormat(allocator);
    defer allocator.free(valid_sig_bytes);

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const valid_push = try encodePushDataElement(allocator, valid_sig_bytes);
    defer allocator.free(valid_push);
    try unlocking_bytes.appendSlice(allocator, valid_push);
    const invalid_push = try encodePushDataElement(allocator, &invalid_sig_bytes);
    defer allocator.free(invalid_push);
    try unlocking_bytes.appendSlice(allocator, invalid_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = false,
            .der_signatures = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig not turns a malformed signature into true without dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x58)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const invalid_sig_bytes = [_]u8{@intCast(@import("../transaction/templates/p2pkh_spend.zig").default_scope)};

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const invalid_push = try encodePushDataElement(allocator, &invalid_sig_bytes);
    defer allocator.free(invalid_push);
    try unlocking_bytes.appendSlice(allocator, invalid_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .der_signatures = true, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig not treats an empty signature as false even with dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x59)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_0),
    });

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
    }, unlocking_script, locking_script));

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .der_signatures = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig treats a malformed signature as false without dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5a)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const invalid_sig_bytes = [_]u8{@intCast(@import("../transaction/templates/p2pkh_spend.zig").default_scope)};

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const invalid_push = try encodePushDataElement(allocator, &invalid_sig_bytes);
    defer allocator.free(invalid_push);
    try unlocking_bytes.appendSlice(allocator, invalid_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script)));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .der_signatures = true, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig treats an empty signature as false even with dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5b)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_0),
    });

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
    }, unlocking_script, locking_script)));

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .der_signatures = true,
        },
    }, unlocking_script, locking_script)));
}

test "engine checkmultisig ignores later hybrid pubkeys when an earlier key already satisfies the signature" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.bytes);
    const uncompressed = std_public_key.toUncompressedSec1();

    var hybrid_pubkey = uncompressed;
    hybrid_pubkey[0] = 0x06;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        65,
    } ++ hybrid_pubkey ++ [_]u8{
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x59)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key,
        p2pkh_spend.default_scope,
    );
    const unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{sig});
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig errors on the first checked hybrid pubkey under strict policy" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.bytes);
    const uncompressed = std_public_key.toUncompressedSec1();

    var hybrid_pubkey = uncompressed;
    hybrid_pubkey[0] = 0x06;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        65,
    } ++ hybrid_pubkey ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5a)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const sig = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key,
        p2pkh_spend.default_scope,
    );
    const unlocking_script = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{sig});
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig rejects illegal forkid under legacy strict policy" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5b)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key,
        @intCast(sighash.SigHashType.forkid | sighash.SigHashType.all),
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.IllegalForkId, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig not accepts a forkid signature when forkid mode is enabled" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5c)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const forkid_invalid_signature = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41 };

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const sig_push = try encodePushDataElement(allocator, &forkid_invalid_signature);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.IllegalForkId, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .enable_sighash_forkid = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig surfaces malformed signature before ordinary 2-of-3 failure" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        33,
    } ++ public_key.bytes ++ [_]u8{
        33,
    } ++ public_key.bytes ++ [_]u8{
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x5c)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const valid_sig = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_500,
        private_key,
        p2pkh_spend.default_scope,
    );
    const valid_sig_bytes = try valid_sig.toChecksigFormat(allocator);
    defer allocator.free(valid_sig_bytes);

    var invalid_sig_bytes = try allocator.dupe(u8, valid_sig_bytes);
    defer allocator.free(invalid_sig_bytes);
    invalid_sig_bytes[0] = 0x31;

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const valid_push = try encodePushDataElement(allocator, valid_sig_bytes);
    defer allocator.free(valid_push);
    try unlocking_bytes.appendSlice(allocator, valid_push);
    const invalid_push = try encodePushDataElement(allocator, invalid_sig_bytes);
    defer allocator.free(invalid_push);
    try unlocking_bytes.appendSlice(allocator, invalid_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = true,
        },
    }, unlocking_script, locking_script));
}

test "engine legacy checksig removes pushed signature copies from script code when legacy mode is enabled" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const script_code_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_DROP),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const script_code = Script.init(&script_code_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x77)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const scope = sighash.SigHashType.all;
    const digest = try sighash.digest(allocator, &tx, 0, script_code, 1_000, scope, true);

    const tx_signature = crypto.TxSignature{
        .der = try private_key.signDigest256(digest.bytes),
        .sighash_type = @truncate(scope),
    };
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    const checksig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(checksig_push);

    var locking_bytes: std.ArrayList(u8) = .empty;
    defer locking_bytes.deinit(allocator);
    try locking_bytes.appendSlice(allocator, checksig_push);
    try locking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_DROP));
    try locking_bytes.append(allocator, 33);
    try locking_bytes.appendSlice(allocator, &public_key.bytes);
    try locking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_CHECKSIG));
    const locking_script = Script.init(try locking_bytes.toOwnedSlice(allocator));
    defer allocator.free(locking_script.bytes);

    const unlocking_script = Script.init(checksig_push);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine enforces NULLDUMMY for checkmultisig when enabled" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x88)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const tx_signature = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_000,
        private_key,
        p2pkh_spend.default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.NullDummy, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .null_dummy = true, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .null_dummy = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine multisig nullfail only trips on non-empty failing signatures" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x91)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const tx_signature = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_000,
        private_key,
        p2pkh_spend.default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var failing_unlocking_bytes: std.ArrayList(u8) = .empty;
    defer failing_unlocking_bytes.deinit(allocator);
    try failing_unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    try failing_unlocking_bytes.appendSlice(allocator, sig_push);
    const failing_unlocking_script = Script.init(try failing_unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(failing_unlocking_script.bytes);

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_fail = false, .der_signatures = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, failing_unlocking_script, locking_script)));

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_fail = true, .der_signatures = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, failing_unlocking_script, locking_script));

    const empty_unlocking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_0),
    });

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_fail = true, .der_signatures = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, empty_unlocking_script, locking_script)));
}

test "engine multisig nullfail scans later signatures after checkmultisig-not failure" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x92)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const der_like_invalid_signature = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01 };

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const sig_push = try encodePushDataElement(allocator, &der_like_invalid_signature);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .der_signatures = true, .null_fail = false, .enable_sighash_forkid = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .der_signatures = true, .null_fail = true, .enable_sighash_forkid = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine multisig nullfail ignores a nonzero dummy when nulldummy is disabled" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x93)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_0),
    });

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .null_fail = true,
            .null_dummy = false,
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine multisig checks nullfail before nulldummy" {
    // The node raises NULLFAIL while it cleans up the arguments and checks the
    // dummy after (script_interpreter.cpp:1626-1648).
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x92)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");
    const tx_signature = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        locking_script,
        1_000,
        private_key,
        p2pkh_spend.default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_dummy = true, .null_fail = true, .der_signatures = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig not ignores nonzero dummy under nullfail when nulldummy is disabled" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x94)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_0),
    });

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.der_signatures = true;
    flags.null_fail = true;
    flags.null_dummy = false;

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = flags,
    }, unlocking_script, locking_script));

    flags.null_dummy = true;
    try std.testing.expectError(error.NullDummy, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = flags,
    }, unlocking_script, locking_script));
}

test "engine checkmultisig not reports nullfail before false, and before nulldummy" {
    // node vector sig/multisig-nullfail-before-nulldummy-v1
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x95)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = .{ .bytes = &[_]u8{0x6a} },
            },
        },
        .lock_time = 0,
    };

    const nonempty_invalid_signature = [_]u8{
        0x30,                                                                        0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01,
        @intCast(@import("../transaction/templates/p2pkh_spend.zig").default_scope),
    };

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const malformed_push = try encodePushDataElement(allocator, &nonempty_invalid_signature);
    defer allocator.free(malformed_push);
    try unlocking_bytes.appendSlice(allocator, malformed_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.der_signatures = true;
    flags.null_fail = true;
    flags.null_dummy = false;

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = flags,
    }, unlocking_script, locking_script));

    flags.null_dummy = true;
    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = flags,
    }, unlocking_script, locking_script));
}

test "engine allows more than 20 multisig pubkeys after genesis" {
    const allocator = std.testing.allocator;

    var script_bytes: std.ArrayList(u8) = .empty;
    defer script_bytes.deinit(allocator);

    try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    for (0..21) |index| {
        try script_bytes.append(allocator, 0x01);
        try script_bytes.append(allocator, @intCast(index + 1));
    }
    try script_bytes.append(allocator, 0x01);
    try script_bytes.append(allocator, 21);
    try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG));

    const script = Script.init(try script_bytes.toOwnedSlice(allocator));
    defer allocator.free(script.bytes);

    var result = try executeScript(.{
        .allocator = allocator,
    }, script);
    defer result.deinit(allocator);

    try std.testing.expect(result.success);

    try std.testing.expectError(error.InvalidMultisigKeyCount, executeScript(.{
        .allocator = allocator,
        .flags = .{ .utxo_after_genesis = false, .utxo_after_chronicle = false },
    }, script));
}

test "engine can require push-only unlocking scripts" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.SigPushOnly, verifyScripts(.{
        .allocator = allocator,
        .flags = .{ .sig_push_only = true },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_DUP),
    }), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_EQUAL),
    })));
}

test "engine can enforce minimal push encodings only on executed branches" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        0x01, 0x01,
    })));

    var result = try executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_PUSHDATA1),
        0x01,
        0x01,
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_1),
    }));
    defer result.deinit(allocator);

    try std.testing.expect(result.success);
}

test "engine enforces minimal numeric encoding at arithmetic opcode boundaries" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        0x03,                             0xFF,                               0x00, 0x00,
        @intFromEnum(opcode.Opcode.OP_2), @intFromEnum(opcode.Opcode.OP_MUL),
    })));

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        0x02,                               0x00,                                0x00,
        @intFromEnum(opcode.Opcode.OP_NOT), @intFromEnum(opcode.Opcode.OP_DROP), @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine enforces minimal numeric encoding for stack index opcodes" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        0x02,
        0x00,
        0x00,
        @intFromEnum(opcode.Opcode.OP_PICK),
        @intFromEnum(opcode.Opcode.OP_DROP),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .flags = .{ .minimal_data = true },
    }, Script.init(&[_]u8{
        0x02,                                0x00,                                0x00,
        @intFromEnum(opcode.Opcode.OP_1ADD), @intFromEnum(opcode.Opcode.OP_DROP), @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine can require a clean final stack" {
    const allocator = std.testing.allocator;

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{}), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.CleanStack, verifyScripts(.{
        .allocator = allocator,
        .flags = .{ .clean_stack = true, .p2sh = true },
    }, Script.init(&[_]u8{}), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    // The node refuses CLEANSTACK without P2SH (SCRIPT_ERR_INVALID_FLAGS).
    try std.testing.expectError(error.InvalidFlags, verifyScripts(.{
        .allocator = allocator,
        .flags = .{ .clean_stack = true, .p2sh = false },
    }, Script.init(&[_]u8{}), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine matches the go-sdk nop/codeseparator sanity row" {
    const allocator = std.testing.allocator;

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .flags = .{ .strict_encoding = true, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_NOP),
    }), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine surfaces malformed control flow and bounds errors" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_ENDIF)})));

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.InvalidSplitPosition, executeScript(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{
        0x02,                             0xaa,                                 0xbb,
        @intFromEnum(opcode.Opcode.OP_3), @intFromEnum(opcode.Opcode.OP_SPLIT),
    })));
}

test "engine byte and splice ops preserve exact boundary semantics" {
    const allocator = std.testing.allocator;

    var cat_script: std.ArrayList(u8) = .empty;
    defer cat_script.deinit(allocator);
    try appendEncodedPushForTest(allocator, &cat_script, "ab");
    try appendEncodedPushForTest(allocator, &cat_script, "cd");
    try cat_script.append(allocator, @intFromEnum(opcode.Opcode.OP_CAT));

    var cat_state = try executeLockingScriptToStateForTest(allocator, cat_script.items);
    defer cat_state.deinit(allocator);
    try expectExactStackItems(cat_state.stack.items, &.{"abcd"});

    var split_at_zero_script: std.ArrayList(u8) = .empty;
    defer split_at_zero_script.deinit(allocator);
    try appendEncodedPushForTest(allocator, &split_at_zero_script, "abc");
    try split_at_zero_script.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    try split_at_zero_script.append(allocator, @intFromEnum(opcode.Opcode.OP_SPLIT));

    var split_at_zero_state = try executeLockingScriptToStateForTest(allocator, split_at_zero_script.items);
    defer split_at_zero_state.deinit(allocator);
    try expectExactStackItems(split_at_zero_state.stack.items, &.{ "", "abc" });

    var split_at_len_script: std.ArrayList(u8) = .empty;
    defer split_at_len_script.deinit(allocator);
    try appendEncodedPushForTest(allocator, &split_at_len_script, "abc");
    try split_at_len_script.append(allocator, @intFromEnum(opcode.Opcode.OP_3));
    try split_at_len_script.append(allocator, @intFromEnum(opcode.Opcode.OP_SPLIT));

    var split_at_len_state = try executeLockingScriptToStateForTest(allocator, split_at_len_script.items);
    defer split_at_len_state.deinit(allocator);
    try expectExactStackItems(split_at_len_state.stack.items, &.{ "abc", "" });
}

test "engine numeric ops keep division modulo and range semantics exact" {
    const allocator = std.testing.allocator;

    const div_cases = [_]struct {
        name: []const u8,
        left: i128,
        right: i128,
        expected: i128,
    }{
        .{ .name = "division truncates positive operands toward zero", .left = 7, .right = 3, .expected = 2 },
        .{ .name = "division truncates negative left operand toward zero", .left = -7, .right = 3, .expected = -2 },
        .{ .name = "division truncates negative right operand toward zero", .left = 7, .right = -3, .expected = -2 },
        .{ .name = "division truncates two negative operands toward zero", .left = -7, .right = -3, .expected = 2 },
    };

    for (div_cases) |case| {
        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);
        try appendScriptNumPushForTest(allocator, &script_bytes, case.left);
        try appendScriptNumPushForTest(allocator, &script_bytes, case.right);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_DIV));

        var state = try executeLockingScriptToStateForTest(allocator, script_bytes.items);
        defer state.deinit(allocator);
        const expected = try encodeScriptNumBytesForTest(allocator, case.expected);
        defer allocator.free(expected);
        try expectExactStackItems(state.stack.items, &.{expected});
    }

    const mod_cases = [_]struct {
        name: []const u8,
        left: i128,
        right: i128,
        expected: i128,
    }{
        .{ .name = "mod keeps positive remainder", .left = 7, .right = 3, .expected = 1 },
        .{ .name = "mod keeps left-hand sign for negative dividend", .left = -7, .right = 3, .expected = -1 },
        .{ .name = "mod ignores negative divisor sign", .left = 7, .right = -3, .expected = 1 },
        .{ .name = "mod keeps left-hand sign when both operands are negative", .left = -7, .right = -3, .expected = -1 },
    };

    for (mod_cases) |case| {
        var script_bytes: std.ArrayList(u8) = .empty;
        defer script_bytes.deinit(allocator);
        try appendScriptNumPushForTest(allocator, &script_bytes, case.left);
        try appendScriptNumPushForTest(allocator, &script_bytes, case.right);
        try script_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_MOD));

        var state = try executeLockingScriptToStateForTest(allocator, script_bytes.items);
        defer state.deinit(allocator);
        const expected = try encodeScriptNumBytesForTest(allocator, case.expected);
        defer allocator.free(expected);
        try expectExactStackItems(state.stack.items, &.{expected});
    }

    var min_script: std.ArrayList(u8) = .empty;
    defer min_script.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &min_script, -5);
    try appendScriptNumPushForTest(allocator, &min_script, 2);
    try min_script.append(allocator, @intFromEnum(opcode.Opcode.OP_MIN));
    var min_state = try executeLockingScriptToStateForTest(allocator, min_script.items);
    defer min_state.deinit(allocator);
    const min_expected = try encodeScriptNumBytesForTest(allocator, -5);
    defer allocator.free(min_expected);
    try expectExactStackItems(min_state.stack.items, &.{min_expected});

    var max_script: std.ArrayList(u8) = .empty;
    defer max_script.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &max_script, -5);
    try appendScriptNumPushForTest(allocator, &max_script, 2);
    try max_script.append(allocator, @intFromEnum(opcode.Opcode.OP_MAX));
    var max_state = try executeLockingScriptToStateForTest(allocator, max_script.items);
    defer max_state.deinit(allocator);
    const max_expected = try encodeScriptNumBytesForTest(allocator, 2);
    defer allocator.free(max_expected);
    try expectExactStackItems(max_state.stack.items, &.{max_expected});

    var within_inclusive_lower: std.ArrayList(u8) = .empty;
    defer within_inclusive_lower.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 3);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 3);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 5);
    try within_inclusive_lower.append(allocator, @intFromEnum(opcode.Opcode.OP_WITHIN));
    var within_inclusive_lower_state = try executeLockingScriptToStateForTest(allocator, within_inclusive_lower.items);
    defer within_inclusive_lower_state.deinit(allocator);
    try expectExactStackItems(within_inclusive_lower_state.stack.items, &.{&[_]u8{0x01}});

    var within_exclusive_upper: std.ArrayList(u8) = .empty;
    defer within_exclusive_upper.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &within_exclusive_upper, 5);
    try appendScriptNumPushForTest(allocator, &within_exclusive_upper, 3);
    try appendScriptNumPushForTest(allocator, &within_exclusive_upper, 5);
    try within_exclusive_upper.append(allocator, @intFromEnum(opcode.Opcode.OP_WITHIN));
    var within_exclusive_upper_state = try executeLockingScriptToStateForTest(allocator, within_exclusive_upper.items);
    defer within_exclusive_upper_state.deinit(allocator);
    try expectExactStackItems(within_exclusive_upper_state.stack.items, &.{""});
}

test "engine treats OP_RETURN as post-genesis early success at top level" {
    const allocator = std.testing.allocator;

    var result = try executeScript(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    }));
    defer result.deinit(allocator);

    try std.testing.expect(result.success);

    var false_result = try executeScript(.{
        .allocator = allocator,
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    }));
    defer false_result.deinit(allocator);

    try std.testing.expect(!false_result.success);

    try std.testing.expectError(error.ReturnEncountered, executeScript(.{
        .allocator = allocator,
        .flags = .{ .utxo_after_genesis = false, .utxo_after_chronicle = false },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
    })));
}

test "engine matches go top-level op_return tail handling rows" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.ReturnEncountered, executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0)),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        @intFromEnum(opcode.Opcode.OP_IF),
    })));

    var return_if_result = try executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        @intFromEnum(opcode.Opcode.OP_IF),
    }));
    defer return_if_result.deinit(allocator);
    try std.testing.expect(return_if_result.success);

    try std.testing.expectError(error.ReturnEncountered, executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0)),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    })));

    var return_bad_opcode_result = try executeScript(.{
        .allocator = allocator,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    }));
    defer return_bad_opcode_result.deinit(allocator);
    try std.testing.expect(return_bad_opcode_result.success);
}

test "engine enforces the pre-Genesis op and stack limits" {
    const allocator = std.testing.allocator;
    const pre_genesis = try ExecutionFlags.fromNodeWord(0);

    var ops: [502]u8 = @splat(@intFromEnum(opcode.Opcode.OP_NOP));
    ops[0] = @intFromEnum(opcode.Opcode.OP_1);
    var at_limit = try executeScript(.{ .allocator = allocator, .flags = pre_genesis }, Script.init(ops[0..501]));
    defer at_limit.deinit(allocator);
    try std.testing.expect(at_limit.success);
    try std.testing.expectError(error.OpCountLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&ops)));

    const ones: [1001]u8 = @splat(@intFromEnum(opcode.Opcode.OP_1));
    var thousand = try executeScript(.{ .allocator = allocator, .flags = pre_genesis }, Script.init(ones[0..1000]));
    defer thousand.deinit(allocator);
    try std.testing.expect(thousand.success);
    try std.testing.expectError(error.StackSizeLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&ones)));

    // After Genesis the node has neither limit under consensus.
    var unlimited = try executeScript(.{ .allocator = allocator }, Script.init(&ones));
    defer unlimited.deinit(allocator);
    try std.testing.expect(unlimited.success);
}

test "engine enforces the pre-Genesis script, element and number length limits" {
    const allocator = std.testing.allocator;
    const pre_genesis = try ExecutionFlags.fromNodeWord(0);

    const big_script: [10_001]u8 = @splat(@intFromEnum(opcode.Opcode.OP_1));
    try std.testing.expectError(error.ScriptTooBig, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&big_script)));

    var push_521 = [_]u8{ @intFromEnum(opcode.Opcode.OP_PUSHDATA2), 0x09, 0x02 } ++ @as([521]u8, @splat(0xaa));
    try std.testing.expectError(error.ElementTooBig, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&push_521)));
    // The node checks the push size of every push before Genesis, executed or not.
    const untaken = [_]u8{ @intFromEnum(opcode.Opcode.OP_0), @intFromEnum(opcode.Opcode.OP_IF) } ++ push_521 ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_ENDIF), @intFromEnum(opcode.Opcode.OP_1) };
    try std.testing.expectError(error.ElementTooBig, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&untaken)));
    push_521[1] = 0x08; // 520 bytes is allowed.
    var push_520 = try executeScript(.{ .allocator = allocator, .flags = pre_genesis }, Script.init(push_521[0 .. push_521.len - 1]));
    defer push_520.deinit(allocator);
    try std.testing.expect(push_520.success);

    try std.testing.expectError(error.NumberTooBig, executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&[_]u8{
        0x05,                                0x00, 0x00, 0x00, 0x80, 0x00,
        @intFromEnum(opcode.Opcode.OP_1ADD),
    })));

    // BIN2NUM's operand is not limited, its result is.
    var bin2num_result = try executeScript(.{
        .allocator = allocator,
        .flags = pre_genesis,
    }, Script.init(&[_]u8{
        0x05,                                   0x01,                             0x00,                                 0x00, 0x00, 0x00,
        @intFromEnum(opcode.Opcode.OP_BIN2NUM), @intFromEnum(opcode.Opcode.OP_1), @intFromEnum(opcode.Opcode.OP_EQUAL),
    }));
    defer bin2num_result.deinit(allocator);
    try std.testing.expect(bin2num_result.success);
}

test "engine verifies p2pkh end to end through checksig" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.bytes);
    const previous_locking_script_bytes = @import("templates/p2pkh.zig").encode(pubkey_hash);
    const previous_locking_script = Script.init(&previous_locking_script_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x33)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = try @import("../transaction/templates/p2pkh_spend.zig").signAndBuildUnlockingScript(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
    );
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
    }, unlocking_script, previous_locking_script));

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 999,
    }, unlocking_script, previous_locking_script)));

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_fail = true, .der_signatures = false, .low_s = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, previous_locking_script));
}

test "engine treats malformed pubkeys as false unless strict encoding is enabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const previous_locking_script = Script.init(&locking_script_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x22)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &public_key.bytes);
    defer allocator.free(pubkey_push);

    var malformed_unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(malformed_unlocking);
    @memcpy(malformed_unlocking[0..sig_push.len], sig_push);
    @memcpy(malformed_unlocking[sig_push.len..], pubkey_push);
    malformed_unlocking[sig_push.len + 1] = 0x05;

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false },
    }, Script.init(malformed_unlocking), previous_locking_script)));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = true },
    }, Script.init(malformed_unlocking), previous_locking_script));
}

test "engine treats malformed DER signatures as false unless DER policy is enabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const previous_locking_script = Script.init(&locking_script_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x23)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &public_key.bytes);
    defer allocator.free(pubkey_push);

    var malformed_unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(malformed_unlocking);
    @memcpy(malformed_unlocking[0..sig_push.len], sig_push);
    @memcpy(malformed_unlocking[sig_push.len..], pubkey_push);
    malformed_unlocking[1] = 0x31;

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(malformed_unlocking), previous_locking_script)));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = true, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(malformed_unlocking), previous_locking_script));
}

test "engine checksig accepts a multi-byte sighash encoding when dersig is disabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x23)) },
                    .index = 2,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        // Without the FORKID flag the node hashes even 0x41 with the original
        // digest; sign with ALL so the signature is over that digest.
        sighash.SigHashType.all,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var multi_byte_sighash = try allocator.alloc(u8, checksig_bytes.len + 1);
    defer allocator.free(multi_byte_sighash);
    @memcpy(multi_byte_sighash[0 .. checksig_bytes.len - 1], checksig_bytes[0 .. checksig_bytes.len - 1]);
    multi_byte_sighash[checksig_bytes.len - 1] = 0x01;
    multi_byte_sighash[checksig_bytes.len] = checksig_bytes[checksig_bytes.len - 1];

    const sig_push = try encodePushDataElement(allocator, multi_byte_sighash);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &public_key.bytes);
    defer allocator.free(pubkey_push);

    var unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(unlocking);
    @memcpy(unlocking[0..sig_push.len], sig_push);
    @memcpy(unlocking[sig_push.len..], pubkey_push);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = true, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine checksig accepts a valid hybrid pubkey when strict encoding is disabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.bytes);
    const uncompressed = std_public_key.toUncompressedSec1();

    var hybrid_pubkey = uncompressed;
    hybrid_pubkey[0] = if ((hybrid_pubkey[64] & 1) != 0) 0x07 else 0x06;

    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x24)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        // Without the FORKID flag the node hashes even 0x41 with the original
        // digest; sign with ALL so the signature is over that digest.
        sighash.SigHashType.all,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &hybrid_pubkey);
    defer allocator.free(pubkey_push);

    var unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(unlocking);
    @memcpy(unlocking[0..sig_push.len], sig_push);
    @memcpy(unlocking[sig_push.len..], pubkey_push);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = true, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine checksig not treats an invalid hybrid pubkey as false unless strict encoding is enabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.bytes);
    const uncompressed = std_public_key.toUncompressedSec1();

    var invalid_hybrid_pubkey = uncompressed;
    invalid_hybrid_pubkey[0] = if ((invalid_hybrid_pubkey[64] & 1) != 0) 0x06 else 0x07;

    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x25)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        previous_locking_script,
        1_000,
        private_key,
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
    );
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &invalid_hybrid_pubkey);
    defer allocator.free(pubkey_push);

    var unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(unlocking);
    @memcpy(unlocking[0..sig_push.len], sig_push);
    @memcpy(unlocking[sig_push.len..], pubkey_push);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = true, .der_signatures = false, .low_s = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine rejects missing forkid when forkid mode is enabled" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.IllegalForkId, checkHashTypeOf(.{
        .allocator = allocator,
    }, @intCast(sighash.SigHashType.all)));

    try checkHashTypeOf(.{
        .allocator = allocator,
    }, @intCast(sighash.SigHashType.all | sighash.SigHashType.forkid));
}

test "engine checksig not accepts a forkid signature when forkid mode is enabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x26)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const forkid_invalid_signature = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41 };
    const sig_push = try encodePushDataElement(allocator, &forkid_invalid_signature);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &public_key.bytes);
    defer allocator.free(pubkey_push);

    var unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(unlocking);
    @memcpy(unlocking[0..sig_push.len], sig_push);
    @memcpy(unlocking[sig_push.len..], pubkey_push);

    try std.testing.expectError(error.IllegalForkId, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = true,
            .enable_sighash_forkid = false,
        },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .enable_sighash_forkid = true,
        },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine checksig not matches go malformed-signature dersig matrix" {
    const allocator = std.testing.allocator;

    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x27)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const cases = [_]struct {
        name: []const u8,
        payload: []const u8,
    }{
        .{
            .name = "overly long signature",
            .payload = &(@as([74]u8, @splat(0))),
        },
        .{
            .name = "missing s",
            .payload = &[_]u8{
                0x30, 0x22, 0x02, 0x20,
            } ++ (@as([32]u8, @splat(0x00))),
        },
        .{
            .name = "non-integer r",
            .payload = &[_]u8{
                0x30, 0x24,
                0x03, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x01,
            },
        },
        .{
            .name = "zero-length s",
            .payload = &[_]u8{
                0x30, 0x14,
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x02, 0x00, 0x01,
            },
        },
        .{
            .name = "negative s",
            .payload = &[_]u8{
                0x30, 0x24,
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x02, 0x10, 0x87,
            } ++ (@as([15]u8, @splat(0x77))) ++ [_]u8{
                0x01,
            },
        },
        .{
            .name = "invalid s length",
            .payload = &[_]u8{
                0x30, 0x24,
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x02, 0x0a,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x01,
            },
        },
        .{
            .name = "non-integer s",
            .payload = &[_]u8{
                0x30, 0x24,
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x03, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x01,
            },
        },
        .{
            .name = "zero-length r",
            .payload = &[_]u8{
                0x30, 0x14,
                0x02, 0x00,
                0x02, 0x10,
            } ++ (@as([16]u8, @splat(0x77))) ++ [_]u8{
                0x01,
            },
        },
    };

    inline for (cases) |case| {
        const unlocking_bytes = try encodePushDataElement(allocator, case.payload);
        defer allocator.free(unlocking_bytes);
        const unlocking_script = Script.init(unlocking_bytes);

        var relaxed_flags = (try ExecutionFlags.fromNodeWord(0));
        relaxed_flags.strict_encoding = false;
        relaxed_flags.der_signatures = false;

        try std.testing.expect(try verifyScripts(.{
            .allocator = allocator,
            .tx = &tx,
            .input_index = 0,
            .previous_locking_script = previous_locking_script,
            .previous_satoshis = 1_000,
            .flags = relaxed_flags,
        }, unlocking_script, previous_locking_script));

        var dersig_flags = (try ExecutionFlags.fromNodeWord(0));
        dersig_flags.strict_encoding = false;
        dersig_flags.der_signatures = true;

        try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
            .allocator = allocator,
            .tx = &tx,
            .input_index = 0,
            .previous_locking_script = previous_locking_script,
            .previous_satoshis = 1_000,
            .flags = dersig_flags,
        }, unlocking_script, previous_locking_script));
    }
}

test "engine checksig not matches go invalid sighash-type row in legacy mode" {
    const allocator = std.testing.allocator;
    const previous_locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    });

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x28)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 900,
                .locking_script = previous_locking_script,
            },
        },
        .lock_time = 0,
    };

    const invalid_sighash_signature = [_]u8{
        0x30, 0x44,
        0x02, 0x20,
        0x74, 0x09,
        0xb5, 0xb3,
        0x20, 0x29,
        0x6e, 0x5e,
        0x21, 0x36,
        0xa7, 0xb2,
        0x81, 0xa7,
        0xf8, 0x03,
        0x02, 0x8c,
        0xa4, 0xca,
        0x44, 0xe2,
        0xb8, 0x3e,
        0xeb, 0xd4,
        0x69, 0x32,
        0x67, 0x77,
        0x25, 0xde,
        0x02, 0x20,
        0x2d, 0x4e,
        0xea, 0x1c,
        0x8d, 0x3c,
        0x98, 0xe6,
        0xf4, 0x26,
        0x14, 0xf5,
        0x47, 0x64,
        0xe6, 0xe5,
        0xe6, 0x54,
        0x2e, 0x21,
        0x3e, 0xb4,
        0xd0, 0x79,
        0x73, 0x7e,
        0x9a, 0x8b,
        0x6e, 0x98,
        0x12, 0xec,
        0x05,
    };
    const uncompressed_pubkey = [_]u8{
        0x04,
        0x82,
        0x82,
        0x26,
        0x32,
        0x12,
        0xc6,
        0x09,
        0xd9,
        0xea,
        0x2a,
        0x6e,
        0x3e,
        0x17,
        0x2d,
        0xe2,
        0x38,
        0xd8,
        0xc3,
        0x9c,
        0xab,
        0xd5,
        0xac,
        0x1c,
        0xa1,
        0x06,
        0x46,
        0xe2,
        0x3f,
        0xd5,
        0xf5,
        0x15,
        0x08,
        0x11,
        0xf8,
        0xa8,
        0x09,
        0x85,
        0x57,
        0xdf,
        0xe4,
        0x5e,
        0x82,
        0x56,
        0xe8,
        0x30,
        0xb6,
        0x0a,
        0xce,
        0x62,
        0xd6,
        0x13,
        0xac,
        0x2f,
        0x7b,
        0x17,
        0xbe,
        0xd3,
        0x1b,
        0x6e,
        0xaf,
        0xf6,
        0xe2,
        0x6c,
        0xaf,
    };

    const sig_push = try encodePushDataElement(allocator, &invalid_sighash_signature);
    defer allocator.free(sig_push);
    const pubkey_push = try encodePushDataElement(allocator, &uncompressed_pubkey);
    defer allocator.free(pubkey_push);

    var unlocking = try allocator.alloc(u8, sig_push.len + pubkey_push.len);
    defer allocator.free(unlocking);
    @memcpy(unlocking[0..sig_push.len], sig_push);
    @memcpy(unlocking[sig_push.len..], pubkey_push);
    const unlocking_script = Script.init(unlocking);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = false,
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, previous_locking_script));

    try std.testing.expectError(error.InvalidSigHashType, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = true,
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, previous_locking_script));
}

/// checkSignatureEncoding for a minimal strict-DER signature with `hash_type`.
fn checkHashTypeOf(ctx: ExecutionContext, hash_type: u8) Error!void {
    return checkSignatureEncoding(ctx, &[_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, hash_type });
}

test "engine checks the hash type as the node's CheckSignatureEncoding does" {
    const allocator = std.testing.allocator;
    const legacy: ExecutionFlags = .{ .enable_sighash_forkid = false, .strict_encoding = true, .chronicle = false };

    // isDefined masks CHRONICLE: 0x21 is defined; 0x24 and 0x20 are not.
    try std.testing.expectError(error.InvalidSigHashType, checkHashTypeOf(.{ .allocator = allocator, .flags = legacy }, 0x24));
    try std.testing.expectError(error.InvalidSigHashType, checkHashTypeOf(.{ .allocator = allocator, .flags = legacy }, 0x20));
    // SIGHASH_CHRONICLE without the CHRONICLE flag, then allowed with it.
    try std.testing.expectError(error.IllegalChronicle, checkHashTypeOf(.{ .allocator = allocator, .flags = legacy }, 0x21));
    try checkHashTypeOf(.{ .allocator = allocator, .flags = .{ .enable_sighash_forkid = false, .strict_encoding = true, .chronicle = true } }, 0x21);
    // ILLEGAL_FORKID comes before ILLEGAL_CHRONICLE.
    try std.testing.expectError(error.IllegalForkId, checkHashTypeOf(.{ .allocator = allocator, .flags = legacy }, 0x61));
    // Under FORKID: ILLEGAL_CHRONICLE before MUST_USE_FORKID; 0x61 is allowed after Chronicle.
    try std.testing.expectError(error.IllegalChronicle, checkHashTypeOf(.{ .allocator = allocator, .flags = .{ .chronicle = false } }, 0x21));
    try std.testing.expectError(error.IllegalForkId, checkHashTypeOf(.{ .allocator = allocator, .flags = .{ .chronicle = true } }, 0x21));
    try checkHashTypeOf(.{ .allocator = allocator, .flags = .{ .chronicle = true } }, 0x61);
    // Without STRICTENC or FORKID the hash type is not checked.
    try checkHashTypeOf(.{ .allocator = allocator, .flags = .{ .strict_encoding = false, .enable_sighash_forkid = false } }, 0x24);
}

test "engine can disable forkid mode explicitly for legacy sighash policy" {
    const allocator = std.testing.allocator;

    try checkHashTypeOf(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .strict_encoding = true,
        },
    }, @intCast(sighash.SigHashType.all));

    try std.testing.expectError(error.IllegalForkId, checkHashTypeOf(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .strict_encoding = true,
        },
    }, @intCast(sighash.SigHashType.all | sighash.SigHashType.forkid)));
}

test "engine can enforce low-S policy on DER signatures" {
    const allocator = std.testing.allocator;
    const high_s_der = [_]u8{
        0x30, 0x25,
        0x02, 0x01,
        0x01, 0x02,
        0x20, 0x7f,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0x5d,
        0x57, 0x6e,
        0x73, 0x57,
        0xa4, 0x50,
        0x1d, 0xdf,
        0xe9, 0x2f,
        0x46, 0x68,
        0x1b, 0x20,
        0xa1,
    };

    try checkSignatureEncoding(.{
        .allocator = allocator,
        .flags = .{ .strict_encoding = false, .low_s = false },
    }, &(high_s_der ++ [_]u8{0x41}));
    try std.testing.expectError(error.HighS, checkSignatureEncoding(.{
        .allocator = allocator,
        .flags = .{ .strict_encoding = false, .low_s = true },
    }, &(high_s_der ++ [_]u8{0x41})));
}

test "engine checkmultisig not enforces low-S policy" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x71)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 1_200,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const high_s_der = [_]u8{
        0x30, 0x25,
        0x02, 0x01,
        0x01, 0x02,
        0x20, 0x7f,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0xff,
        0xff, 0x5d,
        0x57, 0x6e,
        0x73, 0x57,
        0xa4, 0x50,
        0x1d, 0xdf,
        0xe9, 0x2f,
        0x46, 0x68,
        0x1b, 0x20,
        0xa1,
    };
    const high_s_signature = crypto.TxSignature{
        .der = try crypto.signature.DerSignature.fromDer(&high_s_der),
        .sighash_type = @intCast(sighash.SigHashType.all),
    };
    const checksig_bytes = try high_s_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    var unlocking_bytes: std.ArrayList(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    const sig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(sig_push);
    try unlocking_bytes.appendSlice(allocator, sig_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .strict_encoding = false, .low_s = false, .enable_sighash_forkid = false, .der_signatures = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.HighS, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{ .strict_encoding = false, .low_s = true, .enable_sighash_forkid = false, .der_signatures = false, .null_fail = false, .sig_push_only = false, .chronicle = false },
    }, unlocking_script, locking_script));
}

test "engine honors op_codeseparator in checksig subscript" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.bytes);
    const p2pkh_script = @import("templates/p2pkh.zig").encode(pubkey_hash);

    var locking_script_bytes: [1 + p2pkh_script.len]u8 = undefined;
    locking_script_bytes[0] = @intFromEnum(opcode.Opcode.OP_CODESEPARATOR);
    @memcpy(locking_script_bytes[1..], &p2pkh_script);
    const locking_script = Script.init(&locking_script_bytes);
    const signing_subscript = Script.init(locking_script_bytes[1..]);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x44)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const unlocking_script = try @import("../transaction/templates/p2pkh_spend.zig").signAndBuildUnlockingScript(
        allocator,
        &tx,
        0,
        signing_subscript,
        700,
        private_key,
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
    );
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
    }, unlocking_script, locking_script));
}

test "engine ignores codeseparator in an unexecuted legacy branch" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const signing_subscript_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        33,
    } ++ public_key.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const signing_subscript = Script.init(&signing_subscript_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x54)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const tx_signature = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        signing_subscript,
        700,
        private_key,
        legacy_scope,
    );
    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{tx_signature});
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine honors chained legacy codeseparator signing boundaries" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_a = Script.init(&subscript_a_bytes);
    const subscript_b = Script.init(&subscript_b_bytes);
    const subscript_c = Script.init(&subscript_c_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x63)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_a,
        legacy_scope,
    );
    const sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_b,
        legacy_scope,
    );
    const sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_c,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        sig_b,
        sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));

    const wrong_sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_b,
        legacy_scope,
    );
    const wrong_unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        wrong_sig_b,
        sig_a,
    });
    defer allocator.free(wrong_unlocking_script.bytes);

    try std.testing.expect(!(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, wrong_unlocking_script, locking_script)));
}

test "engine codeseparator wrong final signature yields a clean false result" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_a = Script.init(&subscript_a_bytes);
    const subscript_b = Script.init(&subscript_b_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x64)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_a,
        legacy_scope,
    );
    const sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_b,
        legacy_scope,
    );
    const wrong_sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        wrong_sig_c,
        sig_b,
        sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    var state = try runUnlockAndLock(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script);
    defer state.deinit(allocator);

    try std.testing.expect(state.stack.items.len > 0);
    try std.testing.expect(!isTruthy(state.stack.items[state.stack.items.len - 1]));
}

test "engine codeseparator wrong middle signature fails at checksigverify" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_a = Script.init(&subscript_a_bytes);
    const subscript_c = Script.init(&subscript_c_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x65)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_a,
        legacy_scope,
    );
    const wrong_sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_b,
        legacy_scope,
    );
    const sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_c,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        wrong_sig_b,
        sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.VerifyFailed, runUnlockAndLock(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine codeseparator can ignore a leading verified prelude in legacy mode" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_VERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_a = Script.init(&subscript_a_bytes);
    const subscript_b = Script.init(&subscript_b_bytes);
    const subscript_c = Script.init(&subscript_c_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x66)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_a,
        legacy_scope,
    );
    const sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_b,
        legacy_scope,
    );
    const sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_c,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        sig_b,
        sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine codeseparator can isolate middle prelude to the final signature in legacy mode" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_VERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_VERIFY),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_a = Script.init(&subscript_a_bytes);
    const subscript_b = Script.init(&subscript_b_bytes);
    const subscript_c = Script.init(&subscript_c_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x67)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_a,
        700,
        private_key_a,
        legacy_scope,
    );
    const sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_b,
        legacy_scope,
    );
    const sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_c,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        sig_b,
        sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "engine codeseparator wrong first signature fails at the first checksigverify" {
    const allocator = std.testing.allocator;
    var key_bytes_a = @as([32]u8, @splat(0));
    var key_bytes_b = @as([32]u8, @splat(0));
    var key_bytes_c = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    key_bytes_b[31] = 2;
    key_bytes_c[31] = 3;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const private_key_c = try crypto.PrivateKey.fromBytes(key_bytes_c);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();
    const public_key_c = try private_key_c.publicKey();

    const locking_script_bytes = [_]u8{
        33,
    } ++ public_key_a.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.bytes ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b = Script.init(&subscript_b_bytes);
    const subscript_c = Script.init(&subscript_c_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 2,
        .inputs = &[_]@import("../transaction/input.zig").Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x68)) },
                    .index = 1,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]@import("../transaction/output.zig").Output{
            .{
                .satoshis = 500,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const legacy_scope: u32 = sighash.SigHashType.all;
    const wrong_sig_a = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_a,
        legacy_scope,
    );
    const sig_b = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_b,
        700,
        private_key_b,
        legacy_scope,
    );
    const sig_c = try @import("../transaction/templates/p2pkh_spend.zig").signInput(
        allocator,
        &tx,
        0,
        subscript_c,
        700,
        private_key_c,
        legacy_scope,
    );

    const unlocking_script = try buildChecksigUnlockingScript(allocator, &[_]crypto.TxSignature{
        sig_c,
        sig_b,
        wrong_sig_a,
    });
    defer allocator.free(unlocking_script.bytes);

    try std.testing.expectError(error.VerifyFailed, runUnlockAndLock(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 700,
        .flags = .{
            .enable_sighash_forkid = false,
        },
    }, unlocking_script, locking_script));
}

test "scriptCode keeps later op_codeseparators and drops a non-FORKID signature's push" {
    // The node's CleanupScriptCode deletes the signature push; only the legacy
    // digest's serializer leaves out OP_CODESEPARATORs (see sighash.zig).
    const allocator = std.testing.allocator;
    const sig = [_]u8{ 0x30, 0x01 };
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_2),
        0x02,
        0x30,
        0x01,
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    var script_code = try buildScriptCode(.{ .allocator = allocator }, .locking, script, 2, &.{&sig});
    defer script_code.deinit(allocator);

    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    }, script_code.bytes);
}

test "forkid scriptCode preserves later op_codeseparators after the active boundary" {
    const allocator = std.testing.allocator;
    const sig = [_]u8{ 0x30, 0x41 };
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_2),
        0x02,
        0x30,
        0x41,
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    var script_code = try buildScriptCode(.{ .allocator = allocator }, .locking, script, 2, &.{&sig});
    defer script_code.deinit(allocator);

    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        0x02,
        0x30,
        0x41,
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    }, script_code.bytes);
}

test "scriptCode in the unlocking script appends the locking script only under Chronicle" {
    const allocator = std.testing.allocator;
    const unlocking = Script.init(&[_]u8{ @intFromEnum(opcode.Opcode.OP_1), @intFromEnum(opcode.Opcode.OP_CODESEPARATOR), @intFromEnum(opcode.Opcode.OP_2) });
    const locking = Script.init(&[_]u8{ @intFromEnum(opcode.Opcode.OP_3), @intFromEnum(opcode.Opcode.OP_CHECKSIG) });
    const sig = [_]u8{ 0x30, 0x41 };

    var chronicle = try buildScriptCode(.{
        .allocator = allocator,
        .previous_locking_script = locking,
        .flags = .{ .chronicle = true },
    }, .unlocking, unlocking, 2, &.{&sig});
    defer chronicle.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    }, chronicle.bytes);

    var before = try buildScriptCode(.{
        .allocator = allocator,
        .previous_locking_script = locking,
        .flags = .{ .chronicle = false },
    }, .unlocking, unlocking, 2, &.{&sig});
    defer before.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &[_]u8{@intFromEnum(opcode.Opcode.OP_2)}, before.bytes);

    var in_lock = try buildScriptCode(.{
        .allocator = allocator,
        .previous_locking_script = locking,
        .flags = .{ .chronicle = true },
    }, .locking, locking, 0, &.{&sig});
    defer in_lock.deinit(allocator);
    try std.testing.expectEqualSlices(u8, locking.bytes, in_lock.bytes);
}

test "FindAndDelete removes runs of the push at instruction boundaries and keeps an unreadable tail" {
    const allocator = std.testing.allocator;
    // OP_0 OP_0 OP_1 <0x00 pushed as data: 01 00> OP_0 then a truncated PUSHDATA1 holding 00.
    const script = [_]u8{ 0x00, 0x00, 0x51, 0x01, 0x00, 0x00, 0x4c, 0x05, 0x00 };
    const cleaned = try findAndDelete(allocator, &script, &[_]u8{0x00});
    defer allocator.free(cleaned);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x51, 0x01, 0x00, 0x4c, 0x05, 0x00 }, cleaned);
}

test "engine multisig hashes one scriptCode cleaned of every non-FORKID signature" {
    // The node builds one scriptCode for all pairs and runs CleanupScriptCode
    // for every declared signature, empty ones included (hash type 0).
    const allocator = std.testing.allocator;
    const legacy_sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, @intCast(sighash.SigHashType.all) };
    const forkid_sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, @intCast(sighash.SigHashType.all | sighash.SigHashType.forkid) };
    const empty_sig = [_]u8{};
    const script = Script.init(&([_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_0),
        legacy_sig.len,
    } ++ legacy_sig ++ [_]u8{forkid_sig.len} ++ forkid_sig ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    }));

    var script_code = try buildScriptCode(.{ .allocator = allocator }, .locking, script, 2, &.{ &legacy_sig, &forkid_sig, &empty_sig });
    defer script_code.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &([_]u8{forkid_sig.len} ++ forkid_sig ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    }), script_code.bytes);
}

test "engine verifies checkmultisig through an active codeseparator in legacy and forkid modes" {
    const allocator = std.testing.allocator;

    var key_bytes_a = @as([32]u8, @splat(0));
    key_bytes_a[31] = 1;
    var key_bytes_b = @as([32]u8, @splat(0));
    key_bytes_b[31] = 2;

    const private_key_a = try crypto.PrivateKey.fromBytes(key_bytes_a);
    const private_key_b = try crypto.PrivateKey.fromBytes(key_bytes_b);
    const public_key_a = try private_key_a.publicKey();
    const public_key_b = try private_key_b.publicKey();

    const multisig_tail = buildTwoOfTwoLockingScript(public_key_a, public_key_b);
    const locking_script_bytes = [_]u8{@intFromEnum(opcode.Opcode.OP_CODESEPARATOR)} ++ multisig_tail;
    const locking_script = Script.init(&locking_script_bytes);
    const subscript = Script.init(locking_script_bytes[1..]);

    const tx = Transaction{
        .version = 2,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x66)) },
                    .index = 0,
                },
                .unlocking_script = .{ .bytes = "" },
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]Output{
            .{
                .satoshis = 1_400,
                .locking_script = locking_script,
            },
        },
        .lock_time = 0,
    };

    const p2pkh_spend = @import("../transaction/templates/p2pkh_spend.zig");

    const legacy_scope: u32 = @intCast(sighash.SigHashType.all);
    const legacy_sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        subscript,
        1_500,
        private_key_a,
        legacy_scope,
    );
    const legacy_sig_b = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        subscript,
        1_500,
        private_key_b,
        legacy_scope,
    );
    const legacy_unlocking = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ legacy_sig_a, legacy_sig_b });
    defer allocator.free(legacy_unlocking.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = blk: {
            var flags = (try ExecutionFlags.fromNodeWord(0));
            flags.strict_encoding = false;
            flags.der_signatures = false;
            break :blk flags;
        },
    }, legacy_unlocking, locking_script));

    const forkid_sig_a = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        subscript,
        1_500,
        private_key_a,
        p2pkh_spend.default_scope,
    );
    const forkid_sig_b = try p2pkh_spend.signInput(
        allocator,
        &tx,
        0,
        subscript,
        1_500,
        private_key_b,
        p2pkh_spend.default_scope,
    );
    const forkid_unlocking = try buildMultisigUnlockingScript(allocator, &[_]crypto.TxSignature{ forkid_sig_a, forkid_sig_b });
    defer allocator.free(forkid_unlocking.bytes);

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = (try ExecutionFlags.fromNodeWord(0xd0002)),
    }, forkid_unlocking, locking_script));
}

test "engine treats equivalent pushdata forms equally at 75-byte and 255-byte boundaries" {
    const allocator = std.testing.allocator;

    var data_75 = @as([75]u8, @splat(0x11));
    var script_75 = try allocator.alloc(u8, 1 + 1 + data_75.len + 1 + data_75.len + 1);
    defer allocator.free(script_75);
    var cursor_75: usize = 0;
    script_75[cursor_75] = @intFromEnum(opcode.Opcode.OP_PUSHDATA1);
    cursor_75 += 1;
    script_75[cursor_75] = data_75.len;
    cursor_75 += 1;
    @memcpy(script_75[cursor_75 .. cursor_75 + data_75.len], &data_75);
    cursor_75 += data_75.len;
    script_75[cursor_75] = @intCast(data_75.len);
    cursor_75 += 1;
    @memcpy(script_75[cursor_75 .. cursor_75 + data_75.len], &data_75);
    cursor_75 += data_75.len;
    script_75[cursor_75] = @intFromEnum(opcode.Opcode.OP_EQUAL);

    var result_75 = try executeScript(.{
        .allocator = allocator,
    }, Script.init(script_75));
    defer result_75.deinit(allocator);
    try std.testing.expect(result_75.success);

    var data_255 = @as([255]u8, @splat(0x22));
    var script_255 = try allocator.alloc(u8, 3 + data_255.len + 2 + data_255.len + 1);
    defer allocator.free(script_255);
    var cursor_255: usize = 0;
    script_255[cursor_255] = @intFromEnum(opcode.Opcode.OP_PUSHDATA2);
    cursor_255 += 1;
    std.mem.writeInt(u16, script_255[cursor_255..][0..2], @intCast(data_255.len), .little);
    cursor_255 += 2;
    @memcpy(script_255[cursor_255 .. cursor_255 + data_255.len], &data_255);
    cursor_255 += data_255.len;
    script_255[cursor_255] = @intFromEnum(opcode.Opcode.OP_PUSHDATA1);
    cursor_255 += 1;
    script_255[cursor_255] = @intCast(data_255.len);
    cursor_255 += 1;
    @memcpy(script_255[cursor_255 .. cursor_255 + data_255.len], &data_255);
    cursor_255 += data_255.len;
    script_255[cursor_255] = @intFromEnum(opcode.Opcode.OP_EQUAL);

    var result_255 = try executeScript(.{
        .allocator = allocator,
    }, Script.init(script_255));
    defer result_255.deinit(allocator);
    try std.testing.expect(result_255.success);
}

test "engine enforces active checklocktimeverify semantics in legacy reference mode" {
    const allocator = std.testing.allocator;

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x01)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 0xffff_fffe,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 5,
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_locktime = true;

    const success_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_5),
        @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });
    var success = try executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, success_script);
    defer success.deinit(allocator);
    try std.testing.expect(success.success);

    const failure_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_6),
        @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });
    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, failure_script));
}

test "engine enforces active checksequenceverify semantics in legacy reference mode" {
    const allocator = std.testing.allocator;

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x02)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 10,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_sequence = true;

    const success_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_5),
        @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });
    var success = try executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, success_script);
    defer success.deinit(allocator);
    try std.testing.expect(success.success);

    const failure_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_11),
        @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });
    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, failure_script));
}

test "engine rejects negative checklocktimeverify operands" {
    const allocator = std.testing.allocator;

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x03)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 0xffff_fffe,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 5,
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_locktime = true;

    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1NEGATE),
        @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });

    try std.testing.expectError(error.NegativeLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, script));
}

test "engine enforces locktime type matching and finalized-input checks for checklocktimeverify" {
    const allocator = std.testing.allocator;

    const timestamp_operand = try num.ScriptNum.encode(allocator, @as(i64, lock_time_threshold));
    defer allocator.free(timestamp_operand);
    const mismatch_script_bytes = try allocator.alloc(u8, 1 + timestamp_operand.len + 2);
    defer allocator.free(mismatch_script_bytes);
    mismatch_script_bytes[0] = @intCast(timestamp_operand.len);
    @memcpy(mismatch_script_bytes[1 .. 1 + timestamp_operand.len], timestamp_operand);
    mismatch_script_bytes[1 + timestamp_operand.len] = @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY);
    mismatch_script_bytes[2 + timestamp_operand.len] = @intFromEnum(opcode.Opcode.OP_1);
    const mismatch_script = Script.init(mismatch_script_bytes);

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x04)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 0xffff_fffe,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const mismatch_tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = @intCast(lock_time_threshold - 1),
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_locktime = true;

    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &mismatch_tx,
        .input_index = 0,
        .flags = flags,
    }, mismatch_script));

    inputs[0].sequence = max_tx_in_sequence_num;
    const finalized_tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };
    const finalized_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });

    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &finalized_tx,
        .input_index = 0,
        .flags = flags,
    }, finalized_script));
}

test "engine honors disabled-bit and version or type edge cases for checksequenceverify" {
    const allocator = std.testing.allocator;

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_sequence = true;

    const disabled_operand = try num.ScriptNum.encode(allocator, @as(i64, sequence_locktime_disabled));
    defer allocator.free(disabled_operand);
    const disabled_script_bytes = try allocator.alloc(u8, 1 + disabled_operand.len + 2);
    defer allocator.free(disabled_script_bytes);
    disabled_script_bytes[0] = @intCast(disabled_operand.len);
    @memcpy(disabled_script_bytes[1 .. 1 + disabled_operand.len], disabled_operand);
    disabled_script_bytes[1 + disabled_operand.len] = @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY);
    disabled_script_bytes[2 + disabled_operand.len] = @intFromEnum(opcode.Opcode.OP_1);
    const disabled_script = Script.init(disabled_script_bytes);

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x05)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 10,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const success_tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };

    var success = try executeScript(.{
        .allocator = allocator,
        .tx = &success_tx,
        .input_index = 0,
        .flags = flags,
    }, disabled_script);
    defer success.deinit(allocator);
    try std.testing.expect(success.success);

    const version_tx = Transaction{
        .version = 1,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };
    const small_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_5),
        @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });

    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &version_tx,
        .input_index = 0,
        .flags = flags,
    }, small_script));

    inputs[0].sequence = sequence_locktime_disabled;
    const tx_disabled_tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };
    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &tx_disabled_tx,
        .input_index = 0,
        .flags = flags,
    }, small_script));

    inputs[0].sequence = 5;
    const time_operand = try num.ScriptNum.encode(allocator, @as(i64, sequence_locktime_is_seconds | 5));
    defer allocator.free(time_operand);
    const mismatch_script_bytes = try allocator.alloc(u8, 1 + time_operand.len + 2);
    defer allocator.free(mismatch_script_bytes);
    mismatch_script_bytes[0] = @intCast(time_operand.len);
    @memcpy(mismatch_script_bytes[1 .. 1 + time_operand.len], time_operand);
    mismatch_script_bytes[1 + time_operand.len] = @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY);
    mismatch_script_bytes[2 + time_operand.len] = @intFromEnum(opcode.Opcode.OP_1);
    const mismatch_script = Script.init(mismatch_script_bytes);
    const mismatch_tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };

    try std.testing.expectError(error.UnsatisfiedLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &mismatch_tx,
        .input_index = 0,
        .flags = flags,
    }, mismatch_script));
}

test "engine rejects negative checksequenceverify operands" {
    const allocator = std.testing.allocator;

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x06)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 10,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 0,
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_sequence = true;

    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1NEGATE),
        @intFromEnum(opcode.Opcode.OP_CHECKSEQUENCEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });

    try std.testing.expectError(error.NegativeLockTime, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, script));
}

test "engine applies minimal-data rules to active checklocktimeverify operands" {
    const allocator = std.testing.allocator;

    var inputs = [_]Input{
        .{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x07)) },
                .index = 0,
            },
            .unlocking_script = Script.init(""),
            .sequence = 0xffff_fffe,
        },
    };
    var outputs = [_]Output{
        .{
            .satoshis = 1,
            .locking_script = Script.init(""),
        },
    };
    const tx = Transaction{
        .version = 2,
        .inputs = &inputs,
        .outputs = &outputs,
        .lock_time = 1,
    };

    var flags = (try ExecutionFlags.fromNodeWord(0));
    flags.verify_check_locktime = true;
    flags.minimal_data = true;

    const script = Script.init(&[_]u8{
        0x02,
        0x01,
        0x00,
        @intFromEnum(opcode.Opcode.OP_CHECKLOCKTIMEVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    });

    try std.testing.expectError(error.MinimalData, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = flags,
    }, script));
}

test "low-S compares S with n/2 as a number, whatever its DER length" {
    const ctx: ExecutionContext = .{ .allocator = std.testing.allocator, .flags = .{ .low_s = true } };
    // DER S of 32 bytes: 0x00 then a 31-byte value with its top bit set.
    const ones: [30]u8 = @splat(0xff);
    const sig = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20, 0x00 } ++ [_]u8{0x80} ++ ones;
    try checkSignatureEncoding(ctx, &(sig ++ [_]u8{0x41}));
    // DER S of 32 bytes: n/2 + 1 is high, n/2 is not.
    var high = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20 } ++ secp256k1_half_order_be;
    high[high.len - 1] += 1;
    try std.testing.expectError(error.HighS, checkSignatureEncoding(ctx, &(high ++ [_]u8{0x41})));
    high[high.len - 1] -= 1;
    try checkSignatureEncoding(ctx, &(high ++ [_]u8{0x41}));
}

test "low-S follows CPubKey::CheckLowS: a signature the lax parser zeroes is low" {
    // R or S not below n (or wider than 32 bytes) makes the node's parser substitute the
    // all-zero signature, whose S is not high; the check then fails as a signature.
    const ctx: ExecutionContext = .{ .allocator = std.testing.allocator, .flags = .{ .low_s = true } };
    const order = [32]u8{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    };
    var high_s = secp256k1_half_order_be;
    high_s[31] += 1;
    // S = n.
    const s_is_order = [_]u8{ 0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00 } ++ order ++ [_]u8{0x41};
    try checkSignatureEncoding(ctx, &s_is_order);
    // R = n with a high S.
    const r_is_order = [_]u8{ 0x30, 0x45, 0x02, 0x21, 0x00 } ++ order ++ [_]u8{ 0x02, 0x20 } ++ high_s ++ [_]u8{0x41};
    try checkSignatureEncoding(ctx, &r_is_order);
    // R below n with the same high S is high.
    const r_low = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20 } ++ high_s ++ [_]u8{0x41};
    try std.testing.expectError(error.HighS, checkSignatureEncoding(ctx, &r_low));
}

test "deserializeInt64 follows bsv::deserialize<int64_t>" {
    try std.testing.expectEqual(@as(?i64, 0), deserializeInt64(&.{}));
    try std.testing.expectEqual(@as(?i64, -1), deserializeInt64(&.{0x81}));
    // A padded 4 in 9 bytes still reads; 10 bytes does not.
    try std.testing.expectEqual(@as(?i64, 4), deserializeInt64(&.{ 0x04, 0, 0, 0, 0, 0, 0, 0, 0x00 }));
    try std.testing.expectEqual(@as(?i64, null), deserializeInt64(&.{ 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0x00 }));
    // 9 bytes whose last byte carries magnitude bits.
    try std.testing.expectEqual(@as(?i64, null), deserializeInt64(&.{ 0x04, 0, 0, 0, 0, 0, 0, 0, 0x01 }));
    // INT64_MIN needs the sign byte; +2^63 does not fit.
    try std.testing.expectEqual(@as(?i64, std.math.minInt(i64)), deserializeInt64(&.{ 0, 0, 0, 0, 0, 0, 0, 0x80, 0x80 }));
    try std.testing.expectEqual(@as(?i64, null), deserializeInt64(&.{ 0, 0, 0, 0, 0, 0, 0, 0x80, 0x00 }));
    try std.testing.expectEqual(@as(?i64, std.math.maxInt(i64)), deserializeInt64(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f }));
}
