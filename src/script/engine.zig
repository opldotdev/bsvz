//! Script execution engine: opcode dispatch, stack machine and final checks.
const std = @import("std");
const context = @import("context.zig");
const crypto = @import("../crypto/lib.zig");
const errors = @import("errors.zig");
const hash = @import("../crypto/hash.zig");
const num = @import("num.zig");
const opcode = @import("opcode.zig");
const parser = @import("parser.zig");
const chunk = @import("chunk.zig");
const Script = @import("script.zig").Script;
const script_helpers = @import("bytes.zig");
const sighash = @import("../transaction/sighash.zig");
const Input = @import("../transaction/input.zig").Input;
const Output = @import("../transaction/output.zig").Output;
const Transaction = @import("../transaction/transaction.zig").Transaction;

/// Engine errors: script, sighash, script-number and allocation failures.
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

/// Execution context re-exported from `context.zig`.
pub const ExecutionContext = context.ExecutionContext;
/// Execution flags re-exported from `context.zig`.
pub const ExecutionFlags = context.ExecutionFlags;
/// VM state re-exported from `context.zig`.
pub const ExecutionState = context.ExecutionState;
/// Execution result re-exported from `context.zig`.
pub const ExecutionResult = context.ExecutionResult;
/// Execution trace re-exported from `context.zig`.
pub const ExecutionTrace = context.ExecutionTrace;
/// Script phase re-exported from `context.zig`.
pub const ScriptPhase = context.ScriptPhase;

/// CastToBool: false for empty, all-zero and negative zero (0x80) items.
pub fn isTruthy(item: []const u8) bool {
    if (item.len == 0) return false;

    for (item, 0..) |byte, index| {
        if (byte != 0) {
            return !(index == item.len - 1 and byte == 0x80);
        }
    }

    return false;
}

/// Parses raw bytes into script chunks; caller frees the slice.
pub fn parseScript(allocator: std.mem.Allocator, bytes: []const u8) Error![]chunk.ScriptChunk {
    return parser.parseAlloc(allocator, Script.init(bytes));
}

/// Serializes chunks back into script bytes; caller frees.
pub fn serializeScript(allocator: std.mem.Allocator, chunks: []const chunk.ScriptChunk) Error![]u8 {
    return parser.serializeAlloc(allocator, chunks);
}

/// Whether the script is push-only.
pub fn isPushOnly(script: Script) Error!bool {
    return parser.isPushOnly(script);
}

/// Whether the script is a P2SH scriptPubKey (`OP_HASH160 <20 bytes> OP_EQUAL`).
pub fn isPayToScriptHash(script: Script) bool {
    return script.bytes.len == 23 and
        script.bytes[0] == @intFromEnum(opcode.Opcode.OP_HASH160) and
        script.bytes[1] == 0x14 and
        script.bytes[22] == @intFromEnum(opcode.Opcode.OP_EQUAL);
}

/// Executes a script as a locking script; caller deinits the returned state.
pub fn executeScript(ctx: ExecutionContext, script: Script) Error!ExecutionResult {
    var state: ExecutionState = .{};
    errdefer state.deinit(ctx.allocator);

    try executeIntoState(ctx, &state, .locking, script, null);
    const success = try finalScriptResult(ctx, &state);

    return .{
        .success = success,
        .state = state,
    };
}

/// Executes an unlocking script into `state`; caller owns the state.
pub fn executeUnlockingScript(ctx: ExecutionContext, state: *ExecutionState, script: Script) Error!void {
    try executeIntoState(ctx, state, .unlocking, script, null);
}

/// Executes a locking script into `state`; caller owns the state.
pub fn executeLockingScript(ctx: ExecutionContext, state: *ExecutionState, script: Script) Error!void {
    try executeIntoState(ctx, state, .locking, script, null);
}

/// Like `executeUnlockingScript` but records each opcode in `trace`.
pub fn executeUnlockingScriptTraced(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    trace: *ExecutionTrace,
) Error!void {
    try executeIntoState(ctx, state, .unlocking, script, trace);
}

/// Like `executeLockingScript` but records each opcode in `trace`.
pub fn executeLockingScriptTraced(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    trace: *ExecutionTrace,
) Error!void {
    try executeIntoState(ctx, state, .locking, script, trace);
}

/// Runs unlocking then locking script and checks the final stack truthiness.
pub fn verifyScripts(ctx: ExecutionContext, unlocking_script: Script, locking_script: Script) Error!bool {
    var state: ExecutionState = .{};
    defer state.deinit(ctx.allocator);

    if (ctx.flags.sig_push_only and enforceNonMalleability(ctx) and !(try isPushOnly(unlocking_script))) return error.SigPushOnly;

    if (!(try executeVerificationPhase(ctx, &state, .unlocking, unlocking_script))) return false;
    state.clearAltStack(ctx.allocator);
    if (!(try executeVerificationPhase(ctx, &state, .locking, locking_script))) return false;

    return finalScriptResult(ctx, &state);
}

fn finalScriptResult(ctx: ExecutionContext, state: *const ExecutionState) Error!bool {
    if (state.condition_stack.items.len != 0) return error.UnbalancedConditionals;
    if (state.stack.items.len == 0) return false;
    if (ctx.flags.clean_stack and enforceNonMalleability(ctx) and state.stack.items.len != 1) return error.CleanStack;
    return isTruthy(state.stack.items[state.stack.items.len - 1]);
}

/// Shared by the thread API: same rules as the engine's final result check.
pub fn finalResult(ctx: ExecutionContext, state: *const ExecutionState) Error!bool {
    return finalScriptResult(ctx, state);
}

fn executeVerificationPhase(
    ctx: ExecutionContext,
    state: *ExecutionState,
    active_script: ActiveScript,
    script: Script,
) Error!bool {
    executeIntoState(ctx, state, active_script, script, null) catch |err| switch (err) {
        error.VerifyFailed => return false,
        error.ReturnEncountered => if (ctx.flags.utxo_after_genesis) return false else return err,
        else => return err,
    };

    if (state.condition_stack.items.len != 0) return error.UnbalancedConditionals;
    return true;
}

fn executeIntoState(
    ctx: ExecutionContext,
    state: *ExecutionState,
    active_script: ActiveScript,
    script: Script,
    trace: ?*ExecutionTrace,
) Error!void {
    try checkScriptSize(ctx, script);
    ctx.flags.validate() catch return error.InvalidFlagCombination;

    var cursor: usize = 0;
    var early_return_after_genesis = false;
    state.last_code_separator = 0;
    // The node keeps its op counter per script evaluation, so reset it here.
    state.script_ops = 0;

    while (cursor < script.bytes.len) {
        const opcode_offset = cursor;
        const byte = script.bytes[cursor];
        const executing = shouldExecute(state);
        if (trace) |execution_trace| {
            try execution_trace.appendSnapshot(
                ctx.allocator,
                switch (active_script) {
                    .unlocking => .unlocking,
                    .locking => .locking,
                },
                opcode_offset,
                byte,
                executing,
                early_return_after_genesis,
                state,
            );
        }
        cursor += 1;
        const execute = executing and !early_return_after_genesis;

        if (byte >= 0x01 and byte <= 0x4b) {
            try handlePushData(ctx, state, script, &cursor, byte, byte, execute);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_0)) {
            if (execute) try pushBool(ctx, state, false);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA1)) {
            const len = try readPushLength(u8, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte, execute);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA2)) {
            const len = try readPushLength(u16, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte, execute);
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA4)) {
            const len = try readPushLength(u32, script.bytes, &cursor);
            try handlePushData(ctx, state, script, &cursor, len, byte, execute);
            continue;
        }

        const op = opcode.Opcode.fromByte(byte);
        if (op.smallIntegerValue()) |small_int| {
            if (execute) try pushNum(ctx, state, small_int);
            continue;
        }

        // The node counts every opcode above OP_16, whether or not it is in
        // an executed branch (interpreter.cpp: `if (opcode > OP_16 && ...)`).
        if (@intFromEnum(op) > @intFromEnum(opcode.Opcode.OP_16)) try countOp(ctx, state);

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
                    try pushCondition(state, ctx.allocator, if (op == .OP_IF) cond else !cond);
                } else {
                    try pushCondition(state, ctx.allocator, false);
                }
                try state.else_seen_stack.append(ctx.allocator, false);
                continue;
            },
            .OP_VERIF, .OP_VERNOTIF => {
                if (!ctx.flags.utxo_after_chronicle) {
                    // Pre-Chronicle: bad opcode when executed; a pure NOP in
                    // untaken branches post-Genesis (node: `if(utxo_after_genesis
                    // && !fExec) break;`); rejected pre-Genesis even untaken
                    // (handled by the !shouldExecute guard above).
                    if (shouldExecute(state)) return error.UnknownOpcode;
                    if (!ctx.flags.utxo_after_genesis) return error.UnknownOpcode;
                    continue;
                }
                if (shouldExecute(state)) {
                    if (state.stack.items.len == 0) return error.UnbalancedConditionals;
                    const cond_bytes = try popOwned(state);
                    defer ctx.allocator.free(cond_bytes);
                    // 4-byte little-endian equality against the transaction
                    // version (node interpreter.cpp: ranges::equal); other
                    // sizes evaluate as false. MINIMALIF does not apply to
                    // the VER variants.
                    const tx = ctx.tx orelse return error.MissingTransactionContext;
                    var cond = false;
                    if (cond_bytes.len == 4) {
                        const version_le: [4]u8 = @bitCast(tx.version);
                        cond = std.mem.eql(u8, &version_le, cond_bytes);
                    }
                    try pushCondition(state, ctx.allocator, if (op == .OP_VERIF) cond else !cond);
                } else {
                    try pushCondition(state, ctx.allocator, false);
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
                const old = state.condition_stack.items[last_index];
                const parent_exec = state.false_conditions - @intFromBool(!old) == 0;
                const new = parent_exec and !old;
                state.condition_stack.items[last_index] = new;
                if (old != new) {
                    if (new) {
                        state.false_conditions -= 1;
                    } else {
                        state.false_conditions += 1;
                    }
                }
                state.else_seen_stack.items[last_index] = true;
                continue;
            },
            .OP_ENDIF => {
                if (state.condition_stack.items.len == 0) return error.UnbalancedConditionals;
                const popped = state.condition_stack.pop().?;
                if (!popped) state.false_conditions -= 1;
                _ = state.else_seen_stack.pop();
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
                return error.DisabledOpcode;
            }
            continue;
        }
        if (early_return_after_genesis and op != .OP_RETURN) continue;

        if (!ctx.flags.enable_reenabled_opcodes) {
            switch (op) {
                .OP_CAT,
                .OP_SPLIT,
                .OP_NUM2BIN,
                .OP_BIN2NUM,
                .OP_SIZE,
                .OP_INVERT,
                .OP_AND,
                .OP_OR,
                .OP_XOR,
                .OP_MUL,
                .OP_DIV,
                .OP_MOD,
                .OP_LSHIFT,
                .OP_RSHIFT,
                => return error.UnknownOpcode,
                else => {},
            }
        }

        switch (op) {
            .OP_0, .OP_PUSHDATA1, .OP_PUSHDATA2, .OP_PUSHDATA4, .OP_1NEGATE, .OP_1, .OP_2, .OP_3, .OP_4, .OP_5, .OP_6, .OP_7, .OP_8, .OP_9, .OP_10, .OP_11, .OP_12, .OP_13, .OP_14, .OP_15, .OP_16, .OP_IF, .OP_NOTIF, .OP_VERIF, .OP_VERNOTIF, .OP_ELSE, .OP_ENDIF => unreachable,
            .OP_NOP => {},
            .OP_NOP1,
            .OP_NOP9,
            .OP_NOP10,
            => {
                if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
            },
            .OP_VER => {
                if (!ctx.flags.utxo_after_chronicle) return error.UnknownOpcode;
                const tx = ctx.tx orelse return error.MissingTransactionContext;
                const version_le: [4]u8 = @bitCast(tx.version);
                try pushCopy(ctx, state, &version_le);
            },
            .OP_SUBSTR, .OP_LEFT, .OP_RIGHT => {
                if (!ctx.flags.utxo_after_chronicle) {
                    if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                    continue;
                }
                if (op == .OP_SUBSTR) {
                    if (state.stack.items.len < 3) return error.StackUnderflow;
                } else {
                    if (state.stack.items.len < 2) return error.StackUnderflow;
                }

                var len_num = try popNum(ctx, state);
                defer len_num.deinit();
                const len_value = scriptNumToI64(&len_num) catch return error.InvalidNumberRange;

                var offset_value: i64 = 0;
                if (op == .OP_SUBSTR) {
                    var offset_num = try popNum(ctx, state);
                    defer offset_num.deinit();
                    offset_value = scriptNumToI64(&offset_num) catch return error.InvalidNumberRange;
                }

                const data = try popOwned(state);
                defer ctx.allocator.free(data);

                const size: i64 = @intCast(data.len);
                var start: i64 = 0;
                var out_len: i64 = 0;
                switch (op) {
                    .OP_SUBSTR => {
                        // Node: offset < 0 || offset >= size || len < 0 ||
                        // len > size - offset -> INVALID_NUMBER_RANGE.
                        // (Zero-length source errors via offset >= size.)
                        if (offset_value < 0 or offset_value >= size or len_value < 0 or len_value > size - offset_value) {
                            return error.InvalidNumberRange;
                        }
                        start = offset_value;
                        out_len = len_value;
                    },
                    .OP_LEFT => {
                        if (len_value < 0 or len_value > size) return error.InvalidNumberRange;
                        start = 0;
                        out_len = len_value;
                    },
                    .OP_RIGHT => {
                        if (len_value < 0 or len_value > size) return error.InvalidNumberRange;
                        start = size - len_value;
                        out_len = len_value;
                    },
                    else => unreachable,
                }

                const start_index: usize = @intCast(start);
                const length: usize = @intCast(out_len);
                const out = try ctx.allocator.dupe(u8, data[start_index .. start_index + length]);
                try pushOwned(ctx, state, out);
            },
            .OP_LSHIFTNUM, .OP_RSHIFTNUM => {
                if (!ctx.flags.utxo_after_chronicle) {
                    if (ctx.flags.discourage_upgradable_nops) return error.DiscourageUpgradableNops;
                    continue;
                }
                if (state.stack.items.len < 2) return error.StackUnderflow;

                var shift = try popNum(ctx, state);
                defer shift.deinit();
                if (shift.isNegative()) return error.InvalidNumberRange;

                var value = try popNum(ctx, state);
                defer value.deinit();

                var out = blk: {
                    if (op == .OP_LSHIFTNUM) {
                        break :blk value.shiftLeftNum(&shift, ctx.allocator, ctx.flags.max_script_number_length) catch |err| switch (err) {
                            error.Overflow => return error.NumberTooBig,
                            error.InvalidEncoding => return error.InvalidNumberRange,
                            error.NonMinimalEncoding => return error.MinimalData,
                            error.OutOfMemory => return error.OutOfMemory,
                        };
                    }
                    break :blk value.shiftRightNum(&shift, ctx.allocator) catch |err| switch (err) {
                        error.Overflow => return error.NumberTooBig,
                        error.InvalidEncoding => return error.InvalidNumberRange,
                        error.NonMinimalEncoding => return error.MinimalData,
                        error.OutOfMemory => return error.OutOfMemory,
                    };
                };
                defer out.deinit();
                try pushScriptNum(ctx, state, &out);
            },
            .OP_2MUL, .OP_2DIV => {
                // Era-gated like the node's IsOpcodeDisabled: disabled
                // everywhere except post-Chronicle. Pre-Genesis the bytes
                // were plain bad opcodes (matching the historical surface).
                if (!ctx.flags.utxo_after_genesis) return error.DisabledOpcode;
                if (!ctx.flags.utxo_after_chronicle) return error.DisabledOpcode;
                var value = try popNum(ctx, state);
                defer value.deinit();
                var two = num.ScriptNum.fromInt(2);
                var out = if (op == .OP_2MUL)
                    try value.add(&value, ctx.allocator)
                else
                    try value.divTrunc(&two, ctx.allocator);
                defer out.deinit();
                try pushScriptNum(ctx, state, &out);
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
            .OP_RESERVED,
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
                try noteStackDepth(ctx, state);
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
                const size = try popElementSize(ctx, state);
                if (size > ctx.flags.max_script_element_size) return error.ElementTooBig;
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
                if (minimal.len > ctx.flags.max_script_number_length) return error.NumberTooBig;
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
                    try pushScriptNum(ctx, state, &out);
                }
            },
            .OP_ADD, .OP_SUB, .OP_MUL, .OP_DIV, .OP_MOD => {
                var right = try popNum(ctx, state);
                defer right.deinit();
                var left = try popNum(ctx, state);
                defer left.deinit();
                if (right.isZero() and (op == .OP_DIV or op == .OP_MOD)) return error.DivisionByZero;
                var out = switch (op) {
                    .OP_ADD => try left.add(&right, ctx.allocator),
                    .OP_SUB => try left.sub(&right, ctx.allocator),
                    .OP_MUL => try left.mul(&right, ctx.allocator),
                    .OP_DIV => try left.divTrunc(&right, ctx.allocator),
                    .OP_MOD => try left.mod(&right, ctx.allocator),
                    else => unreachable,
                };
                defer out.deinit();
                try pushScriptNum(ctx, state, &out);
            },
            .OP_LSHIFT, .OP_RSHIFT => {
                const shift = try popShiftCount(ctx, state);
                const data = try popOwned(state);
                defer ctx.allocator.free(data);
                const out = try shiftBytes(ctx.allocator, data, shift, op == .OP_LSHIFT);
                try pushOwned(ctx, state, out);
            },
            .OP_BOOLAND, .OP_BOOLOR => {
                var right = try popNum(ctx, state);
                defer right.deinit();
                var left = try popNum(ctx, state);
                defer left.deinit();
                try pushBool(ctx, state, switch (op) {
                    .OP_BOOLAND => !left.isZero() and !right.isZero(),
                    .OP_BOOLOR => !left.isZero() or !right.isZero(),
                    else => unreachable,
                });
            },
            .OP_NUMEQUAL, .OP_NUMNOTEQUAL, .OP_LESSTHAN, .OP_GREATERTHAN, .OP_LESSTHANOREQUAL, .OP_GREATERTHANOREQUAL => {
                var right = try popNum(ctx, state);
                defer right.deinit();
                var left = try popNum(ctx, state);
                defer left.deinit();
                const ordering = left.order(&right);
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
                var right = try popNum(ctx, state);
                defer right.deinit();
                var left = try popNum(ctx, state);
                defer left.deinit();
                if (!left.eql(&right)) return error.VerifyFailed;
            },
            .OP_MIN, .OP_MAX => {
                var right = try popNum(ctx, state);
                defer right.deinit();
                var left = try popNum(ctx, state);
                defer left.deinit();
                const chosen = if (op == .OP_MIN)
                    (if (left.order(&right) == .gt) &right else &left)
                else
                    (if (left.order(&right) == .lt) &right else &left);
                try pushScriptNum(ctx, state, chosen);
            },
            .OP_WITHIN => {
                var max = try popNum(ctx, state);
                defer max.deinit();
                var min = try popNum(ctx, state);
                defer min.deinit();
                var value = try popNum(ctx, state);
                defer value.deinit();
                try pushBool(ctx, state, value.order(&min) != .lt and value.order(&max) == .lt);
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
                const valid = try verifyChecksig(ctx, script, active_script, state.last_code_separator, sig_bytes, pubkey_bytes);
                if (!valid and ctx.flags.null_fail and enforceNonMalleability(ctx) and sig_bytes.len != 0) return error.NullFail;
                if (op == .OP_CHECKSIGVERIFY) {
                    if (!valid) return error.VerifyFailed;
                } else {
                    try pushBool(ctx, state, valid);
                }
            },
            .OP_CHECKMULTISIG, .OP_CHECKMULTISIGVERIFY => {
                const valid = try verifyCheckmultisig(ctx, state, script, active_script);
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
    if (@sizeOf(Int) > bytes.len - cursor.*) return error.InvalidPushData;
    const value = std.mem.readInt(Int, bytes[cursor.*..][0..@sizeOf(Int)], .little);
    cursor.* += @sizeOf(Int);
    return std.math.cast(usize, value) orelse error.Overflow;
}

fn handlePushData(
    ctx: ExecutionContext,
    state: *ExecutionState,
    script: Script,
    cursor: *usize,
    len: usize,
    push_opcode: u8,
    execute: bool,
) Error!void {
    if (len > ctx.flags.max_script_element_size) return error.ElementTooBig;
    if (len > script.bytes.len - cursor.*) return error.InvalidPushData;

    if (execute) {
        const data = script.bytes[cursor.* .. cursor.* + len];
        if (ctx.flags.minimal_data and enforceNonMalleability(ctx) and !isMinimalPush(push_opcode, data)) return error.MinimalData;
        try pushCopy(ctx, state, data);
    }

    cursor.* += len;
}

fn shouldExecute(state: *const ExecutionState) bool {
    return state.false_conditions == 0;
}

fn pushCondition(state: *ExecutionState, allocator: std.mem.Allocator, cond: bool) Error!void {
    try state.condition_stack.append(allocator, cond);
    if (!cond) state.false_conditions += 1;
}

/// Node EnforceNonMalleability: strict malleability rules are bypassed only
/// when Chronicle rules are active for the block AND the spending
/// transaction's version is > 1. When no transaction is attached (standalone
/// script evaluation), we keep enforcing — the safe default (option A).
pub fn enforceNonMalleability(ctx: ExecutionContext) bool {
    if (!ctx.flags.chronicle) return true;
    const tx = ctx.tx orelse return true;
    return tx.version <= 1;
}

fn countOp(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    return countOps(ctx, state, 1);
}

fn countOps(ctx: ExecutionContext, state: *ExecutionState, amount: usize) Error!void {
    state.ops_executed += amount;
    state.script_ops += amount;
    if (state.script_ops > ctx.flags.max_ops) return error.OpCountLimitExceeded;
}

fn checkStackSize(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    return noteStackDepth(ctx, state);
}

/// Enforce the stack limit and record the high-water mark.
fn noteStackDepth(ctx: ExecutionContext, state: *ExecutionState) Error!void {
    const depth = state.stack.items.len + state.alt_stack.items.len;
    if (depth > ctx.flags.max_stack_items) return error.StackSizeLimitExceeded;
    if (depth > state.max_stack_depth) state.max_stack_depth = depth;
}

fn ensureCanGrow(ctx: ExecutionContext, state: *const ExecutionState, extra_items: usize) Error!void {
    const depth = state.stack.items.len + state.alt_stack.items.len;
    const next_depth = depth + extra_items;
    if (next_depth > ctx.flags.max_stack_items) return error.StackSizeLimitExceeded;
}

fn checkScriptSize(ctx: ExecutionContext, script: Script) Error!void {
    if (script.bytes.len > ctx.flags.max_script_size) return error.ScriptTooBig;
}

fn pushOwned(ctx: ExecutionContext, state: *ExecutionState, item: []u8) Error!void {
    errdefer ctx.allocator.free(item);
    if (item.len > ctx.flags.max_script_element_size) return error.ElementTooBig;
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

fn decodeScriptNum(ctx: ExecutionContext, value_bytes: []const u8) Error!num.ScriptNum {
    return decodeScriptNumWithMaxLen(ctx, value_bytes, ctx.flags.max_script_number_length);
}

fn decodeScriptNumWithMaxLen(ctx: ExecutionContext, value_bytes: []const u8, max_len: usize) Error!num.ScriptNum {
    if (value_bytes.len > max_len) return error.NumberTooBig;
    if (ctx.flags.minimal_data and enforceNonMalleability(ctx)) {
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

fn popElementSize(ctx: ExecutionContext, state: *ExecutionState) Error!usize {
    var value = try popNum(ctx, state);
    defer value.deinit();
    const signed = scriptNumToI64(&value) catch return error.NumberTooBig;
    if (signed < 0) return error.NumberTooBig;
    return std.math.cast(usize, signed) orelse error.NumberTooBig;
}

fn popShiftCount(ctx: ExecutionContext, state: *ExecutionState) Error!usize {
    var value = try popNum(ctx, state);
    defer value.deinit();
    const signed = scriptNumToI64(&value) catch return error.InvalidStackIndex;
    if (signed < 0) return error.NegativeShift;
    return std.math.cast(usize, signed) orelse error.InvalidStackIndex;
}

fn scriptNumToI64(value: *const num.ScriptNum) Error!i64 {
    return switch (value.*) {
        .small => |small| small,
        .big => |big_value| big_value.toInt(i64) catch error.Overflow,
    };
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

    if (tx.version < 2) return error.UnsatisfiedLockTime;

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

fn verifyChecksig(
    ctx: ExecutionContext,
    current_script: Script,
    active_script: ActiveScript,
    last_code_separator: usize,
    sig_bytes: []const u8,
    pubkey_bytes: []const u8,
) Error!bool {
    var chronicle_extension_bytes: ?[]u8 = null;
    defer if (chronicle_extension_bytes) |owned| ctx.allocator.free(owned);

    // Node Chronicle behavior: a CHECKSIG executing in the unlocking script
    // signs from the last OP_CODESEPARATOR to the end of this script PLUS the
    // full scriptPubKey (`scriptCode += *checksigData` when IsChronicle).
    const signing_script = try chronicleSigningScript(
        ctx,
        active_script,
        current_script,
        &chronicle_extension_bytes,
    );

    if (sig_bytes.len < 1) return false;
    try checkHashTypeEncoding(ctx, sig_bytes[sig_bytes.len - 1]);
    const legacy_normalization = !sighash.SigHashType.hasForkId(sig_bytes[sig_bytes.len - 1]);

    if (!legacy_normalization and last_code_separator == 0) {
        return verifyChecksigWithScriptCode(ctx, signing_script, sig_bytes, pubkey_bytes);
    }

    const script_code = try buildScriptCode(
        ctx.allocator,
        signing_script,
        last_code_separator,
        if (legacy_normalization) &[_][]const u8{sig_bytes} else &.{},
        legacy_normalization,
    );
    defer ctx.allocator.free(script_code.bytes);

    return verifyChecksigWithScriptCode(ctx, script_code, sig_bytes, pubkey_bytes);
}

fn verifyCheckmultisig(
    ctx: ExecutionContext,
    state: *ExecutionState,
    current_script: Script,
    active_script: ActiveScript,
) Error!bool {
    var chronicle_extension_bytes: ?[]u8 = null;
    defer if (chronicle_extension_bytes) |owned| ctx.allocator.free(owned);

    // Chronicle: CHECKMULTISIG in the unlocking script also appends the
    // scriptPubKey to the signed scriptCode.
    const signing_script = try chronicleSigningScript(
        ctx,
        active_script,
        current_script,
        &chronicle_extension_bytes,
    );

    const key_count = try popIndex(ctx, state);
    if (!ctx.flags.utxo_after_genesis and key_count > 20) return error.InvalidMultisigKeyCount;
    try countOps(ctx, state, key_count);
    // Each key is popped from the stack; reject impossible counts before
    // allocating so a huge script number cannot force a giant allocation.
    if (key_count > state.stack.items.len) return error.StackUnderflow;

    const pubkeys = try ctx.allocator.alloc([]u8, key_count);
    defer ctx.allocator.free(pubkeys);
    var pubkeys_loaded: usize = 0;
    defer {
        for (pubkeys[0..pubkeys_loaded]) |item| ctx.allocator.free(item);
    }
    for (pubkeys) |*slot| {
        slot.* = try popOwned(state);
        pubkeys_loaded += 1;
    }

    const signature_count = try popIndex(ctx, state);
    if (signature_count > key_count) return error.InvalidMultisigSignatureCount;

    const signatures = try ctx.allocator.alloc([]u8, signature_count);
    defer ctx.allocator.free(signatures);
    var signatures_loaded: usize = 0;
    defer {
        for (signatures[0..signatures_loaded]) |item| ctx.allocator.free(item);
    }
    for (signatures) |*slot| {
        slot.* = try popOwned(state);
        signatures_loaded += 1;
    }

    const dummy = try popOwned(state);
    defer ctx.allocator.free(dummy);
    if (ctx.flags.null_dummy and enforceNonMalleability(ctx) and dummy.len != 0) return error.NullDummy;

    var legacy_script_code: ?Script = null;
    var legacy_script_code_bytes: ?[]const u8 = null;
    defer if (legacy_script_code_bytes) |owned| ctx.allocator.free(owned);

    var forkid_script_code: ?Script = null;
    var forkid_script_code_bytes: ?[]const u8 = null;
    defer if (forkid_script_code_bytes) |owned| ctx.allocator.free(owned);

    var key_index: usize = 0;
    var sig_index: usize = 0;
    while (sig_index < signatures.len and key_index < pubkeys.len) {
        const script_code = try multisigScriptCodeForSignature(
            ctx,
            signing_script,
            state.last_code_separator,
            signatures,
            signatures[sig_index],
            &legacy_script_code,
            &legacy_script_code_bytes,
            &forkid_script_code,
            &forkid_script_code_bytes,
        );

        if (try verifyChecksigWithScriptCode(ctx, script_code, signatures[sig_index], pubkeys[key_index])) {
            sig_index += 1;
        }
        key_index += 1;

        if (signatures.len - sig_index > pubkeys.len - key_index) {
            try enforceNullFail(ctx, signatures);
            return false;
        }
    }

    if (sig_index != signatures.len) {
        try enforceNullFail(ctx, signatures);
        return false;
    }

    return true;
}

fn multisigScriptCodeForSignature(
    ctx: ExecutionContext,
    signing_script: Script,
    last_code_separator: usize,
    signatures: []const []const u8,
    current_signature: []const u8,
    legacy_script_code: *?Script,
    legacy_script_code_bytes: *?[]const u8,
    forkid_script_code: *?Script,
    forkid_script_code_bytes: *?[]const u8,
) Error!Script {
    if (current_signature.len < 1) return signing_script;

    const legacy_normalization = !sighash.SigHashType.hasForkId(current_signature[current_signature.len - 1]);
    if (!legacy_normalization and last_code_separator == 0) return signing_script;

    if (legacy_normalization) {
        if (legacy_script_code.*) |cached| return cached;

        const built = try buildScriptCode(ctx.allocator, signing_script, last_code_separator, signatures, true);
        legacy_script_code_bytes.* = built.bytes;
        legacy_script_code.* = built;
        return built;
    }

    if (forkid_script_code.*) |cached| return cached;

    const built = try buildScriptCode(ctx.allocator, signing_script, last_code_separator, &.{}, false);
    forkid_script_code_bytes.* = built.bytes;
    forkid_script_code.* = built;
    return built;
}

fn verifyChecksigWithScriptCode(
    ctx: ExecutionContext,
    script_code: Script,
    sig_bytes: []const u8,
    pubkey_bytes: []const u8,
) Error!bool {
    const tx = ctx.tx orelse return error.MissingChecksigContext;
    if (sig_bytes.len < 1) return false;
    const hash_type = sig_bytes[sig_bytes.len - 1];
    const der_bytes = sig_bytes[0 .. sig_bytes.len - 1];
    const check_signature_encoding = shouldCheckSignatureEncoding(ctx);
    const check_pubkey_encoding = shouldCheckPubKeyEncoding(ctx);

    if (check_signature_encoding) {
        try checkSignatureEncoding(ctx, der_bytes);
    }
    if (check_pubkey_encoding) {
        try checkPubKeyEncoding(pubkey_bytes);
    }
    try checkHashTypeEncoding(ctx, hash_type);

    const tx_signature = crypto.TxSignature.fromChecksigFormat(sig_bytes) catch {
        if (check_signature_encoding) return error.InvalidSignatureEncoding;
        return false;
    };
    _ = (if (check_pubkey_encoding)
        crypto.PublicKey.fromSec1(pubkey_bytes)
    else
        crypto.PublicKey.fromSec1Relaxed(pubkey_bytes)) catch {
        if (check_pubkey_encoding) return error.InvalidPublicKeyEncoding;
        return false;
    };

    const digest = try sighash.digest(
        ctx.allocator,
        tx,
        ctx.input_index,
        script_code,
        ctx.previous_satoshis,
        tx_signature.sighash_type,
    );
    if (check_signature_encoding) {
        return crypto.verifyDigest256Sec1(pubkey_bytes, digest.bytes, tx_signature.der) catch {
            return error.InvalidSignatureEncoding;
        };
    }
    return crypto.verifyDigest256RelaxedSec1(pubkey_bytes, digest.bytes, tx_signature.der.asSlice()) catch {
        return false;
    };
}

fn resolveSigningScript(ctx: ExecutionContext, active_script: ActiveScript, current_script: Script) Script {
    // Pre-Chronicle the scriptCode is the script currently executing: for an
    // unlocking script that is the scriptSig itself, not the scriptPubKey.
    if (active_script == .unlocking) return current_script;
    return ctx.previous_locking_script orelse current_script;
}

/// ScriptCode used by CHECKSIG/CHECKMULTISIG. Under Chronicle, a signature
/// checked in the unlocking script covers that script plus the full
/// scriptPubKey, which is returned through `extension` (owned by the caller).
fn chronicleSigningScript(
    ctx: ExecutionContext,
    active_script: ActiveScript,
    current_script: Script,
    extension: *?[]u8,
) Error!Script {
    const signing_script = resolveSigningScript(ctx, active_script, current_script);
    if (!ctx.flags.chronicle or active_script != .unlocking) return signing_script;
    const locking = ctx.previous_locking_script orelse return signing_script;
    if (current_script.bytes.ptr == locking.bytes.ptr) return signing_script;

    const extended = try std.mem.concat(ctx.allocator, u8, &[_][]const u8{ current_script.bytes, locking.bytes });
    extension.* = extended;
    return Script.init(extended);
}

fn enforceNullFail(ctx: ExecutionContext, signatures: []const []const u8) Error!void {
    if (!ctx.flags.null_fail) return;
    if (!enforceNonMalleability(ctx)) return;

    for (signatures) |candidate| {
        if (candidate.len != 0) return error.NullFail;
    }
}

fn shouldCheckSignatureEncoding(ctx: ExecutionContext) bool {
    return ctx.flags.strict_encoding or ctx.flags.der_signatures or ctx.flags.low_s;
}

fn shouldCheckPubKeyEncoding(ctx: ExecutionContext) bool {
    return ctx.flags.strict_encoding or ctx.flags.strict_pubkey_encoding;
}

fn checkHashTypeEncoding(ctx: ExecutionContext, hash_type: u8) Error!void {
    if (!ctx.flags.strict_encoding and !ctx.flags.enable_sighash_forkid and !ctx.flags.verify_bip143_sighash) return;

    const anyone_can_pay: u8 = @intCast(sighash.SigHashType.anyone_can_pay);
    const forkid: u8 = @intCast(sighash.SigHashType.forkid);
    const chronicle_bit: u8 = @intCast(sighash.SigHashType.chronicle);
    const has_chronicle = (hash_type & chronicle_bit) != 0;
    const masked = hash_type & ~anyone_can_pay & ~chronicle_bit;
    const has_forkid = (masked & forkid) != 0;
    const base_type = if (has_forkid) (masked ^ forkid) else masked;

    if (base_type < sighash.SigHashType.all or base_type > sighash.SigHashType.single) {
        return error.InvalidSigHashType;
    }
    // Node CheckSignatureEncoding (STRICTENC): the Chronicle sighash bit is
    // only legal when the block-era Chronicle rules are active.
    if (has_chronicle and !ctx.flags.chronicle) return error.IllegalChronicle;
    if (ctx.flags.verify_bip143_sighash and !has_forkid) return error.IllegalForkId;
    if (!ctx.flags.enable_sighash_forkid and has_forkid) return error.IllegalForkId;
    if (ctx.flags.enable_sighash_forkid and !has_forkid) return error.IllegalForkId;
}

fn checkPubKeyEncoding(pubkey: []const u8) Error!void {
    if (pubkey.len == 33 and (pubkey[0] == 0x02 or pubkey[0] == 0x03)) return;
    if (pubkey.len == 65 and pubkey[0] == 0x04) return;
    return error.InvalidPublicKeyEncoding;
}

fn checkSignatureEncoding(ctx: ExecutionContext, sig: []const u8) Error!void {
    if (sig.len < 8) return error.InvalidSignatureEncoding;
    if (sig.len > crypto.signature.max_der_signature_len) return error.InvalidSignatureEncoding;
    if (sig[0] != 0x30) return error.InvalidSignatureEncoding;
    if (sig[1] != sig.len - 2) return error.InvalidSignatureEncoding;
    if (sig[2] != 0x02) return error.InvalidSignatureEncoding;

    const r_len = sig[3];
    const s_type_offset = 4 + r_len;
    const s_len_offset = s_type_offset + 1;
    if (s_type_offset >= sig.len) return error.InvalidSignatureEncoding;
    if (s_len_offset >= sig.len) return error.InvalidSignatureEncoding;
    if (sig[s_type_offset] != 0x02) return error.InvalidSignatureEncoding;

    const s_len = sig[s_len_offset];
    const s_offset = s_len_offset + 1;
    if (s_offset + s_len != sig.len) return error.InvalidSignatureEncoding;
    if (r_len == 0 or s_len == 0) return error.InvalidSignatureEncoding;

    const r_offset = 4;
    if ((sig[r_offset] & 0x80) != 0) return error.InvalidSignatureEncoding;
    if (r_len > 1 and sig[r_offset] == 0x00 and (sig[r_offset + 1] & 0x80) == 0) return error.InvalidSignatureEncoding;
    if ((sig[s_offset] & 0x80) != 0) return error.InvalidSignatureEncoding;
    if (s_len > 1 and sig[s_offset] == 0x00 and (sig[s_offset + 1] & 0x80) == 0) return error.InvalidSignatureEncoding;

    if (ctx.flags.low_s and enforceNonMalleability(ctx)) {
        const s_bytes = sig[s_offset .. s_offset + s_len];
        if (std.mem.order(u8, trimLeadingZeroes(s_bytes), trimLeadingZeroes(&secp256k1_half_order_be)) == .gt) {
            return error.HighS;
        }
    }
}

fn trimLeadingZeroes(bytes: []const u8) []const u8 {
    var index: usize = 0;
    while (index < bytes.len and bytes[index] == 0) : (index += 1) {}
    return bytes[index..];
}

fn buildScriptCode(
    allocator: std.mem.Allocator,
    current_script: Script,
    last_code_separator: usize,
    signatures_to_remove: []const []const u8,
    strip_remaining_code_separators: bool,
) Error!Script {
    if (last_code_separator > current_script.bytes.len) return error.InvalidPushData;

    const sliced = current_script.bytes[last_code_separator..];
    const state_separator_offset = try script_helpers.findStateSeparatorOpReturnOffset(sliced);
    const executable_end = state_separator_offset orelse sliced.len;
    const executable_prefix = sliced[0..executable_end];
    const raw_state_suffix = if (state_separator_offset) |offset| sliced[offset..] else "";

    var normalized_prefix = try allocator.dupe(u8, executable_prefix);
    errdefer allocator.free(normalized_prefix);

    for (signatures_to_remove) |signature_bytes| {
        const target_push = try encodePushDataElement(allocator, signature_bytes);
        defer allocator.free(target_push);

        const next_prefix = try findAndDeletePushData(allocator, normalized_prefix, target_push);
        allocator.free(normalized_prefix);
        normalized_prefix = next_prefix;
    }

    if (strip_remaining_code_separators) {
        const stripped_prefix = try stripCodeSeparatorsAlloc(allocator, normalized_prefix);
        allocator.free(normalized_prefix);
        normalized_prefix = stripped_prefix;
    }

    if (raw_state_suffix.len == 0) {
        return Script.init(normalized_prefix);
    }

    const out = try allocator.alloc(u8, normalized_prefix.len + raw_state_suffix.len);
    @memcpy(out[0..normalized_prefix.len], normalized_prefix);
    @memcpy(out[normalized_prefix.len..], raw_state_suffix);
    allocator.free(normalized_prefix);
    return Script.init(out);
}

fn stripCodeSeparatorsAlloc(allocator: std.mem.Allocator, script_bytes: []const u8) Error![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var cursor: usize = 0;
    while (cursor < script_bytes.len) {
        const byte = script_bytes[cursor];
        cursor += 1;

        if (byte >= 0x01 and byte <= 0x4b) {
            if (byte > script_bytes.len - cursor) return error.InvalidPushData;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor .. cursor + byte]);
            cursor += byte;
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA1)) {
            if (script_bytes.len < cursor + 1) return error.InvalidPushData;
            const len = script_bytes[cursor];
            if (script_bytes.len < cursor + 1 + len) return error.InvalidPushData;
            try out.append(allocator, byte);
            try out.append(allocator, script_bytes[cursor]);
            try out.appendSlice(allocator, script_bytes[cursor + 1 .. cursor + 1 + len]);
            cursor += 1 + len;
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA2)) {
            if (script_bytes.len < cursor + 2) return error.InvalidPushData;
            const len = std.mem.readInt(u16, script_bytes[cursor..][0..2], .little);
            if (script_bytes.len < cursor + 2 + len) return error.InvalidPushData;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor..][0..2]);
            try out.appendSlice(allocator, script_bytes[cursor + 2 .. cursor + 2 + len]);
            cursor += 2 + len;
            continue;
        }

        if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA4)) {
            if (script_bytes.len < cursor + 4) return error.InvalidPushData;
            const len = std.mem.readInt(u32, script_bytes[cursor..][0..4], .little);
            if (script_bytes.len < cursor + 4 + len) return error.InvalidPushData;
            try out.append(allocator, byte);
            try out.appendSlice(allocator, script_bytes[cursor..][0..4]);
            try out.appendSlice(allocator, script_bytes[cursor + 4 .. cursor + 4 + len]);
            cursor += 4 + len;
            continue;
        }

        if (byte != @intFromEnum(opcode.Opcode.OP_CODESEPARATOR)) {
            try out.append(allocator, byte);
        }
    }

    return out.toOwnedSlice(allocator);
}

fn encodePushDataElement(allocator: std.mem.Allocator, data: []const u8) Error![]u8 {
    var bytes: std.ArrayListUnmanaged(u8) = .empty;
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

fn findAndDeletePushData(
    allocator: std.mem.Allocator,
    script_bytes: []const u8,
    target_push: []const u8,
) Error![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var cursor: usize = 0;
    while (cursor < script_bytes.len) {
        const start = cursor;
        const byte = script_bytes[cursor];
        cursor += 1;

        if (byte >= 0x01 and byte <= 0x4b) {
            if (byte > script_bytes.len - cursor) return error.InvalidPushData;
            cursor += byte;
        } else if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA1)) {
            const len = try readPushLength(u8, script_bytes, &cursor);
            if (script_bytes.len < cursor + len) return error.InvalidPushData;
            cursor += len;
        } else if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA2)) {
            const len = try readPushLength(u16, script_bytes, &cursor);
            if (script_bytes.len < cursor + len) return error.InvalidPushData;
            cursor += len;
        } else if (byte == @intFromEnum(opcode.Opcode.OP_PUSHDATA4)) {
            const len = try readPushLength(u32, script_bytes, &cursor);
            if (script_bytes.len < cursor + len) return error.InvalidPushData;
            cursor += len;
        }

        const segment = script_bytes[start..cursor];
        if (!std.mem.eql(u8, segment, target_push)) {
            try out.appendSlice(allocator, segment);
        }
    }

    return out.toOwnedSlice(allocator);
}

fn buildTwoOfTwoLockingScript(pubkey_a: crypto.PublicKey, pubkey_b: crypto.PublicKey) [71]u8 {
    var out: [71]u8 = undefined;
    out[0] = @intFromEnum(opcode.Opcode.OP_2);
    out[1] = 33;
    @memcpy(out[2..35], &pubkey_a.toCompressedSec1());
    out[35] = 33;
    @memcpy(out[36..69], &pubkey_b.toCompressedSec1());
    out[69] = @intFromEnum(opcode.Opcode.OP_2);
    out[70] = @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG);
    return out;
}

fn buildMultisigUnlockingScript(
    allocator: std.mem.Allocator,
    signatures: []const crypto.TxSignature,
) !Script {
    var total_len: usize = 1;
    var encoded_sigs: std.ArrayListUnmanaged([]u8) = .empty;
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
    var encoded_sigs: std.ArrayListUnmanaged([]u8) = .empty;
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

    var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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

        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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

        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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

        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = ExecutionFlags.legacyReference(),
    }, multiple_else_false);
    defer legacy_false_result.deinit(allocator);
    try std.testing.expect(legacy_false_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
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
        .flags = ExecutionFlags.legacyReference(),
    }, multiple_else_true);
    defer legacy_true_result.deinit(allocator);
    try std.testing.expect(legacy_true_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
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
        .flags = ExecutionFlags.legacyReference(),
    }, multiple_else_add);
    defer legacy_add_result.deinit(allocator);
    try std.testing.expect(legacy_add_result.success);

    try std.testing.expectError(error.UnbalancedConditionals, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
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
    bytes: *std.ArrayListUnmanaged(u8),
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
    bytes: *std.ArrayListUnmanaged(u8),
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
        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .{ .name = "checkmultisig underflows loading pubkeys", .initial = &.{}, .ops = &.{ .OP_1, .OP_2, .OP_CHECKMULTISIG }, .expected_err = error.StackUnderflow },
        .{ .name = "checkmultisig underflows loading signatures", .initial = &.{}, .ops = &.{ .OP_1, .OP_2, .OP_1, .OP_1, .OP_2, .OP_CHECKMULTISIG }, .expected_err = error.StackUnderflow },
    };

    for (cases) |case| {
        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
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
        .flags = .{ .strict_pubkey_encoding = true },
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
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
            .strict_encoding = false,
            .strict_pubkey_encoding = true,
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{
            .strict_encoding = false,
            .der_signatures = false,
        },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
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

test "engine checkmultisig not treats an empty signature as false even with dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{
            .strict_encoding = false,
            .der_signatures = false,
        },
    }, unlocking_script, locking_script)));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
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

test "engine checkmultisig treats an empty signature as false even with dersig" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.toCompressedSec1());
    const uncompressed = std_public_key.toUncompressedSec1();

    var hybrid_pubkey = uncompressed;
    hybrid_pubkey[0] = 0x06;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        65,
    } ++ hybrid_pubkey ++ [_]u8{
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
            .strict_pubkey_encoding = true,
        },
    }, unlocking_script, locking_script));
}

test "engine checkmultisig errors on the first checked hybrid pubkey under strict policy" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.toCompressedSec1());
    const uncompressed = std_public_key.toUncompressedSec1();

    var hybrid_pubkey = uncompressed;
    hybrid_pubkey[0] = 0x06;

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
            .strict_pubkey_encoding = true,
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
            .verify_bip143_sighash = false,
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
            .verify_bip143_sighash = false,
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
            .verify_bip143_sighash = true,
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
    const digest = try sighash.digest(allocator, &tx, 0, script_code, 1_000, scope);

    const tx_signature = crypto.TxSignature{
        .der = try private_key.signDigest256(digest.bytes),
        .sighash_type = @truncate(scope),
    };
    const checksig_bytes = try tx_signature.toChecksigFormat(allocator);
    defer allocator.free(checksig_bytes);

    const checksig_push = try encodePushDataElement(allocator, checksig_bytes);
    defer allocator.free(checksig_push);

    var locking_bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer locking_bytes.deinit(allocator);
    try locking_bytes.appendSlice(allocator, checksig_push);
    try locking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_DROP));
    try locking_bytes.append(allocator, 33);
    try locking_bytes.appendSlice(allocator, &public_key.toCompressedSec1());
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
            .verify_bip143_sighash = false,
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{ .null_dummy = true },
    }, unlocking_script, locking_script));

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .null_dummy = false },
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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

    var failing_unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{ .null_fail = false },
    }, failing_unlocking_script, locking_script)));

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 999,
        .flags = .{ .null_fail = true },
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
        .flags = .{ .null_fail = true },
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{
            .der_signatures = true,
            .null_fail = false,
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.NullFail, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .der_signatures = true,
            .null_fail = true,
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
        },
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, locking_script));
}

test "engine multisig nulldummy takes precedence over nullfail" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .previous_satoshis = 999,
        .flags = .{
            .null_dummy = true,
            .null_fail = true,
        },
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var flags = ExecutionFlags.legacyReference();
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

test "engine checkmultisig not reports nullfail before false but after nulldummy precedence" {
    const allocator = std.testing.allocator;

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();

    const locking_script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer unlocking_bytes.deinit(allocator);
    try unlocking_bytes.append(allocator, @intFromEnum(opcode.Opcode.OP_1));
    const malformed_push = try encodePushDataElement(allocator, &nonempty_invalid_signature);
    defer allocator.free(malformed_push);
    try unlocking_bytes.appendSlice(allocator, malformed_push);
    const unlocking_script = Script.init(try unlocking_bytes.toOwnedSlice(allocator));
    defer allocator.free(unlocking_script.bytes);

    var flags = ExecutionFlags.legacyReference();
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
    try std.testing.expectError(error.NullDummy, verifyScripts(.{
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

    var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{ .utxo_after_genesis = false },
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
        .flags = .{ .clean_stack = true },
    }, Script.init(&[_]u8{}), Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.CleanStack, executeScript(.{
        .allocator = allocator,
        .flags = .{ .clean_stack = true },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine matches the go-sdk nop/codeseparator sanity row" {
    const allocator = std.testing.allocator;

    try std.testing.expect(try verifyScripts(.{
        .allocator = allocator,
        .flags = .{ .strict_encoding = true },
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

    var cat_script: std.ArrayListUnmanaged(u8) = .empty;
    defer cat_script.deinit(allocator);
    try appendEncodedPushForTest(allocator, &cat_script, "ab");
    try appendEncodedPushForTest(allocator, &cat_script, "cd");
    try cat_script.append(allocator, @intFromEnum(opcode.Opcode.OP_CAT));

    var cat_state = try executeLockingScriptToStateForTest(allocator, cat_script.items);
    defer cat_state.deinit(allocator);
    try expectExactStackItems(cat_state.stack.items, &.{"abcd"});

    var split_at_zero_script: std.ArrayListUnmanaged(u8) = .empty;
    defer split_at_zero_script.deinit(allocator);
    try appendEncodedPushForTest(allocator, &split_at_zero_script, "abc");
    try split_at_zero_script.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    try split_at_zero_script.append(allocator, @intFromEnum(opcode.Opcode.OP_SPLIT));

    var split_at_zero_state = try executeLockingScriptToStateForTest(allocator, split_at_zero_script.items);
    defer split_at_zero_state.deinit(allocator);
    try expectExactStackItems(split_at_zero_state.stack.items, &.{ "", "abc" });

    var split_at_len_script: std.ArrayListUnmanaged(u8) = .empty;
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
        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        var script_bytes: std.ArrayListUnmanaged(u8) = .empty;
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

    var min_script: std.ArrayListUnmanaged(u8) = .empty;
    defer min_script.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &min_script, -5);
    try appendScriptNumPushForTest(allocator, &min_script, 2);
    try min_script.append(allocator, @intFromEnum(opcode.Opcode.OP_MIN));
    var min_state = try executeLockingScriptToStateForTest(allocator, min_script.items);
    defer min_state.deinit(allocator);
    const min_expected = try encodeScriptNumBytesForTest(allocator, -5);
    defer allocator.free(min_expected);
    try expectExactStackItems(min_state.stack.items, &.{min_expected});

    var max_script: std.ArrayListUnmanaged(u8) = .empty;
    defer max_script.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &max_script, -5);
    try appendScriptNumPushForTest(allocator, &max_script, 2);
    try max_script.append(allocator, @intFromEnum(opcode.Opcode.OP_MAX));
    var max_state = try executeLockingScriptToStateForTest(allocator, max_script.items);
    defer max_state.deinit(allocator);
    const max_expected = try encodeScriptNumBytesForTest(allocator, 2);
    defer allocator.free(max_expected);
    try expectExactStackItems(max_state.stack.items, &.{max_expected});

    var within_inclusive_lower: std.ArrayListUnmanaged(u8) = .empty;
    defer within_inclusive_lower.deinit(allocator);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 3);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 3);
    try appendScriptNumPushForTest(allocator, &within_inclusive_lower, 5);
    try within_inclusive_lower.append(allocator, @intFromEnum(opcode.Opcode.OP_WITHIN));
    var within_inclusive_lower_state = try executeLockingScriptToStateForTest(allocator, within_inclusive_lower.items);
    defer within_inclusive_lower_state.deinit(allocator);
    try expectExactStackItems(within_inclusive_lower_state.stack.items, &.{&[_]u8{0x01}});

    var within_exclusive_upper: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{ .utxo_after_genesis = false },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
    })));
}

test "engine matches go top-level op_return tail handling rows" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.ReturnEncountered, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.legacyReference(),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        @intFromEnum(opcode.Opcode.OP_IF),
    })));

    var return_if_result = try executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        @intFromEnum(opcode.Opcode.OP_IF),
    }));
    defer return_if_result.deinit(allocator);
    try std.testing.expect(return_if_result.success);

    try std.testing.expectError(error.ReturnEncountered, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.legacyReference(),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    })));

    var return_bad_opcode_result = try executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0xba,
    }));
    defer return_bad_opcode_result.deinit(allocator);
    try std.testing.expect(return_bad_opcode_result.success);
}

test "engine ignores pushes after a post-genesis early return inside a conditional" {
    const allocator = std.testing.allocator;

    var result = try executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_RETURN),
        0x01, // direct push
        0x01, // one truthy byte
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    }));
    defer result.deinit(allocator);

    // The push after OP_RETURN is skipped, so the stack stays empty.
    try std.testing.expect(!result.success);
    try std.testing.expectEqual(@as(usize, 0), result.state.stack.items.len);
}

test "engine enforces op and stack limits" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.OpCountLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_ops = 1 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_DUP),
        @intFromEnum(opcode.Opcode.OP_DUP),
    })));

    try std.testing.expectError(error.StackSizeLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_stack_items = 2 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine enforces script element and script number length limits" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.ScriptTooBig, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_script_size = 2 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.ElementTooBig, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_script_element_size = 1 },
    }, Script.init(&[_]u8{
        0x02, 0xaa, 0xbb,
    })));

    try std.testing.expectError(error.ElementTooBig, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_script_element_size = 1 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        0x02,
        0xaa,
        0xbb,
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_1),
    })));

    try std.testing.expectError(error.NumberTooBig, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_script_number_length = 4 },
    }, Script.init(&[_]u8{
        0x05,                                0x00, 0x00, 0x00, 0x80, 0x00,
        @intFromEnum(opcode.Opcode.OP_1ADD),
    })));

    var bin2num_result = try executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_script_number_length = 1 },
    }, Script.init(&[_]u8{
        0x02,                                   0x01,                             0x00,
        @intFromEnum(opcode.Opcode.OP_BIN2NUM), @intFromEnum(opcode.Opcode.OP_1), @intFromEnum(opcode.Opcode.OP_EQUAL),
    }));
    defer bin2num_result.deinit(allocator);
    try std.testing.expect(bin2num_result.success);
}

test "engine can disable re-enabled BSV opcodes through flags" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnknownOpcode, executeScript(.{
        .allocator = allocator,
        .flags = .{ .enable_reenabled_opcodes = false },
    }, Script.init(&[_]u8{
        0x01,                               0xaa,
        0x01,                               0xbb,
        @intFromEnum(opcode.Opcode.OP_CAT),
    })));
}

test "engine verifies p2pkh end to end through checksig" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
    const previous_locking_script_bytes = @import("templates/p2pkh.zig").encode(pubkey_hash);
    const previous_locking_script = Script.init(&previous_locking_script_bytes);

    var tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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
        .flags = .{ .null_fail = true },
    }, unlocking_script, previous_locking_script));
}

test "engine treats malformed pubkeys as false unless strict pubkey policy is enabled" {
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
    const pubkey_push = try encodePushDataElement(allocator, &public_key.toCompressedSec1());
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
        .flags = .{ .strict_encoding = false, .strict_pubkey_encoding = false },
    }, Script.init(malformed_unlocking), previous_locking_script)));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .strict_pubkey_encoding = true },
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
    const pubkey_push = try encodePushDataElement(allocator, &public_key.toCompressedSec1());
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
        .flags = .{ .strict_encoding = false, .der_signatures = false },
    }, Script.init(malformed_unlocking), previous_locking_script)));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{ .strict_encoding = false, .der_signatures = true },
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
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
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
    const pubkey_push = try encodePushDataElement(allocator, &public_key.toCompressedSec1());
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
        .flags = .{
            .strict_encoding = false,
            .der_signatures = false,
        },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidSignatureEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = false,
            .der_signatures = true,
        },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine checksig accepts a valid hybrid pubkey when strict encoding is disabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.toCompressedSec1());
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
        @import("../transaction/templates/p2pkh_spend.zig").default_scope,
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
        .flags = .{
            .strict_encoding = false,
            .strict_pubkey_encoding = false,
        },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = true,
            .strict_pubkey_encoding = false,
        },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine checksig not treats an invalid hybrid pubkey as false unless strict encoding is enabled" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const std_public_key = try std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256.PublicKey.fromSec1(&public_key.toCompressedSec1());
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
        .flags = .{
            .strict_encoding = false,
            .strict_pubkey_encoding = false,
        },
    }, Script.init(unlocking), previous_locking_script));

    try std.testing.expectError(error.InvalidPublicKeyEncoding, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = previous_locking_script,
        .previous_satoshis = 1_000,
        .flags = .{
            .strict_encoding = true,
            .strict_pubkey_encoding = false,
        },
    }, Script.init(unlocking), previous_locking_script));
}

test "engine rejects missing forkid when forkid mode is enabled" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.IllegalForkId, checkHashTypeEncoding(.{
        .allocator = allocator,
    }, @intCast(sighash.SigHashType.all)));

    try checkHashTypeEncoding(.{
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
    const pubkey_push = try encodePushDataElement(allocator, &public_key.toCompressedSec1());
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
            .verify_bip143_sighash = false,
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
            .verify_bip143_sighash = true,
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

        var relaxed_flags = ExecutionFlags.legacyReference();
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

        var dersig_flags = ExecutionFlags.legacyReference();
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
            .verify_bip143_sighash = false,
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
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, previous_locking_script));
}

test "engine rejects reserved sighash bits under strict encoding" {
    const allocator = std.testing.allocator;

    // The chronicle bit without Chronicle-era flags is IllegalChronicle
    // (node SCRIPT_ERR_ILLEGAL_CHRONICLE).
    try std.testing.expectError(error.IllegalChronicle, checkHashTypeEncoding(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
            .strict_encoding = true,
            .chronicle = false,
        },
    }, 0x21));

    // With Chronicle-era flags the 0x21 hashtype (chronicle + ALL) is legal
    // when forkid enforcement is off (it selects the original digest).
    try checkHashTypeEncoding(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
            .strict_encoding = true,
            .chronicle = true,
        },
    }, 0x21);

    // Truly reserved bits (beyond ALL/NONE/SINGLE + known flags) still fail.
    try std.testing.expectError(error.InvalidSigHashType, checkHashTypeEncoding(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = true,
            .verify_bip143_sighash = true,
            .strict_encoding = true,
            .chronicle = true,
        },
    }, 0x04));
}

test "engine can disable forkid mode explicitly for legacy sighash policy" {
    const allocator = std.testing.allocator;

    try checkHashTypeEncoding(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
            .strict_encoding = true,
        },
    }, @intCast(sighash.SigHashType.all));

    try std.testing.expectError(error.IllegalForkId, checkHashTypeEncoding(.{
        .allocator = allocator,
        .flags = .{
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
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
    }, &high_s_der);
    try std.testing.expectError(error.HighS, checkSignatureEncoding(.{
        .allocator = allocator,
        .flags = .{ .strict_encoding = false, .low_s = true },
    }, &high_s_der));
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
        @intFromEnum(opcode.Opcode.OP_NOT),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const tx = @import("../transaction/transaction.zig").Transaction{
        .version = 1,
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

    var unlocking_bytes: std.ArrayListUnmanaged(u8) = .empty;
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
        .flags = .{
            .strict_encoding = false,
            .low_s = false,
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, locking_script));

    try std.testing.expectError(error.HighS, verifyScripts(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_locking_script = locking_script,
        .previous_satoshis = 1_500,
        .flags = .{
            .strict_encoding = false,
            .low_s = true,
            .enable_sighash_forkid = false,
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, locking_script));
}

test "engine honors op_codeseparator in checksig subscript" {
    const allocator = std.testing.allocator;
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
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
    } ++ public_key.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const signing_subscript_bytes = [_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        33,
    } ++ public_key.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_VERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_a_bytes = [_]u8{
        33,
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_VERIFY),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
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
    } ++ public_key_a.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const locking_script = Script.init(&locking_script_bytes);

    const subscript_b_bytes = [_]u8{
        33,
    } ++ public_key_b.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIGVERIFY),
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    };
    const subscript_c_bytes = [_]u8{
        33,
    } ++ public_key_c.toCompressedSec1() ++ [_]u8{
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
            .verify_bip143_sighash = false,
        },
    }, unlocking_script, locking_script));
}

test "legacy scriptCode strips remaining op_codeseparators after the active boundary" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    const script_code = try buildScriptCode(allocator, script, 2, &.{}, true);
    defer allocator.free(script_code.bytes);

    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    }, script_code.bytes);
}

test "forkid scriptCode preserves later op_codeseparators after the active boundary" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    });

    const script_code = try buildScriptCode(allocator, script, 2, &.{}, false);
    defer allocator.free(script_code.bytes);

    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKSIG),
    }, script_code.bytes);
}

test "engine multisig uses per-signature scriptCode normalization" {
    const allocator = std.testing.allocator;
    const script = Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    });
    const legacy_sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, @intCast(sighash.SigHashType.all) };
    const forkid_sig = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, @intCast(sighash.SigHashType.all | sighash.SigHashType.forkid) };
    const signatures = [_][]const u8{ &legacy_sig, &forkid_sig };

    var legacy_script_code: ?Script = null;
    var legacy_script_code_bytes: ?[]const u8 = null;
    defer if (legacy_script_code_bytes) |owned| allocator.free(owned);

    var forkid_script_code: ?Script = null;
    var forkid_script_code_bytes: ?[]const u8 = null;
    defer if (forkid_script_code_bytes) |owned| allocator.free(owned);

    const ctx: ExecutionContext = .{
        .allocator = allocator,
    };

    const legacy_code = try multisigScriptCodeForSignature(
        ctx,
        script,
        2,
        &signatures,
        &legacy_sig,
        &legacy_script_code,
        &legacy_script_code_bytes,
        &forkid_script_code,
        &forkid_script_code_bytes,
    );
    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    }, legacy_code.bytes);

    const forkid_code = try multisigScriptCodeForSignature(
        ctx,
        script,
        2,
        &signatures,
        &forkid_sig,
        &legacy_script_code,
        &legacy_script_code_bytes,
        &forkid_script_code,
        &forkid_script_code_bytes,
    );
    try std.testing.expectEqualSlices(u8, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_CODESEPARATOR),
        @intFromEnum(opcode.Opcode.OP_3),
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG),
    }, forkid_code.bytes);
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
            var flags = ExecutionFlags.legacyReference();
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
        .flags = ExecutionFlags.postGenesisBsv(),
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

    var flags = ExecutionFlags.legacyReference();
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

// ---------------------------------------------------------------------------
// Chronicle-era opcode tests
// ---------------------------------------------------------------------------

fn chronicleTestTx(version: i32) Transaction {
    return .{
        .version = version,
        .inputs = &[_]Input{
            .{
                .previous_outpoint = .{
                    .txid = .{ .bytes = @as([32]u8, @splat(0x21)) },
                    .index = 0,
                },
                .unlocking_script = Script.init(""),
                .sequence = 0xffff_fffe,
            },
        },
        .outputs = &[_]Output{
            .{ .satoshis = 1, .locking_script = Script.init("") },
        },
        .lock_time = 0,
    };
}

test "chronicle op_ver pushes the transaction version as 4-byte little endian" {
    const allocator = std.testing.allocator;
    const tx = chronicleTestTx(0x0102_0304);
    const version_le = [_]u8{ 0x04, 0x03, 0x02, 0x01 };

    var result = try executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = ExecutionFlags.postChronicleBsv(),
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_VER)}));
    defer result.deinit(allocator);
    try std.testing.expectEqualSlices(u8, &version_le, result.state.stack.items[0]);

    // Pre-Chronicle OP_VER is a bad opcode.
    try std.testing.expectError(error.UnknownOpcode, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_VER)})));

    // No transaction attached: cannot resolve the version.
    try std.testing.expectError(error.MissingTransactionContext, executeScript(.{
        .allocator = allocator,
        .input_index = 0,
        .flags = ExecutionFlags.postChronicleBsv(),
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_VER)})));
}

test "chronicle op_verif compares 4-byte little endian version for equality" {
    const allocator = std.testing.allocator;
    const tx = chronicleTestTx(2);
    const flags = ExecutionFlags.postChronicleBsv();

    // Push 4-byte LE of version 2, then VERIF <true> ELSE <false> ENDIF.
    const version_le = [_]u8{ 0x02, 0x00, 0x00, 0x00 };
    const match: u8 = 0x04; // pushdata of 4 bytes
    const script_match = [_]u8{ match, version_le[0], version_le[1], version_le[2], version_le[3] } ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_VERIF), 0x51, @intFromEnum(opcode.Opcode.OP_ELSE), 0x00, @intFromEnum(opcode.Opcode.OP_ENDIF) };
    var result = try executeScript(.{ .allocator = allocator, .tx = &tx, .input_index = 0, .flags = flags }, Script.init(&script_match));
    defer result.deinit(allocator);
    try std.testing.expect(result.state.stack.items.len > 0);
    try std.testing.expect(isTruthy(result.state.stack.items[result.state.stack.items.len - 1]));

    // Non-4-byte operand: VERIF must evaluate false (take ELSE).
    const script_non4 = [_]u8{ 0x01, 0x02, @intFromEnum(opcode.Opcode.OP_VERIF), 0x00, @intFromEnum(opcode.Opcode.OP_ELSE), 0x51, @intFromEnum(opcode.Opcode.OP_ENDIF) };
    var result2 = try executeScript(.{ .allocator = allocator, .tx = &tx, .input_index = 0, .flags = flags }, Script.init(&script_non4));
    defer result2.deinit(allocator);
    try std.testing.expect(isTruthy(result2.state.stack.items[result2.state.stack.items.len - 1]));

    // VERNOTIF inverts: matching version takes the ELSE (false) branch.
    const script_vernotif = [_]u8{ match, version_le[0], version_le[1], version_le[2], version_le[3] } ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_VERNOTIF), 0x00, @intFromEnum(opcode.Opcode.OP_ELSE), 0x51, @intFromEnum(opcode.Opcode.OP_ENDIF) };
    var result3 = try executeScript(.{ .allocator = allocator, .tx = &tx, .input_index = 0, .flags = flags }, Script.init(&script_vernotif));
    defer result3.deinit(allocator);
    try std.testing.expect(isTruthy(result3.state.stack.items[result3.state.stack.items.len - 1]));

    // Pre-Chronicle: executed VERIF is a bad opcode.
    try std.testing.expectError(error.UnknownOpcode, executeScript(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{ @intFromEnum(opcode.Opcode.OP_VERIF), 0x51, @intFromEnum(opcode.Opcode.OP_ENDIF) })));
}

test "chronicle op_substr matches the spec BSV Blockchain vector" {
    const allocator = std.testing.allocator;
    // Spec example: "BSV Blockchain" OP_4 OP_5 OP_SUBSTR -> "Block"
    const script = [_]u8{0x0e} ++ "BSV Blockchain"[0..] ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_4), @intFromEnum(opcode.Opcode.OP_5), @intFromEnum(opcode.Opcode.OP_SUBSTR) };

    var result = try executeScript(.{ .allocator = allocator, .flags = ExecutionFlags.postChronicleBsv() }, Script.init(script[0..]));
    defer result.deinit(allocator);
    try std.testing.expectEqualStrings("Block", result.state.stack.items[0]);

    // Negative offset -> range error.
    const bad_offset = [_]u8{ 0x01, 0x0e, @intFromEnum(opcode.Opcode.OP_1NEGATE), 0x01, 0x00, @intFromEnum(opcode.Opcode.OP_SUBSTR) };
    try std.testing.expectError(error.InvalidNumberRange, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postChronicleBsv(),
    }, Script.init(&bad_offset)));

    // Length exceeding the source tail -> range error.
    const len_overrun = [_]u8{ 0x02, 0x61, 0x61, @intFromEnum(opcode.Opcode.OP_1), 0x02, 0x00, 0x01, @intFromEnum(opcode.Opcode.OP_SUBSTR) };
    try std.testing.expectError(error.InvalidNumberRange, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postChronicleBsv(),
    }, Script.init(&len_overrun)));
}

test "chronicle op_left and op_right match the spec vectors" {
    const allocator = std.testing.allocator;

    // "BSV Blockchain" OP_3 OP_LEFT -> "BSV"
    const left_script = [_]u8{0x0e} ++ "BSV Blockchain"[0..] ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_3), @intFromEnum(opcode.Opcode.OP_LEFT) };
    var left_result = try executeScript(.{ .allocator = allocator, .flags = ExecutionFlags.postChronicleBsv() }, Script.init(left_script[0..]));
    defer left_result.deinit(allocator);
    try std.testing.expectEqualStrings("BSV", left_result.state.stack.items[0]);

    // "BSV Blockchain" OP_5 OP_RIGHT -> "chain"
    const right_script = [_]u8{0x0e} ++ "BSV Blockchain"[0..] ++
        [_]u8{ @intFromEnum(opcode.Opcode.OP_5), @intFromEnum(opcode.Opcode.OP_RIGHT) };
    var right_result = try executeScript(.{ .allocator = allocator, .flags = ExecutionFlags.postChronicleBsv() }, Script.init(right_script[0..]));
    defer right_result.deinit(allocator);
    try std.testing.expectEqualStrings("chain", right_result.state.stack.items[0]);

    // Zero-length is allowed for LEFT/RIGHT.
    const zero_script = [_]u8{ 0x02, 0x61, 0x61, 0x00, @intFromEnum(opcode.Opcode.OP_LEFT) };
    var zero_result = try executeScript(.{ .allocator = allocator, .flags = ExecutionFlags.postChronicleBsv() }, Script.init(&zero_script));
    defer zero_result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), zero_result.state.stack.items[0].len);

    // Negative length -> range error.
    const neg_script = [_]u8{ 0x01, 0x61, @intFromEnum(opcode.Opcode.OP_1NEGATE), @intFromEnum(opcode.Opcode.OP_LEFT) };
    try std.testing.expectError(error.InvalidNumberRange, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postChronicleBsv(),
    }, Script.init(&neg_script)));
}

test "chronicle op_lshiftnum and op_rshiftnum shift numbers preserving sign" {
    const allocator = std.testing.allocator;
    const flags = ExecutionFlags.postChronicleBsv();

    // 20 OP_2 LSHIFTNUM -> 80
    const lsh = [_]u8{ 0x01, 0x14, @intFromEnum(opcode.Opcode.OP_2), @intFromEnum(opcode.Opcode.OP_LSHIFTNUM) };
    var lsh_result = try executeScript(.{ .allocator = allocator, .flags = flags }, Script.init(&lsh));
    defer lsh_result.deinit(allocator);
    var lsh_num = try num.ScriptNum.bin2num(allocator, lsh_result.state.stack.items[0]);
    defer lsh_num.deinit();
    try std.testing.expect(lsh_num.eql(&num.ScriptNum.fromInt(80)));

    // 20 OP_2 RSHIFTNUM -> 5
    const rsh = [_]u8{ 0x01, 0x14, @intFromEnum(opcode.Opcode.OP_2), @intFromEnum(opcode.Opcode.OP_RSHIFTNUM) };
    var rsh_result = try executeScript(.{ .allocator = allocator, .flags = flags }, Script.init(&rsh));
    defer rsh_result.deinit(allocator);
    var rsh_num = try num.ScriptNum.bin2num(allocator, rsh_result.state.stack.items[0]);
    defer rsh_num.deinit();
    try std.testing.expect(rsh_num.eql(&num.ScriptNum.fromInt(5)));

    // -5 OP_1 RSHIFTNUM -> -2 (truncation toward zero, sign preserved)
    const neg_rsh = [_]u8{ 0x01, 0x85, @intFromEnum(opcode.Opcode.OP_1), @intFromEnum(opcode.Opcode.OP_RSHIFTNUM) };
    var neg_result = try executeScript(.{ .allocator = allocator, .flags = flags }, Script.init(&neg_rsh));
    defer neg_result.deinit(allocator);
    var neg_num = try num.ScriptNum.bin2num(allocator, neg_result.state.stack.items[0]);
    defer neg_num.deinit();
    try std.testing.expect(neg_num.eql(&num.ScriptNum.fromInt(-2)));

    // Negative shift count -> range error.
    const neg_shift = [_]u8{ 0x01, 0x14, @intFromEnum(opcode.Opcode.OP_1NEGATE), @intFromEnum(opcode.Opcode.OP_LSHIFTNUM) };
    try std.testing.expectError(error.InvalidNumberRange, executeScript(.{
        .allocator = allocator,
        .flags = flags,
    }, Script.init(&neg_shift)));

    // Pre-Chronicle these bytes behave as NOPs (not shifts).
    const pre = [_]u8{ 0x01, 0x14, @intFromEnum(opcode.Opcode.OP_2), @intFromEnum(opcode.Opcode.OP_LSHIFTNUM), 0x51 };
    var pre_result = try executeScript(.{ .allocator = allocator, .flags = ExecutionFlags.postGenesisBsv() }, Script.init(&pre));
    defer pre_result.deinit(allocator);
    // Stack: 20, 2 (LSHIFTNUM was a NOP), 1 -> top is 1 (truthy).
    try std.testing.expect(isTruthy(pre_result.state.stack.items[pre_result.state.stack.items.len - 1]));

    // Pre-Chronicle + discourage_upgradable_nops -> error.
    var discouraged = ExecutionFlags.postGenesisBsv();
    discouraged.discourage_upgradable_nops = true;
    try std.testing.expectError(error.DiscourageUpgradableNops, executeScript(.{
        .allocator = allocator,
        .flags = discouraged,
    }, Script.init(&[_]u8{ @intFromEnum(opcode.Opcode.OP_1), @intFromEnum(opcode.Opcode.OP_LSHIFTNUM) })));
}

test "chronicle op_lshiftnum enforces the script number length cap" {
    const allocator = std.testing.allocator;
    var capped = ExecutionFlags.postChronicleBsv();
    capped.max_script_number_length = 4;

    // 1 << 40 needs 6 bytes: exceeds the 4-byte cap.
    const script = [_]u8{ 0x01, 0x01, 0x01, 0x28, @intFromEnum(opcode.Opcode.OP_LSHIFTNUM) };
    try std.testing.expectError(error.NumberTooBig, executeScript(.{
        .allocator = allocator,
        .flags = capped,
    }, Script.init(script[0..])));

    // Within the cap: 1 << 8 = 256 needs 2 bytes.
    const ok_script = [_]u8{ 0x01, 0x01, 0x01, 0x08, @intFromEnum(opcode.Opcode.OP_LSHIFTNUM) };
    var result = try executeScript(.{ .allocator = allocator, .flags = capped }, Script.init(&ok_script));
    defer result.deinit(allocator);
    var shifted = try num.ScriptNum.bin2num(allocator, result.state.stack.items[0]);
    defer shifted.deinit();
    try std.testing.expect(shifted.eql(&num.ScriptNum.fromInt(256)));
}

test "chronicle op_2mul and op_2div double and halve the stack number" {
    const allocator = std.testing.allocator;
    const flags = ExecutionFlags.postChronicleBsv();

    // 21 OP_2MUL -> 42
    const mul = [_]u8{ 0x01, 0x15, @intFromEnum(opcode.Opcode.OP_2MUL) };
    var mul_result = try executeScript(.{ .allocator = allocator, .flags = flags }, Script.init(&mul));
    defer mul_result.deinit(allocator);
    var mul_num = try num.ScriptNum.bin2num(allocator, mul_result.state.stack.items[0]);
    defer mul_num.deinit();
    try std.testing.expect(mul_num.eql(&num.ScriptNum.fromInt(42)));

    // -7 OP_2DIV -> -3 (truncation toward zero)
    const div = [_]u8{ 0x01, 0x87, @intFromEnum(opcode.Opcode.OP_2DIV) };
    var div_result = try executeScript(.{ .allocator = allocator, .flags = flags }, Script.init(&div));
    defer div_result.deinit(allocator);
    var div_num = try num.ScriptNum.bin2num(allocator, div_result.state.stack.items[0]);
    defer div_num.deinit();
    try std.testing.expect(div_num.eql(&num.ScriptNum.fromInt(-3)));

    // Post-genesis pre-chronicle: disabled.
    try std.testing.expectError(error.DisabledOpcode, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.postGenesisBsv(),
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_2MUL)})));

    // Pre-genesis: disabled opcode.
    try std.testing.expectError(error.DisabledOpcode, executeScript(.{
        .allocator = allocator,
        .flags = ExecutionFlags.legacyReference(),
    }, Script.init(&[_]u8{@intFromEnum(opcode.Opcode.OP_2MUL)})));
}

test "chronicle malleability rules relax for version > 1 transactions and stay for version 1" {
    const allocator = std.testing.allocator;
    const tx_v2 = chronicleTestTx(2);
    const tx_v1 = chronicleTestTx(1);

    // Dirty stack: <1> <2> — clean_stack requires exactly one item.
    const dirty = Script.init(&[_]u8{ 0x51, 0x52 });

    var relaxed = ExecutionFlags.postChronicleBsv();
    relaxed.clean_stack = true;

    // Version 2 post-Chronicle: relaxed, dirty stack passes.
    var r2 = try executeScript(.{ .allocator = allocator, .tx = &tx_v2, .input_index = 0, .flags = relaxed }, dirty);
    defer r2.deinit(allocator);

    // Version 1: still enforced.
    try std.testing.expectError(error.CleanStack, executeScript(.{
        .allocator = allocator,
        .tx = &tx_v1,
        .input_index = 0,
        .flags = relaxed,
    }, dirty));

    // Chronicle era flag off: enforced even at version 2.
    var pre_chronicle = ExecutionFlags.postGenesisBsv();
    pre_chronicle.clean_stack = true;
    try std.testing.expectError(error.CleanStack, executeScript(.{
        .allocator = allocator,
        .tx = &tx_v2,
        .input_index = 0,
        .flags = pre_chronicle,
    }, dirty));

    // No tx attached: conservative default keeps enforcing (option A).
    try std.testing.expectError(error.CleanStack, executeScript(.{
        .allocator = allocator,
        .flags = relaxed,
    }, dirty));
}

test "chronicle minimal-if relaxes for version 2 transactions" {
    const allocator = std.testing.allocator;
    const tx_v2 = chronicleTestTx(2);
    const tx_v1 = chronicleTestTx(1);

    var flags = ExecutionFlags.postChronicleBsv();
    flags.minimal_if = true;

    // Push 0x05 0x00 (non-minimal true) then IF: minimal_if requires 0x01.
    const nonminimal_if = Script.init(&[_]u8{ 0x02, 0x05, 0x00, @intFromEnum(opcode.Opcode.OP_IF), 0x51, @intFromEnum(opcode.Opcode.OP_ENDIF) });

    // Version 2: relaxed.
    var r2 = try executeScript(.{ .allocator = allocator, .tx = &tx_v2, .input_index = 0, .flags = flags }, nonminimal_if);
    defer r2.deinit(allocator);

    // Version 1: enforced.
    try std.testing.expectError(error.MinimalIf, executeScript(.{
        .allocator = allocator,
        .tx = &tx_v1,
        .input_index = 0,
        .flags = flags,
    }, nonminimal_if));
}

test "engine signs unlocking-script CHECKSIG against the unlocking script pre-Chronicle" {
    const allocator = std.testing.allocator;

    const private_key = try crypto.PrivateKey.fromBytes(@as([32]u8, @splat(0x11)));
    const pubkey = try private_key.publicKey();
    const pubkey_sec1 = pubkey.toCompressedSec1();

    const tx = Transaction{
        .version = 1,
        .inputs = &[_]Input{.{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(0x22)) },
                .index = 0,
            },
            .unlocking_script = .{ .bytes = "" },
            .sequence = 0xffff_ffff,
        }},
        .outputs = &[_]Output{.{
            .satoshis = 1_000,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        }},
        .lock_time = 0,
    };

    // Pre-Chronicle scriptCode for CHECKSIG in scriptSig: the scriptSig
    // itself with the signature push removed.
    var script_code_bytes: [35]u8 = undefined;
    script_code_bytes[0] = 33;
    @memcpy(script_code_bytes[1..34], &pubkey_sec1);
    script_code_bytes[34] = @intFromEnum(opcode.Opcode.OP_CHECKSIG);
    const script_code = Script.init(&script_code_bytes);

    const digest = try sighash.digest(allocator, &tx, 0, script_code, 0, sighash.SigHashType.all);
    const der = try private_key.signDigest256(digest.bytes);
    const tx_sig = crypto.TxSignature{ .der = der, .sighash_type = sighash.SigHashType.all };
    const sig_bytes = try tx_sig.toChecksigFormat(allocator);
    defer allocator.free(sig_bytes);

    var unlocking: std.ArrayListUnmanaged(u8) = .empty;
    defer unlocking.deinit(allocator);
    try unlocking.append(allocator, @intCast(sig_bytes.len));
    try unlocking.appendSlice(allocator, sig_bytes);
    try unlocking.append(allocator, 33);
    try unlocking.appendSlice(allocator, &pubkey_sec1);
    try unlocking.append(allocator, @intFromEnum(opcode.Opcode.OP_CHECKSIG));

    var state: ExecutionState = .{};
    defer state.deinit(allocator);
    try executeUnlockingScript(.{
        .allocator = allocator,
        .tx = &tx,
        .previous_locking_script = Script.init(&[_]u8{0x51}),
        .flags = ExecutionFlags.legacyReference(),
    }, &state, Script.init(unlocking.items));

    try std.testing.expectEqual(@as(usize, 1), state.stack.items.len);
    try std.testing.expect(isTruthy(state.stack.items[0]));

    // OP_CODESEPARATOR in the unlocking script shifts the scriptCode start;
    // the signature above still covers the normalized suffix.
    var unlocking_codesep: std.ArrayListUnmanaged(u8) = .empty;
    defer unlocking_codesep.deinit(allocator);
    try unlocking_codesep.append(allocator, @intFromEnum(opcode.Opcode.OP_CODESEPARATOR));
    try unlocking_codesep.appendSlice(allocator, unlocking.items);

    var codesep_state: ExecutionState = .{};
    defer codesep_state.deinit(allocator);
    try executeUnlockingScript(.{
        .allocator = allocator,
        .tx = &tx,
        .previous_locking_script = Script.init(&[_]u8{0x51}),
        .flags = ExecutionFlags.legacyReference(),
    }, &codesep_state, Script.init(unlocking_codesep.items));

    try std.testing.expectEqual(@as(usize, 1), codesep_state.stack.items.len);
    try std.testing.expect(isTruthy(codesep_state.stack.items[0]));
}

test "engine counts ops in untaken branches and for else/endif" {
    const allocator = std.testing.allocator;

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(allocator);
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_0));
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_IF));
    for (0..10) |_| try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_NOP));
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_ENDIF));
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_1));

    try std.testing.expectError(error.OpCountLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_ops = 5 },
    }, Script.init(buf.items)));

    // ELSE and ENDIF are counted too: IF + ELSE + ENDIF = 3.
    try std.testing.expectError(error.OpCountLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_ops = 2 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_IF),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine counts CHECKMULTISIG keys against the op limit" {
    const allocator = std.testing.allocator;
    var dummy_pubkey: [33]u8 = @splat(0);
    dummy_pubkey[0] = 0x02;

    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(allocator);
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_0)); // dummy
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_0)); // zero signatures
    for (0..10) |_| {
        try buf.append(allocator, dummy_pubkey.len);
        try buf.appendSlice(allocator, &dummy_pubkey);
    }
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_10)); // key count
    try buf.append(allocator, @intFromEnum(opcode.Opcode.OP_CHECKMULTISIG));

    try std.testing.expectError(error.OpCountLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_ops = 5 },
    }, Script.init(buf.items)));
}

test "engine applies the op limit per script" {
    const allocator = std.testing.allocator;
    var state: ExecutionState = .{};
    defer state.deinit(allocator);
    const ctx: ExecutionContext = .{ .allocator = allocator, .flags = .{ .max_ops = 3 } };

    try executeUnlockingScript(ctx, &state, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_NOP),
        @intFromEnum(opcode.Opcode.OP_NOP),
    }));
    try executeLockingScript(ctx, &state, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_NOP),
        @intFromEnum(opcode.Opcode.OP_NOP),
        @intFromEnum(opcode.Opcode.OP_1),
    }));
}

test "engine limits the combined stack and altstack depth" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.StackSizeLimitExceeded, executeScript(.{
        .allocator = allocator,
        .flags = .{ .max_stack_items = 2 },
    }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_TOALTSTACK),
        @intFromEnum(opcode.Opcode.OP_1),
    })));
}

test "engine executes a PUSHDATA4 push" {
    const allocator = std.testing.allocator;
    var state = try executeLockingScriptToStateForTest(allocator, &[_]u8{
        @intFromEnum(opcode.Opcode.OP_PUSHDATA4), 3, 0, 0, 0, 'a', 'b', 'c',
    });
    defer state.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), state.stack.items.len);
    try std.testing.expectEqualSlices(u8, "abc", state.stack.items[0]);
}

test "engine executes OP_NOTIF branches" {
    const allocator = std.testing.allocator;

    var taken = try executeScript(.{ .allocator = allocator }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0),
        @intFromEnum(opcode.Opcode.OP_NOTIF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    }));
    defer taken.deinit(allocator);
    try std.testing.expect(taken.success);
    try std.testing.expectEqualSlices(u8, &[_]u8{1}, taken.state.stack.items[0]);

    var not_taken = try executeScript(.{ .allocator = allocator }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_NOTIF),
        @intFromEnum(opcode.Opcode.OP_1),
        @intFromEnum(opcode.Opcode.OP_ELSE),
        @intFromEnum(opcode.Opcode.OP_2),
        @intFromEnum(opcode.Opcode.OP_ENDIF),
    }));
    defer not_taken.deinit(allocator);
    try std.testing.expect(not_taken.success);
    try std.testing.expectEqualSlices(u8, &[_]u8{2}, not_taken.state.stack.items[0]);
}

test "engine executes CHECKMULTISIGVERIFY with zero signatures" {
    const allocator = std.testing.allocator;
    var dummy_pubkey: [33]u8 = @splat(0);
    dummy_pubkey[0] = 0x02;

    var result = try executeScript(.{ .allocator = allocator }, Script.init(&[_]u8{
        @intFromEnum(opcode.Opcode.OP_0), // dummy
        @intFromEnum(opcode.Opcode.OP_0), // zero signatures
        33,
    } ++ dummy_pubkey ++ [_]u8{
        @intFromEnum(opcode.Opcode.OP_1), // one key
        @intFromEnum(opcode.Opcode.OP_CHECKMULTISIGVERIFY),
        @intFromEnum(opcode.Opcode.OP_1),
    }));
    defer result.deinit(allocator);
    try std.testing.expect(result.success);
}
