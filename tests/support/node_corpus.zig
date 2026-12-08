//! The node's script test corpus: bitcoin-sv v1.2.3 `src/test/data/script_tests.json`,
//! byte-identical to go-sdk's `script/interpreter/data/script_tests.json` from v1.7.2 on.
//! Row layout: `[[amount]?, "txn version", scriptSig, scriptPubKey, flags, expected, comment?]`;
//! a one-item row is a comment. Rows run as the node's own harness runs them
//! (bitcoin-sv `src/test/script_tests.cpp` DoTest): a crediting transaction
//! (version 1, one null-prevout input with scriptSig `OP_0 OP_0`, one output of
//! `amount` to scriptPubKey) and a spending transaction (the row's version, one
//! input spending the crediting output with the row's scriptSig, one empty
//! output of `amount`, lock time 0), consensus limits, and CLEANSTACK implying P2SH.
const std = @import("std");
const bsvz = @import("bsvz");
const go_asm = @import("go_asm.zig");
const node_word = @import("node_word.zig");

const Script = bsvz.script.Script;

pub const corpus_path = "../go-sdk/script/interpreter/data/script_tests.json";

pub const Row = struct {
    index: usize,
    amount: i64,
    tx_version: i32,
    unlocking_asm: []const u8,
    locking_asm: []const u8,
    flags_text: []const u8,
    expected: []const u8,
    comment: []const u8,
};

pub const Entry = union(enum) {
    comment: []const u8,
    row: Row,
};

pub const Corpus = struct {
    file: []u8,
    parsed: std.json.Parsed(std.json.Value),

    pub fn load(allocator: std.mem.Allocator) !Corpus {
        const file = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, corpus_path, allocator, .limited(8 * 1024 * 1024));
        errdefer allocator.free(file);
        const parsed = try std.json.parseFromSlice(std.json.Value, allocator, file, .{});
        errdefer parsed.deinit();
        if (parsed.value != .array) return error.InvalidCorpus;
        return .{ .file = file, .parsed = parsed };
    }

    pub fn deinit(self: *Corpus, allocator: std.mem.Allocator) void {
        self.parsed.deinit();
        allocator.free(self.file);
    }

    pub fn len(self: Corpus) usize {
        return self.parsed.value.array.items.len;
    }

    pub fn entry(self: Corpus, index: usize) !Entry {
        const value = self.parsed.value.array.items[index];
        if (value != .array) return error.InvalidCorpusRow;
        const items = value.array.items;
        if (items.len == 1) {
            if (items[0] != .string) return error.InvalidCorpusRow;
            return .{ .comment = items[0].string };
        }

        var pos: usize = 0;
        var amount: i64 = 0;
        if (items.len > 0 and items[0] == .array) {
            const amount_items = items[0].array.items;
            if (amount_items.len != 1) return error.InvalidCorpusRow;
            // The node reads the amount in BSV (AmountFromValue) and scales it to satoshis.
            const bsv: f64 = switch (amount_items[0]) {
                .float => |f| f,
                .integer => |i| @floatFromInt(i),
                else => return error.InvalidCorpusRow,
            };
            amount = @intFromFloat(@round(bsv * 100_000_000.0));
            pos = 1;
        }
        const rest = items[pos..];
        if (rest.len != 5 and rest.len != 6) return error.InvalidCorpusRow;
        for (rest) |item| if (item != .string) return error.InvalidCorpusRow;

        return .{ .row = .{
            .index = index,
            .amount = amount,
            .tx_version = try std.fmt.parseInt(i32, rest[0].string, 10),
            .unlocking_asm = rest[1].string,
            .locking_asm = rest[2].string,
            .flags_text = rest[3].string,
            .expected = rest[4].string,
            .comment = if (rest.len == 6) rest[5].string else "",
        } };
    }
};

/// The node word a row's flag list names. CLEANSTACK implies P2SH, as in the
/// node's harness. An unknown token is an error.
pub fn rowWord(flags_text: []const u8) !u32 {
    var word: u32 = 0;
    var parts = std.mem.tokenizeScalar(u8, flags_text, ',');
    while (parts.next()) |raw| {
        const name = std.mem.trim(u8, raw, " \t\r\n");
        if (name.len == 0) continue;
        word |= node_word.bitForName(name) orelse return error.UnknownFlagToken;
    }
    if (word & node_word.bit.CLEANSTACK != 0) word |= node_word.bit.P2SH;
    return word;
}

pub const Outcome = bsvz.script.thread.VerificationOutcome;

/// Runs one row through bsvz and returns its outcome.
pub fn runRow(allocator: std.mem.Allocator, row: Row) !Outcome {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const unlocking_bytes = try go_asm.assembleScript(arena, row.unlocking_asm);
    const locking_bytes = try go_asm.assembleScript(arena, row.locking_asm);
    const word = try rowWord(row.flags_text);

    var crediting_inputs = [_]bsvz.transaction.Input{.{
        .previous_outpoint = .{ .txid = .{ .bytes = @as([32]u8, @splat(0)) }, .index = std.math.maxInt(u32) },
        .unlocking_script = Script.init(&.{ 0x00, 0x00 }),
        .sequence = 0xffff_ffff,
    }};
    var crediting_outputs = [_]bsvz.transaction.Output{.{
        .satoshis = row.amount,
        .locking_script = Script.init(locking_bytes),
    }};
    var crediting_tx = bsvz.transaction.Transaction{
        .version = 1,
        .inputs = &crediting_inputs,
        .outputs = &crediting_outputs,
        .lock_time = 0,
    };
    const crediting_txid = try crediting_tx.txid(arena);

    var spending_inputs = [_]bsvz.transaction.Input{.{
        .previous_outpoint = .{ .txid = crediting_txid, .index = 0 },
        .unlocking_script = Script.init(unlocking_bytes),
        .sequence = 0xffff_ffff,
    }};
    var spending_outputs = [_]bsvz.transaction.Output{.{
        .satoshis = row.amount,
        .locking_script = Script.init(&.{}),
    }};
    const spending_tx = bsvz.transaction.Transaction{
        .version = row.tx_version,
        .inputs = &spending_inputs,
        .outputs = &spending_outputs,
        .lock_time = 0,
    };

    return node_word.verifyInput(allocator, &spending_tx, 0, crediting_outputs[0], word);
}

/// Whether bsvz's outcome is in the node error class `expected` names
/// (bitcoin-sv `ScriptErrorString` names as the corpus writes them).
pub fn outcomeMatches(expected: []const u8, outcome: Outcome) !bool {
    const class = classes.get(expected) orelse return error.UnknownExpectedClass;
    return switch (outcome) {
        .success => class.success,
        .false_result => class.false_result,
        .script_error => |err| blk: {
            for (class.errors) |candidate| {
                if (candidate == err) break :blk true;
            }
            break :blk false;
        },
    };
}

/// Whether the outcome is the node's verdict (valid or not), ignoring the class.
pub fn verdictMatches(expected: []const u8, outcome: Outcome) bool {
    return std.mem.eql(u8, expected, "OK") == (outcome == .success);
}

const Class = struct {
    success: bool = false,
    false_result: bool = false,
    errors: []const anyerror = &.{},
};

/// Node error class -> the bsvz outcomes that are that class. bsvz reports
/// VERIFY-family failures as a false result, and in a few places names a
/// failure more finely than the node does; each such case is listed here.
const classes = std.StaticStringMap(Class).initComptime(.{
    .{ "OK", Class{ .success = true } },
    .{ "EVAL_FALSE", Class{ .false_result = true } },
    .{ "VERIFY", Class{ .false_result = true } },
    .{ "EQUALVERIFY", Class{ .false_result = true } },
    .{ "CHECKSIGVERIFY", Class{ .false_result = true } },
    .{ "CHECKMULTISIGVERIFY", Class{ .false_result = true } },
    .{ "NUMEQUALVERIFY", Class{ .false_result = true } },
    // A truncated push is a parse failure, which the node reports as BAD_OPCODE.
    .{ "BAD_OPCODE", Class{ .errors = &.{ error.UnknownOpcode, error.InvalidPushData } } },
    .{ "DISABLED_OPCODE", Class{ .errors = &.{error.UnknownOpcode} } },
    .{ "INVALID_STACK_OPERATION", Class{ .errors = &.{ error.StackUnderflow, error.InvalidStackIndex } } },
    .{ "INVALID_ALTSTACK_OPERATION", Class{ .errors = &.{error.AltStackUnderflow} } },
    .{ "UNBALANCED_CONDITIONAL", Class{ .errors = &.{error.UnbalancedConditionals} } },
    .{ "OP_RETURN", Class{ .errors = &.{error.ReturnEncountered} } },
    .{ "MINIMALDATA", Class{ .errors = &.{error.MinimalData} } },
    .{ "SCRIPTNUM_MINENCODE", Class{ .errors = &.{error.MinimalData} } },
    .{ "MINIMALIF", Class{ .errors = &.{error.MinimalIf} } },
    .{ "SPLIT_RANGE", Class{ .errors = &.{ error.InvalidSplitPosition, error.InvalidStackIndex } } },
    .{ "INVALID_NUMBER_RANGE", Class{ .errors = &.{ error.NumberTooBig, error.NegativeShift } } },
    .{ "SCRIPTNUM_OVERFLOW", Class{ .errors = &.{error.NumberTooBig} } },
    // The node's big-number library refusing an operand or result too large for it.
    .{ "BIG_INT", Class{ .errors = &.{error.NumberTooBig} } },
    .{ "OPERAND_SIZE", Class{ .errors = &.{error.InvalidOperandSize} } },
    .{ "DIV_BY_ZERO", Class{ .errors = &.{error.DivisionByZero} } },
    .{ "MOD_BY_ZERO", Class{ .errors = &.{error.DivisionByZero} } },
    .{ "SIG_DER", Class{ .errors = &.{error.InvalidSignatureEncoding} } },
    .{ "PUBKEYTYPE", Class{ .errors = &.{error.InvalidPublicKeyEncoding} } },
    .{ "SIG_HASHTYPE", Class{ .errors = &.{error.InvalidSigHashType} } },
    .{ "ILLEGAL_FORKID", Class{ .errors = &.{error.IllegalForkId} } },
    // bsvz names a missing FORKID bit with the same error as a forbidden one.
    .{ "MUST_USE_FORKID", Class{ .errors = &.{error.IllegalForkId} } },
    .{ "NULLFAIL", Class{ .errors = &.{error.NullFail} } },
    .{ "SIG_HIGH_S", Class{ .errors = &.{error.HighS} } },
    .{ "SIG_NULLDUMMY", Class{ .errors = &.{error.NullDummy} } },
    .{ "PUBKEY_COUNT", Class{ .errors = &.{ error.InvalidMultisigKeyCount, error.InvalidStackIndex } } },
    .{ "SIG_COUNT", Class{ .errors = &.{ error.InvalidMultisigSignatureCount, error.InvalidStackIndex } } },
    .{ "SIG_PUSHONLY", Class{ .errors = &.{error.SigPushOnly} } },
    .{ "CLEANSTACK", Class{ .errors = &.{error.CleanStack} } },
    .{ "STACK_SIZE", Class{ .errors = &.{error.StackSizeLimitExceeded} } },
    .{ "SCRIPT_SIZE", Class{ .errors = &.{error.ScriptTooBig} } },
    .{ "PUSH_SIZE", Class{ .errors = &.{ error.ElementTooBig, error.NumberTooBig } } },
    .{ "OP_COUNT", Class{ .errors = &.{error.OpCountLimitExceeded} } },
    .{ "DISCOURAGE_UPGRADABLE_NOPS", Class{ .errors = &.{error.DiscourageUpgradableNops} } },
    .{ "NEGATIVE_LOCKTIME", Class{ .errors = &.{error.NegativeLockTime} } },
    .{ "UNSATISFIED_LOCKTIME", Class{ .errors = &.{error.UnsatisfiedLockTime} } },
});
