const std = @import("std");
const limits = @import("limits.zig");
const opcode = @import("opcode.zig");
const Script = @import("script.zig").Script;
const Transaction = @import("../transaction/transaction.zig").Transaction;
const Output = @import("../transaction/output.zig").Output;

/// The node's script-verify flag word (bitcoin-sv script/script_flags.h), one
/// field per bit. The engine derives every limit from the coin era the word
/// names, as the node's make_eval_script_params does with consensus limits.
///
/// The default is 0x3d462f, the word a mainnet block applies today to a coin
/// created after Chronicle. Use `fromNodeWord` for any other word, and
/// `ActivationHeights.blockValidationWord` to get the word for a coin height
/// and a spend height.
pub const ExecutionFlags = struct {
    p2sh: bool = true,
    strict_encoding: bool = true,
    der_signatures: bool = true,
    low_s: bool = true,
    null_dummy: bool = false,
    sig_push_only: bool = true,
    minimal_data: bool = false,
    discourage_upgradable_nops: bool = false,
    clean_stack: bool = false,
    verify_check_locktime: bool = true,
    verify_check_sequence: bool = true,
    minimal_if: bool = false,
    null_fail: bool = true,
    compressed_pubkey_type: bool = false,
    enable_sighash_forkid: bool = true,
    /// The spending block is at or after Genesis.
    genesis: bool = true,
    /// The coin (the output being spent) was mined at or after Genesis.
    utxo_after_genesis: bool = true,
    /// The spending block is at or after Chronicle.
    chronicle: bool = true,
    /// The coin was mined at or after Chronicle; requires `utxo_after_genesis`
    /// (the engine returns `error.InvalidFlags` otherwise).
    utxo_after_chronicle: bool = true,

    pub const Bit = struct {
        pub const p2sh: u32 = 1 << 0;
        pub const strict_encoding: u32 = 1 << 1;
        pub const der_signatures: u32 = 1 << 2;
        pub const low_s: u32 = 1 << 3;
        pub const null_dummy: u32 = 1 << 4;
        pub const sig_push_only: u32 = 1 << 5;
        pub const minimal_data: u32 = 1 << 6;
        pub const discourage_upgradable_nops: u32 = 1 << 7;
        pub const clean_stack: u32 = 1 << 8;
        pub const verify_check_locktime: u32 = 1 << 9;
        pub const verify_check_sequence: u32 = 1 << 10;
        pub const minimal_if: u32 = 1 << 13;
        pub const null_fail: u32 = 1 << 14;
        pub const compressed_pubkey_type: u32 = 1 << 15;
        pub const enable_sighash_forkid: u32 = 1 << 16;
        pub const genesis: u32 = 1 << 18;
        pub const utxo_after_genesis: u32 = 1 << 19;
        pub const chronicle: u32 = 1 << 20;
        pub const utxo_after_chronicle: u32 = 1 << 21;
    };

    const field_bits = .{
        .{ "p2sh", Bit.p2sh },
        .{ "strict_encoding", Bit.strict_encoding },
        .{ "der_signatures", Bit.der_signatures },
        .{ "low_s", Bit.low_s },
        .{ "null_dummy", Bit.null_dummy },
        .{ "sig_push_only", Bit.sig_push_only },
        .{ "minimal_data", Bit.minimal_data },
        .{ "discourage_upgradable_nops", Bit.discourage_upgradable_nops },
        .{ "clean_stack", Bit.clean_stack },
        .{ "verify_check_locktime", Bit.verify_check_locktime },
        .{ "verify_check_sequence", Bit.verify_check_sequence },
        .{ "minimal_if", Bit.minimal_if },
        .{ "null_fail", Bit.null_fail },
        .{ "compressed_pubkey_type", Bit.compressed_pubkey_type },
        .{ "enable_sighash_forkid", Bit.enable_sighash_forkid },
        .{ "genesis", Bit.genesis },
        .{ "utxo_after_genesis", Bit.utxo_after_genesis },
        .{ "chronicle", Bit.chronicle },
        .{ "utxo_after_chronicle", Bit.utxo_after_chronicle },
    };

    const known_bits: u32 = blk: {
        var bits: u32 = 0;
        for (field_bits) |entry| bits |= entry[1];
        break :blk bits;
    };

    /// The flags for a node word. A bit the node does not define is an error.
    pub fn fromNodeWord(word: u32) error{InvalidFlags}!ExecutionFlags {
        if (word & ~known_bits != 0) return error.InvalidFlags;
        var flags: ExecutionFlags = undefined;
        inline for (field_bits) |entry| @field(flags, entry[0]) = word & entry[1] != 0;
        return flags;
    }

    pub fn toNodeWord(self: ExecutionFlags) u32 {
        var word: u32 = 0;
        inline for (field_bits) |entry| {
            if (@field(self, entry[0])) word |= entry[1];
        }
        return word;
    }

    /// Whether Chronicle rules apply to the coin. Chronicle implies Genesis.
    pub fn afterChronicle(self: ExecutionFlags) bool {
        return self.utxo_after_chronicle and self.utxo_after_genesis;
    }

    /// STRICTENC as the node applies it: VerifyScript turns it on with FORKID.
    pub fn strictEncoding(self: ExecutionFlags) bool {
        return self.strict_encoding or self.enable_sighash_forkid;
    }

    /// The node's EnforceNonMalleability: the BIP62 rules (LOW_S, MINIMALDATA,
    /// MINIMALIF, NULLFAIL, NULLDUMMY, CLEANSTACK, and SIGPUSHONLY after
    /// Chronicle) apply unless the spend is in the Chronicle era and the
    /// transaction version, read as a signed 32-bit number, is above 1.
    pub fn enforceNonMalleability(self: ExecutionFlags, tx_version: i32) bool {
        return !(self.chronicle and tx_version > 1);
    }

    // Consensus limits by coin era (consensus.h; make_eval_script_params).

    pub fn maxOps(self: ExecutionFlags) u64 {
        return if (self.utxo_after_genesis) limits.max_ops_after_genesis else limits.max_ops_before_genesis;
    }

    pub fn maxScriptSize(self: ExecutionFlags) u64 {
        return if (self.utxo_after_genesis) limits.max_script_size_after_genesis else limits.max_script_size_before_genesis;
    }

    pub fn maxScriptNumberLength(self: ExecutionFlags) usize {
        if (self.afterChronicle()) return limits.max_script_number_length_after_chronicle;
        if (self.utxo_after_genesis) return limits.max_script_number_length_after_genesis;
        return limits.max_script_number_length_before_genesis;
    }

    pub fn maxPubKeysPerMultisig(self: ExecutionFlags) u64 {
        return if (self.utxo_after_genesis) limits.max_pubkeys_per_multisig_after_genesis else limits.max_pubkeys_per_multisig_before_genesis;
    }

    /// Before Genesis no element may exceed 520 bytes; after it there is no
    /// element limit under consensus.
    pub fn maxElementSize(self: ExecutionFlags) usize {
        return if (self.utxo_after_genesis) std.math.maxInt(usize) else limits.max_element_size_before_genesis;
    }

    /// Before Genesis the stack and altstack together hold at most 1,000
    /// items; after it there is no count limit under consensus.
    pub fn maxStackItems(self: ExecutionFlags) usize {
        return if (self.utxo_after_genesis) std.math.maxInt(usize) else limits.max_stack_items_before_genesis;
    }
};

/// The block heights at which a network activated the changes that alter
/// script verification (bitcoin-sv chainparams.cpp), as go-sdk's
/// scriptflag.ActivationHeights.
pub const ActivationHeights = struct {
    p2sh: u32,
    bip66: u32,
    bip65: u32,
    csv: u32,
    uahf: u32,
    daa: u32,
    genesis: u32,
    chronicle: u32,

    pub const mainnet: ActivationHeights = .{
        .p2sh = 173_805,
        .bip66 = 363_725,
        .bip65 = 388_381,
        .csv = 419_328,
        .uahf = 478_558,
        .daa = 504_031,
        .genesis = 620_538,
        .chronicle = 943_816,
    };

    pub const testnet: ActivationHeights = .{
        .p2sh = 519,
        .bip66 = 330_776,
        .bip65 = 581_885,
        .csv = 770_112,
        .uahf = 1_155_875,
        .daa = 1_188_697,
        .genesis = 1_344_302,
        .chronicle = 1_713_168,
    };

    /// The height to pass for a transaction (or an output) not yet mined.
    pub const unmined: u32 = std.math.maxInt(u32);

    /// The word the node applies when a transaction in the block at
    /// `spend_height` spends an output mined at `coin_height`:
    /// GetBlockScriptFlags for the block's parent (verify_script_flags.cpp)
    /// with InputScriptVerifyFlags (policy.h) for the spend and coin eras.
    pub fn blockValidationWord(self: ActivationHeights, coin_height: u32, spend_height: u32) u32 {
        const B = ExecutionFlags.Bit;
        var word: u32 = 0;
        const parent = @as(i64, spend_height) - 1;
        if (parent >= self.p2sh) word |= B.p2sh;
        if (spend_height >= self.bip66) word |= B.der_signatures;
        if (spend_height >= self.bip65) word |= B.verify_check_locktime;
        if (spend_height >= self.csv) word |= B.verify_check_sequence;
        if (parent >= self.uahf) word |= B.strict_encoding | B.enable_sighash_forkid;
        if (parent >= self.daa) word |= B.low_s | B.null_fail;
        if (spend_height >= self.genesis) word |= B.genesis | B.sig_push_only;
        if (spend_height >= self.chronicle) word |= B.chronicle;
        if (coin_height >= self.genesis) word |= B.utxo_after_genesis;
        if (coin_height >= self.chronicle) word |= B.utxo_after_chronicle;
        return word;
    }

    pub fn blockValidationFlags(self: ActivationHeights, coin_height: u32, spend_height: u32) ExecutionFlags {
        return ExecutionFlags.fromNodeWord(self.blockValidationWord(coin_height, spend_height)) catch unreachable;
    }
};

pub const ExecutionContext = struct {
    allocator: std.mem.Allocator,
    tx: ?*const Transaction = null,
    input_index: usize = 0,
    /// The locking script being spent. The verify functions set it; a caller
    /// running the unlocking script on its own sets it so that a signature
    /// check there hashes it under Chronicle rules (the node's checksigData).
    previous_locking_script: ?Script = null,
    previous_satoshis: i64 = 0,
    flags: ExecutionFlags = .{},

    pub fn forSpend(
        allocator: std.mem.Allocator,
        tx: *const Transaction,
        input_index: usize,
        previous_satoshis: i64,
    ) ExecutionContext {
        return .{
            .allocator = allocator,
            .tx = tx,
            .input_index = input_index,
            .previous_satoshis = previous_satoshis,
        };
    }

    pub fn forPrevoutSpend(
        allocator: std.mem.Allocator,
        tx: *const Transaction,
        input_index: usize,
        previous_output: Output,
    ) ExecutionContext {
        return .{
            .allocator = allocator,
            .tx = tx,
            .input_index = input_index,
            .previous_locking_script = previous_output.locking_script,
            .previous_satoshis = previous_output.satoshis,
        };
    }
};

pub const ScriptPhase = enum {
    unlocking,
    locking,
    final,

    pub fn label(self: ScriptPhase) []const u8 {
        return @tagName(self);
    }
};

pub const VerificationTerminal = enum {
    success,
    false_result,
    script_error,

    pub fn label(self: VerificationTerminal) []const u8 {
        return @tagName(self);
    }
};

pub const TraceStep = struct {
    phase: ScriptPhase = .locking,
    opcode_offset: usize = 0,
    opcode_byte: u8 = 0,
    should_execute_before: bool = false,
    early_return_before: bool = false,
    ops_executed_before: usize = 0,
    last_code_separator_before: usize = 0,
    stack: [][]u8 = &.{},
    alt_stack: [][]u8 = &.{},
    condition_stack: []bool = &.{},

    pub fn deinit(self: *TraceStep, allocator: std.mem.Allocator) void {
        freeItems(allocator, self.stack);
        freeItems(allocator, self.alt_stack);
        allocator.free(self.stack);
        allocator.free(self.alt_stack);
        allocator.free(self.condition_stack);
        self.* = .{};
    }

    pub fn opcodeValue(self: TraceStep) opcode.Opcode {
        return opcode.Opcode.fromByte(self.opcode_byte);
    }

    pub fn opcodeName(self: TraceStep) []const u8 {
        return self.opcodeValue().name();
    }

    pub fn writeDebug(self: TraceStep, writer: anytype) !void {
        try writer.print(
            "{s} offset={} {s} (0x{x:0>2}) execute_before={} early_return_before={} stack={} alt={} cond={} ops_before={} last_cs_before={}",
            .{
                self.phase.label(),
                self.opcode_offset,
                self.opcodeName(),
                self.opcode_byte,
                self.should_execute_before,
                self.early_return_before,
                self.stack.len,
                self.alt_stack.len,
                self.condition_stack.len,
                self.ops_executed_before,
                self.last_code_separator_before,
            },
        );
    }
};

pub const ExecutionTrace = struct {
    steps: std.ArrayList(TraceStep) = .empty,

    pub fn deinit(self: *ExecutionTrace, allocator: std.mem.Allocator) void {
        for (self.steps.items) |*step| step.deinit(allocator);
        self.steps.deinit(allocator);
        self.* = .{};
    }

    pub fn appendSnapshot(
        self: *ExecutionTrace,
        allocator: std.mem.Allocator,
        phase: ScriptPhase,
        opcode_offset: usize,
        opcode_byte: u8,
        should_execute_before: bool,
        early_return_before: bool,
        state: *const ExecutionState,
    ) !void {
        try self.steps.append(allocator, .{
            .phase = phase,
            .opcode_offset = opcode_offset,
            .opcode_byte = opcode_byte,
            .should_execute_before = should_execute_before,
            .early_return_before = early_return_before,
            .ops_executed_before = state.ops_executed,
            .last_code_separator_before = state.last_code_separator,
            .stack = try cloneItems(allocator, state.stack.items),
            .alt_stack = try cloneItems(allocator, state.alt_stack.items),
            .condition_stack = try allocator.dupe(bool, state.condition_stack.items),
        });
    }

    pub fn lastStep(self: *const ExecutionTrace) ?*const TraceStep {
        if (self.steps.items.len == 0) return null;
        return &self.steps.items[self.steps.items.len - 1];
    }

    pub fn writeDebug(self: ExecutionTrace, writer: anytype) !void {
        try writer.print("ExecutionTrace(steps={})", .{self.steps.items.len});
        for (self.steps.items, 0..) |step, index| {
            try writer.print("\n  [{}] ", .{index});
            try step.writeDebug(writer);
        }
    }
};

pub const ExecutionState = struct {
    stack: std.ArrayList([]u8) = .empty,
    alt_stack: std.ArrayList([]u8) = .empty,
    condition_stack: std.ArrayList(bool) = .empty,
    else_seen_stack: std.ArrayList(bool) = .empty,
    ops_executed: usize = 0,
    max_stack_depth: usize = 0,
    last_code_separator: usize = 0,

    pub fn deinit(self: *ExecutionState, allocator: std.mem.Allocator) void {
        freeItems(allocator, self.stack.items);
        freeItems(allocator, self.alt_stack.items);
        self.stack.deinit(allocator);
        self.alt_stack.deinit(allocator);
        self.condition_stack.deinit(allocator);
        self.else_seen_stack.deinit(allocator);
        self.* = .{};
    }

    pub fn clearAltStack(self: *ExecutionState, allocator: std.mem.Allocator) void {
        freeItems(allocator, self.alt_stack.items);
        self.alt_stack.clearRetainingCapacity();
    }
};

pub const ExecutionResult = struct {
    success: bool,
    state: ExecutionState,

    pub fn deinit(self: *ExecutionResult, allocator: std.mem.Allocator) void {
        self.state.deinit(allocator);
    }
};

fn freeItems(allocator: std.mem.Allocator, items: []const []u8) void {
    for (items) |item| allocator.free(item);
}

fn cloneItems(allocator: std.mem.Allocator, items: []const []const u8) ![][]u8 {
    const out = try allocator.alloc([]u8, items.len);
    var initialized: usize = 0;
    errdefer {
        for (out[0..initialized]) |item| allocator.free(item);
        allocator.free(out);
    }

    for (items, 0..) |item, index| {
        out[index] = try allocator.dupe(u8, item);
        initialized += 1;
    }
    return out;
}

test "the mainnet word for a post-Chronicle coin spent today is 0x3d462f" {
    try std.testing.expectEqual(@as(u32, 0x3d462f), (ExecutionFlags{}).toNodeWord());
    const flags = ActivationHeights.mainnet.blockValidationFlags(943_816, 967_896);
    try std.testing.expectEqual(@as(u32, 0x3d462f), flags.toNodeWord());
    try std.testing.expectEqual(@as(usize, 32_000_000), flags.maxScriptNumberLength());
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u32)), flags.maxOps());
}

test "node words round-trip and unknown bits are refused" {
    for ([_]u32{ 0, 0x1, 0x605, 0x15462f, 0x1d462f, 0x3d462f, 0x3d47ff, 0x3de7ff }) |word| {
        try std.testing.expectEqual(word, (try ExecutionFlags.fromNodeWord(word)).toNodeWord());
    }
    try std.testing.expectError(error.InvalidFlags, ExecutionFlags.fromNodeWord(1 << 11));
    try std.testing.expectError(error.InvalidFlags, ExecutionFlags.fromNodeWord(1 << 22));
}

test "limits follow the coin era" {
    const pre_genesis = try ExecutionFlags.fromNodeWord(0x15462f);
    try std.testing.expectEqual(@as(u64, 500), pre_genesis.maxOps());
    try std.testing.expectEqual(@as(u64, 10_000), pre_genesis.maxScriptSize());
    try std.testing.expectEqual(@as(usize, 4), pre_genesis.maxScriptNumberLength());
    try std.testing.expectEqual(@as(u64, 20), pre_genesis.maxPubKeysPerMultisig());
    try std.testing.expectEqual(@as(usize, 520), pre_genesis.maxElementSize());
    try std.testing.expectEqual(@as(usize, 1_000), pre_genesis.maxStackItems());

    const post_genesis = try ExecutionFlags.fromNodeWord(0x1d462f);
    try std.testing.expectEqual(@as(usize, 750_000), post_genesis.maxScriptNumberLength());
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u32)), post_genesis.maxScriptSize());
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u32)), post_genesis.maxPubKeysPerMultisig());
    try std.testing.expectEqual(std.math.maxInt(usize), post_genesis.maxStackItems());
    try std.testing.expect(!post_genesis.afterChronicle());
}

test "activation heights give go-sdk's words" {
    const mainnet = ActivationHeights.mainnet;
    // A pre-Genesis coin spent today, and a post-Genesis pre-Chronicle one.
    try std.testing.expectEqual(@as(u32, 0x15462f), mainnet.blockValidationWord(100, 967_896));
    try std.testing.expectEqual(@as(u32, 0x1d462f), mainnet.blockValidationWord(700_000, 967_896));
    // An unmined spend of an unmined coin is post-Chronicle on both sides.
    try std.testing.expectEqual(@as(u32, 0x3d462f), mainnet.blockValidationWord(ActivationHeights.unmined, ActivationHeights.unmined));
    // The first P2SH block's parent is below the P2SH height.
    try std.testing.expectEqual(@as(u32, 0), mainnet.blockValidationWord(0, mainnet.p2sh) & ExecutionFlags.Bit.p2sh);
    try std.testing.expect(mainnet.blockValidationWord(0, mainnet.p2sh + 1) & ExecutionFlags.Bit.p2sh != 0);
}

test "the version gate reads the version as a signed number" {
    const flags = try ExecutionFlags.fromNodeWord(0x3d462f);
    try std.testing.expect(flags.enforceNonMalleability(1));
    try std.testing.expect(!flags.enforceNonMalleability(2));
    try std.testing.expect(flags.enforceNonMalleability(-1));
    var pre_chronicle_spend = flags;
    pre_chronicle_spend.chronicle = false;
    try std.testing.expect(pre_chronicle_spend.enforceNonMalleability(2));
}

test "execution context can be built directly from a previous output" {
    const tx = Transaction{
        .version = 2,
        .inputs = &.{},
        .outputs = &.{},
        .lock_time = 0,
    };
    const previous_output = Output{
        .satoshis = 1234,
        .locking_script = Script.init(&[_]u8{ 0x51, 0x6a }),
    };

    const ctx = ExecutionContext.forPrevoutSpend(std.testing.allocator, &tx, 3, previous_output);
    try std.testing.expectEqual(@as(?*const Transaction, &tx), ctx.tx);
    try std.testing.expectEqual(@as(usize, 3), ctx.input_index);
    try std.testing.expectEqual(@as(i64, 1234), ctx.previous_satoshis);
    try std.testing.expectEqualSlices(u8, previous_output.locking_script.bytes, ctx.previous_locking_script.?.bytes);
}

test "execution trace captures independent snapshots" {
    const allocator = std.testing.allocator;
    var trace: ExecutionTrace = .{};
    defer trace.deinit(allocator);

    var state: ExecutionState = .{};
    defer state.deinit(allocator);

    try state.stack.append(allocator, try allocator.dupe(u8, &[_]u8{0x01}));
    try state.alt_stack.append(allocator, try allocator.dupe(u8, &[_]u8{0x02}));
    try state.condition_stack.append(allocator, true);
    state.ops_executed = 7;
    state.last_code_separator = 5;

    try trace.appendSnapshot(allocator, .locking, 3, 0x76, true, false, &state);

    allocator.free(state.stack.items[0]);
    state.stack.items[0] = try allocator.dupe(u8, &[_]u8{0x09});

    try std.testing.expectEqual(@as(usize, 1), trace.steps.items.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{0x01}, trace.steps.items[0].stack[0]);
    try std.testing.expectEqualSlices(u8, &[_]u8{0x02}, trace.steps.items[0].alt_stack[0]);
    try std.testing.expectEqualSlices(bool, &[_]bool{true}, trace.steps.items[0].condition_stack);
    try std.testing.expectEqual(@as(?*const TraceStep, &trace.steps.items[0]), trace.lastStep());
    try std.testing.expectEqual(opcode.Opcode.OP_DUP, trace.steps.items[0].opcodeValue());
    try std.testing.expectEqualStrings("OP_DUP", trace.steps.items[0].opcodeName());

    var rendered: std.Io.Writer.Allocating = .init(allocator);
    defer rendered.deinit();
    try trace.writeDebug(&rendered.writer);
    try std.testing.expect(std.mem.indexOf(u8, rendered.written(), "ExecutionTrace(steps=1)") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered.written(), "OP_DUP") != null);
    try std.testing.expect(std.mem.indexOf(u8, rendered.written(), "0x76") != null);
}
