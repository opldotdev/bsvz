//! The node's transaction rules for a transaction mined in a block at or after
//! Genesis (bitcoin-sv v1.2.3), outside its scripts. Each refusal is its own
//! error, named for the node's rule; references are to bitcoin-sv v1.2.3.
//!
//! `check` applies them in the node's order: `CheckRegularTransaction`
//! (validation.cpp:594-637, with `CheckTransactionCommon` 519-568), then
//! finality (`ContextualCheckTransaction` 5977-5996 over `IsFinalTx` 227-247),
//! then `Consensus::CheckTxInputs` (2552-2663). Everything a rule reads that
//! the transaction does not carry is in `Context`: the block the transaction is
//! checked for and, for every input, the coin it spends. Nothing in a
//! `Context` has a default, so a caller that leaves something out does not
//! compile.
//!
//! Not checked here, because they need the node's own data: the frozen-TXO
//! blacklists (`bad-txns-inputs-frozen`, validation.cpp:2594-2608) and the
//! confiscation whitelist. A confiscation transaction is valid only when the
//! node's whitelist holds it (2563-2587), so `check` refuses every one
//! (`error.ConfiscationTransaction`). That a coin exists and is unspent (the
//! UTXO set) is the caller's: `Context.coins` states the coins.
//!
//! The rules of blocks before Genesis (the sigop limit, the 1 MB transaction
//! size, BIP68 sequence locks, P2SH outputs allowed) are not implemented: a
//! spend height before Genesis is refused (`error.SpendBeforeGenesis`).
const std = @import("std");
const Transaction = @import("transaction.zig").Transaction;
const ActivationHeights = @import("../script/context.zig").ActivationHeights;
const standard = @import("../script/standard.zig");

/// COIN (amount.h:115).
pub const coin: i64 = 100_000_000;
/// MAX_MONEY (amount.h:130): no amount, and no total of a transaction's inputs
/// or outputs, may exceed it (MoneyRange, amount.h:132-134).
pub const max_money: i64 = 21_000_000 * coin;
/// COINBASE_MATURITY (consensus/consensus.h:75).
pub const coinbase_maturity: i64 = 100;
/// CONFISCATION_MATURITY (consensus/consensus.h:79).
pub const confiscation_maturity: i64 = 1000;
/// MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS (consensus/consensus.h:29), the
/// consensus size limit at and after Genesis (configscriptpolicy.cpp:397-412).
pub const max_tx_size_after_genesis: u64 = 1_000_000_000;
/// LOCKTIME_THRESHOLD (script/script.h:36): a lock time below it is a block
/// height, at or above it a Unix time.
pub const locktime_threshold: u32 = 500_000_000;
/// CTxIn::SEQUENCE_FINAL (primitives/transaction.h:99).
pub const sequence_final: u32 = 0xffff_ffff;
/// What output 0 of a confiscation transaction starts with: OP_FALSE OP_RETURN
/// OP_PUSHDATA(4) 'cftx' (CFrozenTXODB::IsConfiscationTx, frozentxo_db.cpp:614-635).
pub const confiscation_marker = [_]u8{ 0x00, 0x6a, 0x04, 'c', 'f', 't', 'x' };

/// The block a transaction is checked for.
pub const Spend = struct {
    /// Its height: for a transaction not yet mined, the chain tip's height + 1
    /// (ContextualCheckTransactionForCurrentBlock, validation.cpp:6013-6019;
    /// GetSpendHeightAndMTP, 2546-2550).
    height: u32,
    /// The median time past of the block before it: the median of the
    /// timestamps of the 11 blocks ending at `height - 1` (block_index.h:720-733)
    /// (ContextualCheckBlock, validation.cpp:6046-6069; for the next block, the
    /// tip's GetMedianTimePast, 6021-6028).
    median_time_past: u32,
};

/// What the node knows of the output an input spends (its Coin).
pub const Coin = struct {
    /// The output's amount.
    satoshis: i64,
    /// The height of the block the output was mined in; for an output not yet
    /// mined, the spend height (the node takes such an output as mined in the
    /// next block: CheckSequenceLocks, validation.cpp:398-401).
    height: u32,
    /// The output is a coinbase transaction's (AddCoins, coins.cpp:555).
    coinbase: bool,
    /// The output is a confiscation transaction's (`isConfiscation`; AddCoins
    /// with IsConfiscationTx, validation.cpp:2494).
    confiscation: bool,
};

/// Everything the rules read beyond the transaction.
pub const Context = struct {
    /// The network's activation heights (Genesis for the era).
    network: ActivationHeights,
    spend: Spend,
    /// One per input, in input order.
    coins: []const Coin,
};

pub const Error = error{
    /// The spend height is above the largest height the node has (int32).
    SpendHeightOutOfRange,
    /// The spend height is before Genesis, whose rules are not implemented.
    SpendBeforeGenesis,
    /// bad-tx-coinbase (validation.cpp:600-602): a coinbase is valid only as a
    /// block's first transaction.
    Coinbase,
    /// bad-txns-vin-empty (validation.cpp:526-528).
    NoInputs,
    /// bad-txns-vout-empty (validation.cpp:530-532).
    NoOutputs,
    /// bad-txns-oversize (validation.cpp:535-537).
    Oversize,
    /// bad-txns-vout-negative (validation.cpp:542-545).
    NegativeOutput,
    /// bad-txns-vout-toolarge (validation.cpp:547-550).
    OutputTooLarge,
    /// bad-txns-txouttotal-toolarge (validation.cpp:552-556).
    OutputTotalTooLarge,
    /// bad-txns-vout-p2sh (validation.cpp:609-623).
    P2SHOutput,
    /// bad-txns-prevout-null (validation.cpp:627-630).
    NullPrevout,
    /// bad-txns-inputs-duplicate (validation.cpp:632-635).
    DuplicateInput,
    /// bad-txns-nonfinal (validation.cpp:5981-5992; IsFinalTx 227-247).
    NonFinal,
    /// "Inputs unavailable" (validation.cpp:2558-2560): `Context.coins` does
    /// not state one coin per input.
    InputsUnavailable,
    /// bad-ctx-invalid / bad-ctx-not-whitelisted (validation.cpp:2563-2587):
    /// a confiscation transaction is valid only on the node's whitelist,
    /// which is not seen here.
    ConfiscationTransaction,
    /// bad-txns-premature-spend-of-coinbase (validation.cpp:2617-2625).
    PrematureCoinbaseSpend,
    /// bad-txns-premature-spend-of-confiscation (validation.cpp:2628-2636).
    PrematureConfiscationSpend,
    /// bad-txns-inputvalues-outofrange (validation.cpp:2638-2643).
    InputValueOutOfRange,
    /// bad-txns-in-belowout (validation.cpp:2646-2651).
    InputsBelowOutputs,
};

/// MoneyRange (amount.h:132-134).
pub fn moneyRange(amount: i64) bool {
    return amount >= 0 and amount <= max_money;
}

/// Every rule, in the node's order, for `tx` mined in the block `ctx.spend`
/// spending `ctx.coins`. `allocator` holds the outpoints while duplicates are
/// looked for.
pub fn check(allocator: std.mem.Allocator, tx: *const Transaction, ctx: Context) (Error || std.mem.Allocator.Error)!void {
    try checkRegular(allocator, tx, ctx.network, ctx.spend.height);
    if (!isFinal(tx, ctx.spend.height, ctx.spend.median_time_past)) return error.NonFinal;
    try checkInputs(tx, ctx.coins, ctx.spend.height);
}

/// The node's CheckRegularTransaction (validation.cpp:594-637) with
/// CheckTransactionCommon (519-568) for a block at `height` on `network`: the
/// rules that need nothing beyond the transaction and its era.
pub fn checkRegular(
    allocator: std.mem.Allocator,
    tx: *const Transaction,
    network: ActivationHeights,
    height: u32,
) (Error || std.mem.Allocator.Error)!void {
    try checkSpendHeight(network, height);
    if (tx.isCoinbase()) return error.Coinbase;

    if (tx.inputs.len == 0) return error.NoInputs;
    if (tx.outputs.len == 0) return error.NoOutputs;
    if (tx.serializedLen() > max_tx_size_after_genesis) return error.Oversize;

    var value_out: i64 = 0;
    for (tx.outputs) |output| {
        if (output.satoshis < 0) return error.NegativeOutput;
        if (output.satoshis > max_money) return error.OutputTooLarge;
        // Both are at most max_money: the sum cannot overflow.
        value_out += output.satoshis;
        if (!moneyRange(value_out)) return error.OutputTotalTooLarge;
    }
    // The sigop limit applies only before Genesis (validation.cpp:558-565).

    for (tx.outputs) |output| {
        if (standard.isP2SH(output.locking_script)) return error.P2SHOutput;
    }

    var seen: std.AutoHashMapUnmanaged([36]u8, void) = .empty;
    defer seen.deinit(allocator);
    try seen.ensureTotalCapacity(allocator, @intCast(tx.inputs.len));
    for (tx.inputs) |input| {
        const outpoint = input.previous_outpoint;
        if (outpoint.txid.eql(.zero()) and outpoint.index == std.math.maxInt(u32)) return error.NullPrevout;
        var key: [36]u8 = undefined;
        @memcpy(key[0..32], &outpoint.txid.bytes);
        std.mem.writeInt(u32, key[32..36], outpoint.index, .little);
        if (seen.getOrPutAssumeCapacity(key).found_existing) return error.DuplicateInput;
    }
}

/// The node's IsFinalTx (validation.cpp:227-247): whether `tx` may be mined in
/// the block at `height` whose lock-time cutoff is `cutoff_time`. At and after
/// Genesis the cutoff is the median time past of the block before
/// (`Spend.median_time_past`; ContextualCheckBlock, validation.cpp:6046-6069,
/// as every such block is past the CSV height).
pub fn isFinal(tx: *const Transaction, height: u32, cutoff_time: u32) bool {
    if (tx.lock_time == 0) return true;
    const limit: u32 = if (tx.lock_time < locktime_threshold) height else cutoff_time;
    if (tx.lock_time < limit) return true;
    for (tx.inputs) |input| {
        if (input.sequence != sequence_final) return false;
    }
    return true;
}

/// The node's IsConfiscationTx (frozentxo_db.cpp:614-635): output 0 starts
/// with `confiscation_marker`.
pub fn isConfiscation(tx: *const Transaction) bool {
    if (tx.outputs.len == 0) return false;
    return std.mem.startsWith(u8, tx.outputs[0].locking_script.bytes, &confiscation_marker);
}

/// Consensus::CheckTxInputs (validation.cpp:2552-2663) for a block at
/// `spend_height`, less the frozen-TXO check and the confiscation whitelist.
fn checkInputs(tx: *const Transaction, coins: []const Coin, spend_height: u32) Error!void {
    if (coins.len != tx.inputs.len) return error.InputsUnavailable;
    if (isConfiscation(tx)) return error.ConfiscationTransaction;

    var value_in: i64 = 0;
    for (coins) |c| {
        const depth = @as(i64, spend_height) - @as(i64, c.height);
        if (c.coinbase and depth < coinbase_maturity) return error.PrematureCoinbaseSpend;
        if (c.confiscation and depth < confiscation_maturity) return error.PrematureConfiscationSpend;
        // The node adds, then checks the amount and the total; checking the
        // amount first gives the same verdict without overflowing.
        if (!moneyRange(c.satoshis)) return error.InputValueOutOfRange;
        value_in += c.satoshis;
        if (!moneyRange(value_in)) return error.InputValueOutOfRange;
    }

    var value_out: i128 = 0;
    for (tx.outputs) |output| value_out += output.satoshis;
    if (value_in < value_out) return error.InputsBelowOutputs;
    // bad-txns-fee-negative and bad-txns-fee-outofrange (2653-2661) cannot
    // fire here: the fee is value_in - value_out, at least 0 and at most
    // value_in.
}

fn checkSpendHeight(network: ActivationHeights, height: u32) Error!void {
    if (height > std.math.maxInt(i32)) return error.SpendHeightOutOfRange;
    if (height < network.genesis) return error.SpendBeforeGenesis;
}

// Tests. Each rule at the boundary the node's code draws. The node's own
// test data for these rules (tx_valid.json, tx_invalid.json) runs in
// tests/node_tx_corpus.zig.

const Input = @import("input.zig").Input;
const Output = @import("output.zig").Output;
const Script = @import("../script/script.zig").Script;

const mainnet = ActivationHeights.mainnet;
const op_true = [_]u8{0x51};
/// A spend in a mainnet block after Chronicle.
const next_block: Spend = .{ .height = 950_000, .median_time_past = 1_780_000_000 };

fn testOutpoint(byte: u8, index: u32) @import("outpoint.zig").OutPoint {
    return .{ .txid = .{ .bytes = @as([32]u8, @splat(byte)) }, .index = index };
}

fn testInput(byte: u8, index: u32, sequence: u32) Input {
    return .{ .previous_outpoint = testOutpoint(byte, index), .unlocking_script = Script.init(&op_true), .sequence = sequence };
}

fn testOutput(satoshis: i64) Output {
    return .{ .satoshis = satoshis, .locking_script = Script.init(&op_true) };
}

fn txOf(inputs: []const Input, outputs: []const Output, lock_time: u32) Transaction {
    return .{ .version = 1, .inputs = inputs, .outputs = outputs, .lock_time = lock_time };
}

fn plainCoin(satoshis: i64) Coin {
    return .{ .satoshis = satoshis, .height = 900_000, .coinbase = false, .confiscation = false };
}

fn checkAt(tx: *const Transaction, spend: Spend, coins: []const Coin) !void {
    return check(std.testing.allocator, tx, .{ .network = mainnet, .spend = spend, .coins = coins });
}

test "a plain spend passes every rule" {
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const outputs = [_]Output{testOutput(900)};
    const tx = txOf(&inputs, &outputs, 0);
    try checkAt(&tx, next_block, &.{plainCoin(1_000)});
}

test "a spend height must be a node height at or after Genesis" {
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const outputs = [_]Output{testOutput(1)};
    const tx = txOf(&inputs, &outputs, 0);
    const coins = [_]Coin{plainCoin(1)};
    try std.testing.expectError(error.SpendHeightOutOfRange, checkAt(&tx, .{ .height = ActivationHeights.unmined, .median_time_past = 0 }, &coins));
    try std.testing.expectError(error.SpendHeightOutOfRange, checkAt(&tx, .{ .height = std.math.maxInt(i32) + 1, .median_time_past = 0 }, &coins));
    try std.testing.expectError(error.SpendBeforeGenesis, checkAt(&tx, .{ .height = mainnet.genesis - 1, .median_time_past = 0 }, &.{.{ .satoshis = 1, .height = 1, .coinbase = false, .confiscation = false }}));
    try checkAt(&tx, .{ .height = mainnet.genesis, .median_time_past = 0 }, &.{.{ .satoshis = 1, .height = 1, .coinbase = false, .confiscation = false }});
    try std.testing.expectError(error.SpendBeforeGenesis, check(std.testing.allocator, &tx, .{
        .network = ActivationHeights.testnet,
        .spend = .{ .height = ActivationHeights.testnet.genesis - 1, .median_time_past = 0 },
        .coins = &.{.{ .satoshis = 1, .height = 1, .coinbase = false, .confiscation = false }},
    }));
}

test "a coinbase is refused, and so is a transaction without inputs or outputs" {
    const coinbase_inputs = [_]Input{.{
        .previous_outpoint = .{ .txid = .zero(), .index = std.math.maxInt(u32) },
        .unlocking_script = Script.init(&.{ 0x51, 0x51 }),
        .sequence = sequence_final,
    }};
    const outputs = [_]Output{testOutput(1)};
    const coinbase = txOf(&coinbase_inputs, &outputs, 0);
    try std.testing.expectError(error.Coinbase, checkAt(&coinbase, next_block, &.{plainCoin(1)}));

    const no_inputs = txOf(&.{}, &outputs, 0);
    try std.testing.expectError(error.NoInputs, checkAt(&no_inputs, next_block, &.{}));

    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const no_outputs = txOf(&inputs, &.{}, 0);
    try std.testing.expectError(error.NoOutputs, checkAt(&no_outputs, next_block, &.{plainCoin(1)}));
}

test "a transaction may be 1,000,000,000 bytes and no more" {
    // The size is read from the lengths: the pages are reserved, not touched.
    const allocator = std.heap.page_allocator;
    const outputs = [_]Output{testOutput(0)};
    // version 4, 1 input count, outpoint 36, script length varint 5, sequence 4,
    // 1 output count, output 8 + 1 + 1, lock time 4.
    const overhead = 4 + 1 + 36 + 5 + 4 + 1 + 10 + 4;
    const script = try allocator.alloc(u8, max_tx_size_after_genesis - overhead + 1);
    defer allocator.free(script);

    var inputs = [_]Input{testInput(1, 0, sequence_final)};
    inputs[0].unlocking_script = Script.init(script[0 .. script.len - 1]);
    const at_limit = txOf(&inputs, &outputs, 0);
    try std.testing.expectEqual(max_tx_size_after_genesis, at_limit.serializedLen());
    try checkRegular(std.testing.allocator, &at_limit, mainnet, next_block.height);

    inputs[0].unlocking_script = Script.init(script);
    const over = txOf(&inputs, &outputs, 0);
    try std.testing.expectError(error.Oversize, checkRegular(std.testing.allocator, &over, mainnet, next_block.height));
}

test "output amounts: none negative, none and their total not above MAX_MONEY" {
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const coins = [_]Coin{plainCoin(max_money)};
    const cases = .{
        .{ &[_]Output{testOutput(-1)}, error.NegativeOutput },
        .{ &[_]Output{testOutput(max_money + 1)}, error.OutputTooLarge },
        .{ &[_]Output{ testOutput(max_money), testOutput(1) }, error.OutputTotalTooLarge },
        .{ &[_]Output{ testOutput(1), testOutput(std.math.maxInt(i64)) }, error.OutputTooLarge },
    };
    inline for (cases) |case| {
        const tx = txOf(&inputs, case[0], 0);
        try std.testing.expectError(case[1], checkAt(&tx, next_block, &coins));
    }
    const at_max = txOf(&inputs, &.{ testOutput(max_money), testOutput(0) }, 0);
    try checkAt(&at_max, next_block, &coins);
    try std.testing.expectEqual(@as(i64, 2_100_000_000_000_000), max_money);
}

test "no output may be pay-to-script-hash after Genesis" {
    var p2sh: [23]u8 = @splat(0);
    p2sh[0] = 0xa9;
    p2sh[1] = 0x14;
    p2sh[22] = 0x87;
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const outputs = [_]Output{ testOutput(1), .{ .satoshis = 1, .locking_script = Script.init(&p2sh) } };
    const tx = txOf(&inputs, &outputs, 0);
    try std.testing.expectError(error.P2SHOutput, checkAt(&tx, next_block, &.{plainCoin(2)}));
    // One byte longer is not the P2SH template.
    var longer: [24]u8 = @splat(0);
    @memcpy(longer[0..23], &p2sh);
    const not_p2sh_outputs = [_]Output{.{ .satoshis = 1, .locking_script = Script.init(&longer) }};
    const not_p2sh = txOf(&inputs, &not_p2sh_outputs, 0);
    try checkAt(&not_p2sh, next_block, &.{plainCoin(2)});
}

test "no input may spend the null outpoint or an outpoint another input spends" {
    const null_input: Input = .{
        .previous_outpoint = .{ .txid = .zero(), .index = std.math.maxInt(u32) },
        .unlocking_script = Script.init(&op_true),
        .sequence = sequence_final,
    };
    const outputs = [_]Output{testOutput(1)};
    const coins = [_]Coin{ plainCoin(1), plainCoin(1), plainCoin(1) };

    const with_null = txOf(&.{ testInput(1, 0, sequence_final), null_input }, &outputs, 0);
    try std.testing.expectError(error.NullPrevout, checkAt(&with_null, next_block, coins[0..2]));

    const duplicate = txOf(&.{ testInput(1, 0, sequence_final), testInput(2, 0, sequence_final), testInput(1, 0, sequence_final) }, &outputs, 0);
    try std.testing.expectError(error.DuplicateInput, checkAt(&duplicate, next_block, &coins));

    // The node meets the duplicate before a later null outpoint.
    const duplicate_then_null = txOf(&.{ testInput(1, 0, sequence_final), testInput(1, 0, sequence_final), null_input }, &outputs, 0);
    try std.testing.expectError(error.DuplicateInput, checkAt(&duplicate_then_null, next_block, &coins));

    // A zero txid with another index, and one txid at two indexes, are ordinary.
    const distinct = txOf(&.{ testInput(0, 0, sequence_final), testInput(1, 0, sequence_final), testInput(1, 1, sequence_final) }, &outputs, 0);
    try checkAt(&distinct, next_block, &coins);
}

test "finality: a height lock passes in the block after it, a time lock once the median time past is past it" {
    const outputs = [_]Output{testOutput(1)};
    const coins = [_]Coin{plainCoin(1)};
    const non_final = [_]Input{testInput(1, 0, sequence_final - 1)};
    const all_final = [_]Input{testInput(1, 0, sequence_final)};

    // bitcoin-sv src/test/miner_tests.cpp:509-537: nLockTime = tip+1 fails
    // for the block at tip+1 and passes for the block at tip+2.
    const height_locked = txOf(&non_final, &outputs, next_block.height);
    try std.testing.expect(!isFinal(&height_locked, next_block.height, next_block.median_time_past));
    try std.testing.expectError(error.NonFinal, checkAt(&height_locked, next_block, &coins));
    try std.testing.expect(isFinal(&height_locked, next_block.height + 1, next_block.median_time_past));
    try checkAt(&height_locked, .{ .height = next_block.height + 1, .median_time_past = next_block.median_time_past }, &coins);

    // miner_tests.cpp:539-569: nLockTime = MTP fails, MTP + 1 passes.
    const time_locked = txOf(&non_final, &outputs, next_block.median_time_past);
    try std.testing.expect(!isFinal(&time_locked, next_block.height, next_block.median_time_past));
    try std.testing.expectError(error.NonFinal, checkAt(&time_locked, next_block, &coins));
    try std.testing.expect(isFinal(&time_locked, next_block.height, next_block.median_time_past + 1));

    // LOCKTIME_THRESHOLD - 1 is a height, LOCKTIME_THRESHOLD a time.
    const last_height = txOf(&non_final, &outputs, locktime_threshold - 1);
    try std.testing.expect(!isFinal(&last_height, locktime_threshold - 1, std.math.maxInt(u32)));
    try std.testing.expect(isFinal(&last_height, locktime_threshold, 0));
    const first_time = txOf(&non_final, &outputs, locktime_threshold);
    try std.testing.expect(!isFinal(&first_time, std.math.maxInt(u32), locktime_threshold));
    try std.testing.expect(isFinal(&first_time, 0, locktime_threshold + 1));

    // Every input's sequence final: final whatever the lock time.
    const sealed = txOf(&all_final, &outputs, std.math.maxInt(u32));
    try std.testing.expect(isFinal(&sealed, 0, 0));
    try checkAt(&sealed, next_block, &coins);
    // One input not final is enough to make it count.
    const one_open = txOf(&.{ testInput(1, 0, sequence_final), testInput(2, 0, 0) }, &outputs, std.math.maxInt(u32));
    try std.testing.expect(!isFinal(&one_open, std.math.maxInt(u32), std.math.maxInt(u32)));
    // A zero lock time is final whatever the sequences.
    const unlocked = txOf(&non_final, &outputs, 0);
    try std.testing.expect(isFinal(&unlocked, 0, 0));
}

test "a coinbase output may be spent 100 blocks after it was mined, a confiscation output 1000" {
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const outputs = [_]Output{testOutput(1)};
    const tx = txOf(&inputs, &outputs, 0);
    const mined = next_block.height - 100;
    const at = struct {
        fn spend(height: u32) Spend {
            return .{ .height = height, .median_time_past = next_block.median_time_past };
        }
    }.spend;

    const coinbase: Coin = .{ .satoshis = 1, .height = mined, .coinbase = true, .confiscation = false };
    try std.testing.expectError(error.PrematureCoinbaseSpend, checkAt(&tx, at(mined + 99), &.{coinbase}));
    try checkAt(&tx, at(mined + 100), &.{coinbase});
    // A coin not yet mined has the spend height: depth 0.
    try std.testing.expectError(error.PrematureCoinbaseSpend, checkAt(&tx, at(mined), &.{coinbase}));
    // A coin above the spend height has a negative depth.
    try std.testing.expectError(error.PrematureCoinbaseSpend, checkAt(&tx, at(mined - 1), &.{coinbase}));

    const confiscated: Coin = .{ .satoshis = 1, .height = mined, .coinbase = false, .confiscation = true };
    try std.testing.expectError(error.PrematureConfiscationSpend, checkAt(&tx, at(mined + 999), &.{confiscated}));
    try checkAt(&tx, at(mined + 1000), &.{confiscated});

    // A confiscation transaction's coinbase-shaped output needs both.
    const both: Coin = .{ .satoshis = 1, .height = mined, .coinbase = true, .confiscation = true };
    try std.testing.expectError(error.PrematureCoinbaseSpend, checkAt(&tx, at(mined + 99), &.{both}));
    try std.testing.expectError(error.PrematureConfiscationSpend, checkAt(&tx, at(mined + 100), &.{both}));
    try checkAt(&tx, at(mined + 1000), &.{both});

    // An ordinary coin has no maturity.
    try checkAt(&tx, at(mined), &.{.{ .satoshis = 1, .height = mined, .coinbase = false, .confiscation = false }});
}

test "input amounts: each and their total within MAX_MONEY, and not below the outputs" {
    const inputs = [_]Input{ testInput(1, 0, sequence_final), testInput(2, 0, sequence_final) };
    const outputs = [_]Output{testOutput(1)};
    const tx = txOf(&inputs, &outputs, 0);
    try std.testing.expectError(error.InputValueOutOfRange, checkAt(&tx, next_block, &.{ plainCoin(-1), plainCoin(2) }));
    try std.testing.expectError(error.InputValueOutOfRange, checkAt(&tx, next_block, &.{ plainCoin(1), plainCoin(max_money + 1) }));
    try std.testing.expectError(error.InputValueOutOfRange, checkAt(&tx, next_block, &.{ plainCoin(max_money), plainCoin(1) }));
    try std.testing.expectError(error.InputValueOutOfRange, checkAt(&tx, next_block, &.{ plainCoin(1), plainCoin(std.math.maxInt(i64)) }));
    try checkAt(&tx, next_block, &.{ plainCoin(max_money - 1), plainCoin(1) });

    // Inputs below outputs by one satoshi, then equal (a zero fee).
    const pays = txOf(&inputs, &.{ testOutput(600), testOutput(400) }, 0);
    try std.testing.expectError(error.InputsBelowOutputs, checkAt(&pays, next_block, &.{ plainCoin(500), plainCoin(499) }));
    try checkAt(&pays, next_block, &.{ plainCoin(500), plainCoin(500) });
}

test "one coin per input" {
    const inputs = [_]Input{ testInput(1, 0, sequence_final), testInput(2, 0, sequence_final) };
    const outputs = [_]Output{testOutput(1)};
    const tx = txOf(&inputs, &outputs, 0);
    try std.testing.expectError(error.InputsUnavailable, checkAt(&tx, next_block, &.{plainCoin(5)}));
    try std.testing.expectError(error.InputsUnavailable, checkAt(&tx, next_block, &.{ plainCoin(5), plainCoin(5), plainCoin(5) }));
}

test "a confiscation transaction is refused" {
    const marker_script = confiscation_marker ++ [_]u8{ 0x15, 0x01 } ++ @as([20]u8, @splat(0xab));
    const inputs = [_]Input{testInput(1, 0, sequence_final)};
    const outputs = [_]Output{ .{ .satoshis = 0, .locking_script = Script.init(&marker_script) }, testOutput(1) };
    const tx = txOf(&inputs, &outputs, 0);
    try std.testing.expect(isConfiscation(&tx));
    try std.testing.expectError(error.ConfiscationTransaction, checkAt(&tx, next_block, &.{plainCoin(1)}));

    // The marker counts only in output 0, and only whole.
    const later = txOf(&inputs, &.{ testOutput(1), outputs[0] }, 0);
    try std.testing.expect(!isConfiscation(&later));
    const short = txOf(&inputs, &.{.{ .satoshis = 0, .locking_script = Script.init(confiscation_marker[0..6]) }}, 0);
    try std.testing.expect(!isConfiscation(&short));
}

test "the rules run in the node's order" {
    const outputs = [_]Output{testOutput(10)};
    // Non-final and spending an immature coinbase: finality comes first.
    const locked = txOf(&.{testInput(1, 0, 0)}, &outputs, next_block.height);
    try std.testing.expectError(error.NonFinal, checkAt(&locked, next_block, &.{.{ .satoshis = 1, .height = next_block.height, .coinbase = true, .confiscation = false }}));
    // A duplicate input and a missing coin: the duplicate comes first.
    const duplicate = txOf(&.{ testInput(1, 0, sequence_final), testInput(1, 0, sequence_final) }, &outputs, 0);
    try std.testing.expectError(error.DuplicateInput, checkAt(&duplicate, next_block, &.{}));
    // An immature coinbase and too little in: maturity comes first.
    const spend = txOf(&.{testInput(1, 0, sequence_final)}, &outputs, 0);
    try std.testing.expectError(error.PrematureCoinbaseSpend, checkAt(&spend, next_block, &.{.{ .satoshis = 1, .height = next_block.height, .coinbase = true, .confiscation = false }}));
}
