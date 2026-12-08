//! The node's transaction test data: bitcoin-sv v1.2.3 `src/test/data/tx_valid.json` and
//! `tx_invalid.json`, byte-identical to go-sdk's `script/interpreter/data/` copies from the
//! pinned go-sdk (v1.7.11). Each case runs as the node's own harness runs it
//! (bitcoin-sv `src/test/transaction_tests.cpp` RunTests, lines 46-172): the transaction is
//! deserialized as the node's stream reads it (bytes after the transaction are left unread),
//! the transaction rules run, then every input's scripts under each flag set the case names,
//! each prevout's amount 0 unless the case gives one.
//!
//! The node's harness runs CheckRegularTransaction (CheckCoinbase for a coinbase) in the
//! pre-Genesis era with the 1 MB size; bsvz's rules are those of a block at or after Genesis
//! (`bsvz.transaction.rules.checkRegular`). Where the era or the coinbase path gives another
//! verdict, the case is listed in `era_differences` with the error bsvz must give; every other
//! case must give the node's verdict, and every case the rules refuse in tx_invalid.json must
//! be listed in `refused_by_rules` with the rule's error.
const std = @import("std");
const bsvz = @import("bsvz");
const go_asm = @import("support/go_asm.zig");
const node_word = @import("support/node_word.zig");

const rules = bsvz.transaction.rules;
const Transaction = bsvz.transaction.Transaction;
const Output = bsvz.transaction.Output;
const Script = bsvz.script.Script;

const valid_path = "../go-sdk/script/interpreter/data/tx_valid.json";
const invalid_path = "../go-sdk/script/interpreter/data/tx_invalid.json";

/// A height after Chronicle on mainnet, for the rules' era.
const spend_height: u32 = 950_000;

const Expectation = struct { case: usize, err: anyerror };

/// tx_invalid.json cases (counted from 0, comments not counted) the node refuses through
/// CheckRegularTransaction / CheckCoinbase, and the rule bsvz refuses each with.
const refused_by_rules = [_]Expectation{
    .{ .case = 6, .err = error.NoOutputs }, // "No outputs"
    .{ .case = 7, .err = error.NegativeOutput }, // "Negative output"
    .{ .case = 8, .err = error.OutputTooLarge }, // "MAX_MONEY + 1 output"
    .{ .case = 9, .err = error.OutputTotalTooLarge }, // "MAX_MONEY output + 1 output"
    .{ .case = 10, .err = error.DuplicateInput }, // "Duplicate inputs"
    // "Coinbase of size 1" / "of size 101": the node's CheckCoinbase refuses the script
    // length (bad-cb-length); as a transaction outside a block's first place a coinbase is
    // refused whatever its length (bad-tx-coinbase).
    .{ .case = 11, .err = error.Coinbase },
    .{ .case = 12, .err = error.Coinbase },
    .{ .case = 13, .err = error.NullPrevout }, // "Null txin, but without being a coinbase"
    .{ .case = 14, .err = error.NullPrevout }, // the same, the null input second
    // "BIP143: wrong sighash (with FindAndDelete)": segwit serialization, which the node's
    // stream reads as a transaction with no inputs (bad-txns-vin-empty).
    .{ .case = 65, .err = error.NoInputs },
    .{ .case = 67, .err = error.NoInputs },
};

/// tx_valid.json cases the node's harness accepts under its pre-Genesis CheckRegularTransaction
/// or CheckCoinbase, and the error bsvz's rules for a block after Genesis give instead.
const era_differences = [_]Expectation{
    // "Coinbase of size 2" / "of size 100": valid as a block's coinbase (CheckCoinbase);
    // never valid as any other transaction (CheckRegularTransaction, bad-tx-coinbase).
    .{ .case = 14, .err = error.Coinbase },
    .{ .case = 15, .err = error.Coinbase },
    // Creates a P2SH output: allowed before Genesis, bad-txns-vout-p2sh after it.
    .{ .case = 38, .err = error.P2SHOutput },
};

fn expectedFor(list: []const Expectation, case: usize) ?anyerror {
    for (list) |item| if (item.case == case) return item.err;
    return null;
}

const Prevout = struct {
    key: [36]u8,
    script: []const u8,
    satoshis: i64,
};

fn outpointKey(txid: [32]u8, index: u32) [36]u8 {
    var key: [36]u8 = undefined;
    @memcpy(key[0..32], &txid);
    std.mem.writeInt(u32, key[32..36], index, .little);
    return key;
}

/// A case's flag sets as node words (`ParseScriptFlags`, src/test/scriptflags.cpp).
fn flagWords(arena: std.mem.Allocator, value: std.json.Value) ![]u32 {
    const texts: []const std.json.Value = switch (value) {
        .string => &.{value},
        .array => |array| array.items,
        else => return error.InvalidCase,
    };
    const words = try arena.alloc(u32, texts.len);
    for (texts, words) |text, *word| {
        if (text != .string) return error.InvalidCase;
        word.* = 0;
        var parts = std.mem.splitScalar(u8, text.string, ',');
        while (parts.next()) |name| {
            if (name.len == 0 or std.mem.eql(u8, name, "NONE")) continue;
            word.* |= node_word.bitForName(name) orelse return error.UnknownFlagToken;
        }
    }
    return words;
}

const Verdict = struct {
    /// The rules' refusal, if any.
    rules_error: ?anyerror,
    /// Per flag set: every input's scripts pass.
    scripts_pass: []bool,
};

fn runCase(arena: std.mem.Allocator, item: std.json.Value) !Verdict {
    const parts = item.array.items;
    if (parts.len != 3 or parts[0] != .array or parts[1] != .string) return error.InvalidCase;

    var prevouts: std.ArrayList(Prevout) = .empty;
    for (parts[0].array.items) |entry| {
        if (entry != .array) return error.InvalidCase;
        const fields = entry.array.items;
        if (fields.len < 3 or fields.len > 4) return error.InvalidCase;
        // uint256S: the hex is the txid as displayed, the bytes reversed.
        var txid: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&txid, fields[0].string);
        std.mem.reverse(u8, &txid);
        const index: u32 = @bitCast(@as(i32, @intCast(fields[1].integer)));
        try prevouts.append(arena, .{
            .key = outpointKey(txid, index),
            .script = try go_asm.assembleScript(arena, fields[2].string),
            .satoshis = if (fields.len == 4) fields[3].integer else 0,
        });
    }

    const raw = try bsvz.primitives.hex.decode(arena, parts[1].string);
    var cursor: usize = 0;
    const tx = try Transaction.parseFromCursor(arena, raw, &cursor);
    const words = try flagWords(arena, parts[2]);

    // The node runs the scripts only after the rules pass; they run here for every case, so
    // that a case whose verdict differs by era is still checked against the node's scripts.
    const rules_error: ?anyerror = if (rules.checkRegular(arena, &tx, bsvz.script.engine.ActivationHeights.mainnet, spend_height)) |_| null else |err| err;

    const scripts_pass = try arena.alloc(bool, words.len);
    for (words, scripts_pass) |word, *pass| {
        pass.* = true;
        for (tx.inputs, 0..) |input, index| {
            const key = outpointKey(input.previous_outpoint.txid.bytes, input.previous_outpoint.index);
            const prevout = for (prevouts.items) |p| {
                if (std.mem.eql(u8, &p.key, &key)) break p;
            } else return error.MissingPrevout;
            const outcome = node_word.verifyInput(arena, &tx, index, .{
                .satoshis = prevout.satoshis,
                .locking_script = Script.init(prevout.script),
            }, word);
            if (outcome != .success) {
                pass.* = false;
                break;
            }
        }
    }
    return .{ .rules_error = rules_error, .scripts_pass = scripts_pass };
}

const Totals = struct {
    cases: usize = 0,
    comments: usize = 0,
    refused_by_rules: usize = 0,
    refused_by_scripts: usize = 0,
    era_differences: usize = 0,
    flag_sets: usize = 0,
    failures: usize = 0,
};

fn runFile(path: []const u8, should_be_valid: bool) !Totals {
    const allocator = std.testing.allocator;
    const file = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(4 * 1024 * 1024));
    defer allocator.free(file);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, file, .{});
    defer parsed.deinit();
    if (parsed.value != .array) return error.InvalidCorpus;

    var totals: Totals = .{};
    for (parsed.value.array.items) |item| {
        if (item != .array or item.array.items.len == 0) return error.InvalidCase;
        // RunTests skips every entry whose first item is not an array.
        if (item.array.items[0] != .array) {
            totals.comments += 1;
            continue;
        }
        const case = totals.cases;
        totals.cases += 1;

        var arena_state = std.heap.ArenaAllocator.init(allocator);
        defer arena_state.deinit();
        const verdict = try runCase(arena_state.allocator(), item);
        totals.flag_sets += verdict.scripts_pass.len;

        const ok = if (should_be_valid) blk: {
            if (expectedFor(&era_differences, case)) |want| {
                totals.era_differences += 1;
                // The rules refuse it here; its scripts still pass, as the node found.
                if (verdict.rules_error == null or verdict.rules_error.? != want) break :blk false;
                for (verdict.scripts_pass) |pass| if (!pass) break :blk false;
                break :blk true;
            }
            if (verdict.rules_error != null) break :blk false;
            for (verdict.scripts_pass) |pass| if (!pass) break :blk false;
            break :blk true;
        } else blk: {
            if (expectedFor(&refused_by_rules, case)) |want| {
                totals.refused_by_rules += 1;
                break :blk verdict.rules_error != null and verdict.rules_error.? == want;
            }
            if (verdict.rules_error != null) break :blk false;
            totals.refused_by_scripts += 1;
            for (verdict.scripts_pass) |pass| if (pass) break :blk false;
            break :blk true;
        };
        if (!ok) {
            totals.failures += 1;
            std.debug.print("{s} case {}: rules {any}, scripts {any}\n", .{ path, case, verdict.rules_error, verdict.scripts_pass });
        }
    }
    return totals;
}

test "every case in the node's tx_valid.json gives the node's verdict" {
    const totals = try runFile(valid_path, true);
    std.debug.print("node tx_valid.json: {} cases ({} flag sets), {} differ by era as listed, {} comments\n", .{
        totals.cases, totals.flag_sets, totals.era_differences, totals.comments,
    });
    try std.testing.expectEqual(@as(usize, 0), totals.failures);
    try std.testing.expectEqual(@as(usize, 93), totals.cases);
    try std.testing.expectEqual(era_differences.len, totals.era_differences);
}

test "every case in the node's tx_invalid.json is refused, by the rule the node refuses it with" {
    const totals = try runFile(invalid_path, false);
    std.debug.print("node tx_invalid.json: {} cases, {} refused by the transaction rules, {} by scripts, {} comments\n", .{
        totals.cases, totals.refused_by_rules, totals.refused_by_scripts, totals.comments,
    });
    try std.testing.expectEqual(@as(usize, 0), totals.failures);
    try std.testing.expectEqual(@as(usize, 68), totals.cases);
    try std.testing.expectEqual(refused_by_rules.len, totals.refused_by_rules);
}
