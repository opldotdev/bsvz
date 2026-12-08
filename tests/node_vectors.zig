//! Every case in tests/data/node_cases.json runs through bsvz under each of its node words and
//! must give the verdict, and the error class, the node recorded in tests/data/node_vectors.json
//! (written by tools/node-vectors with BDK). Every case runs, the heavy ones included.
const std = @import("std");
const bsvz = @import("bsvz");
const corpus = @import("support/node_corpus.zig");
const node_word = @import("support/node_word.zig");
const capped_allocator = @import("support/capped_allocator.zig");
const CappedAllocator = capped_allocator.CappedAllocator;

const Script = bsvz.script.Script;

const cases_path = "tests/data/node_cases.json";
const vectors_path = "tests/data/node_vectors.json";

/// Every case runs with at most this many live bytes, on any machine, so an
/// allocation sized by a script number before the node's checks bound it
/// fails here. The largest case is mem/num2bin-int32-max: under consensus
/// rules the node itself builds its 2,147,483,647-byte element (verdict OK),
/// so bsvz must too; every other case stays under 300 MB.
const memory_cap: usize = 2304 << 20;

const Case = struct {
    id: []const u8,
    name: []const u8,
    source: []const u8,
    heavy: bool = false,
    tx: []const u8,
    locks: []const []const u8,
    sats: []const i64,
    coinHeights: []const i64,
    spend: i64,
    words: []const []const u8,
};

const CaseFile = struct {
    comment: []const []const u8,
    cases: []const Case,
};

const Result = struct {
    word: []const u8,
    valid: bool,
    nodeError: []const u8 = "",
};

const Vector = struct {
    id: []const u8,
    results: []const Result,
};

const VectorFile = struct {
    comment: []const []const u8,
    node: []const u8,
    vectors: []const Vector,
};

/// The corpus class name of a BDK error message (bitcoin-sv `ScriptErrorString`).
const classes_by_message = std.StaticStringMap([]const u8).initComptime(.{
    .{ "Script evaluated without error but finished with a false/empty top stack element", "EVAL_FALSE" },
    .{ "Script failed an OP_VERIFY operation", "VERIFY" },
    .{ "Script failed an OP_EQUALVERIFY operation", "EQUALVERIFY" },
    .{ "Script failed an OP_CHECKMULTISIGVERIFY operation", "CHECKMULTISIGVERIFY" },
    .{ "Script failed an OP_CHECKSIGVERIFY operation", "CHECKSIGVERIFY" },
    .{ "Script failed an OP_NUMEQUALVERIFY operation", "NUMEQUALVERIFY" },
    .{ "OP_RETURN was encountered", "OP_RETURN" },
    .{ "Script is too big", "SCRIPT_SIZE" },
    .{ "Push value size limit exceeded", "PUSH_SIZE" },
    .{ "Operation limit exceeded", "OP_COUNT" },
    .{ "Stack size limit exceeded", "STACK_SIZE" },
    .{ "Signature count negative or greater than pubkey count", "SIG_COUNT" },
    .{ "Pubkey count negative or limit exceeded", "PUBKEY_COUNT" },
    .{ "Invalid operand size", "OPERAND_SIZE" },
    .{ "Given operand is not a number within the valid range [-2^31...2^31]", "INVALID_NUMBER_RANGE" },
    .{ "Invalid OP_SPLIT range", "SPLIT_RANGE" },
    .{ "Script number overflow", "SCRIPTNUM_OVERFLOW" },
    .{ "Non-minimally encoded script number", "SCRIPTNUM_MINENCODE" },
    .{ "Opcode missing or not understood", "BAD_OPCODE" },
    .{ "Attempted to use a disabled opcode", "DISABLED_OPCODE" },
    .{ "Operation not valid with the current stack size", "INVALID_STACK_OPERATION" },
    .{ "Operation not valid with the current altstack size", "INVALID_ALTSTACK_OPERATION" },
    .{ "Invalid OP_IF construction", "UNBALANCED_CONDITIONAL" },
    .{ "Negative locktime", "NEGATIVE_LOCKTIME" },
    .{ "Locktime requirement not satisfied", "UNSATISFIED_LOCKTIME" },
    .{ "Signature hash type missing or not understood", "SIG_HASHTYPE" },
    .{ "Non-canonical DER signature", "SIG_DER" },
    .{ "Data push larger than necessary", "MINIMALDATA" },
    .{ "Only non-push operators allowed in signatures", "SIG_PUSHONLY" },
    .{ "Non-canonical signature: S value is unnecessarily high", "SIG_HIGH_S" },
    .{ "Dummy CHECKMULTISIG argument must be zero", "SIG_NULLDUMMY" },
    .{ "OP_IF/NOTIF argument must be minimal", "MINIMALIF" },
    .{ "Signature must be zero for failed CHECK(MULTI)SIG operation", "NULLFAIL" },
    .{ "NOPx reserved for soft-fork upgrades", "DISCOURAGE_UPGRADABLE_NOPS" },
    .{ "Public key is neither compressed or uncompressed", "PUBKEYTYPE" },
    .{ "Script did not clean its stack", "CLEANSTACK" },
    .{ "Signature must use SIGHASH_FORKID", "MUST_USE_FORKID" },
    .{ "Illegal use of SIGHASH_FORKID", "ILLEGAL_FORKID" },
    .{ "Illegal use of SIGHASH_CHRONICLE", "ILLEGAL_CHRONICLE" },
    .{ "Division by zero error", "DIV_BY_ZERO" },
    .{ "Modulo by zero error", "MOD_BY_ZERO" },
    .{ "Big integer OpenSSL error", "BIG_INT" },
});

fn readJson(comptime T: type, allocator: std.mem.Allocator, path: []const u8) !std.json.Parsed(T) {
    const file = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(64 * 1024 * 1024));
    defer allocator.free(file);
    return std.json.parseFromSlice(T, allocator, file, .{ .allocate = .alloc_always });
}

/// The node's class for a recorded result: "OK" for a valid result, else the
/// class of its error message (the text after the last ": " in BDK's error).
fn nodeClass(result: Result) ![]const u8 {
    if (result.valid) return "OK";
    var message = result.nodeError;
    if (std.mem.lastIndexOf(u8, message, ": ")) |at| {
        if (classes_by_message.get(message[at + 2 ..]) != null) message = message[at + 2 ..];
    }
    return classes_by_message.get(message) orelse {
        std.debug.print("unknown node error message: {s}\n", .{result.nodeError});
        return error.UnknownNodeError;
    };
}

/// bsvz's outcome for the whole transaction under `word`: the first input that
/// does not succeed decides it, as the node stops at the first failing input.
fn runCase(allocator: std.mem.Allocator, case: Case, word: u32) !corpus.Outcome {
    var tx = try bsvz.transaction.Transaction.parseHex(allocator, case.tx);
    defer tx.deinit(allocator);
    if (case.locks.len != tx.inputs.len or case.sats.len != tx.inputs.len) return error.InvalidCase;

    for (tx.inputs, 0..) |_, index| {
        const lock = try bsvz.primitives.hex.decode(allocator, case.locks[index]);
        defer allocator.free(lock);
        const outcome = node_word.verifyInput(allocator, &tx, index, .{
            .satoshis = case.sats[index],
            .locking_script = Script.init(lock),
        }, word);
        if (outcome != .success) return outcome;
    }
    return .success;
}

test "every node vector gives the node's verdict and error class" {
    const allocator = std.testing.allocator;
    const cases = try readJson(CaseFile, allocator, cases_path);
    defer cases.deinit();
    const vectors = try readJson(VectorFile, allocator, vectors_path);
    defer vectors.deinit();

    try std.testing.expectEqual(cases.value.cases.len, vectors.value.vectors.len);

    var checked: usize = 0;
    var differences: usize = 0;
    var peak: usize = 0;
    var peak_case: []const u8 = "";

    for (cases.value.cases, vectors.value.vectors) |case, vector| {
        try std.testing.expectEqualStrings(case.id, vector.id);
        try std.testing.expectEqual(case.words.len, vector.results.len);
        for (case.words, vector.results) |word_text, result| {
            try std.testing.expectEqualStrings(word_text, result.word);
            checked += 1;
            const word = try std.fmt.parseInt(u32, word_text, 0);
            var capped: CappedAllocator = .{ .child = allocator, .cap = memory_cap };
            const outcome = runCase(capped.allocator(), case, word) catch |err| {
                std.debug.print("node vector {s} {s}: cannot run: {s}\n", .{ case.id, word_text, @errorName(err) });
                return err;
            };
            if (capped.peak > peak) {
                peak = capped.peak;
                peak_case = case.id;
            }
            const class = try nodeClass(result);
            const matches = corpus.outcomeMatches(class, outcome) catch |err| {
                std.debug.print("node vector {s} {s}: no bsvz outcomes listed for node class {s}\n", .{ case.id, word_text, class });
                return err;
            };
            if (!matches) {
                differences += 1;
                var buf: [128]u8 = undefined;
                var w: std.Io.Writer = .fixed(&buf);
                outcome.writeDebug(&w) catch {};
                std.debug.print("node vector {s} {s}: node {s}, bsvz {s}\n", .{ case.id, word_text, class, w.buffered() });
            }
        }
    }

    std.debug.print(
        "node vectors ({s}): {} cases, {} results checked, {} differ; peak {} bytes live ({s}), cap {}\n",
        .{ vectors.value.node, cases.value.cases.len, checked, differences, peak, peak_case, memory_cap },
    );
    try std.testing.expectEqual(@as(usize, 0), differences);
}

test {
    _ = capped_allocator;
}
