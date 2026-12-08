//! Every case in tests/data/node_cases.json runs through bsvz under each of its node words and
//! must give the verdict, and the error class, the node recorded in tests/data/node_vectors.json
//! (written by tools/node-vectors with BDK). Every case runs, the heavy ones included.
const std = @import("std");
const bsvz = @import("bsvz");
const corpus = @import("support/node_corpus.zig");
const node_word = @import("support/node_word.zig");

const Script = bsvz.script.Script;

const cases_path = "tests/data/node_cases.json";
const vectors_path = "tests/data/node_vectors.json";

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

/// Results where bsvz does not yet give the node's verdict or error class,
/// as "id word". Each later change of the node-rules work removes its own;
/// the list is empty when bsvz gives the node's verdict everywhere.
const known_differences = [_][]const u8{
    // S compared as a number
    "sig/low-s-31-byte-s-top-bit-set 0x3d462f",
    "sig/low-s-31-byte-s-top-bit-set 0x1d462f",
    // A1 version gate
    "advisory/1a-crypto-00012 0x3d462f",
    "advisory/1a-crypto-00012 0x3d47ff",
    "advisory/1b-flow-00961 0x1d462f",
    "advisory/1b-flow-00961 0x3d462f",
    "advisory/1b-flow-00961 0x3d47ff",
    "advisory/1c-arith-00351 0x3d47ff",
    "script/altstack-after-scriptsig-return-v2 0x3d462f",
    "script/codesep-return-scriptsig-p2pk-v2 0x3d462f",
    "sig/high-s-forkid-v2 0x3d462f",
    "script/verif-nop-return-truncated-push-scriptsig 0x1d462f",
    "era/p2sh-pre-genesis-high-s-v2 0x15462f",
    "era/p2sh-pre-genesis-extra-push-v2 0x1547ff",
    "era/sigpushonly-pre-genesis-coin-post-chronicle-v2 0x15462f",
    "policy/minimalif-v2 0x3d67ff",
    "policy/cleanstack-version-00000002 0x3d47ff",
    "policy/cleanstack-version-7fffffff 0x3d47ff",
    "era/cltv-non-minimal-zero-v2 0x1547ff",
    "policy/multisig-non-minimal-nkeys-v2 0x3d47ff",
    "policy/nulldummy-v2 0x3d47ff",
    "script/empty-lock-scriptsig-return-v2 0x3d462f",
    "rnd/s24-206 0x3d462f",
    "rnd/s24-206 0x3d47ff",
    "rnd/s11-372 0x3d462f",
    "rnd/s11-372 0x3d47ff",
    "rnd/s1-270 0x3d462f",
    "rnd/s1-270 0x3d47ff",
    "rnd/s21-710 0x1d462f",
    "rnd/s22-447 0x1d462f",
    "rnd/s102-741 0x3d462f",
    "rnd/s102-741 0x3d47ff",
    "rnd/s11-845 0x3d462f",
    "rnd/s11-845 0x3d47ff",
    "rnd/s11-339 0x3d462f",
    "rnd/s11-339 0x3d47ff",
    "rnd/s3-785 0x3d462f",
    "rnd/s3-785 0x3d47ff",
    "rnd/s11-374 0x1d462f",
    "c1/nullfail-version2 0x3d462f",
    "c1/nullfail-version-0x7fffffff 0x3d462f",
    "c1/pushonly-version2 0x3d462f",
    "c1/minimaldata-lshift-v2-relay 0x3d47ff",
    "sig/codesep-checksig-in-scriptsig-signs-lock 0x3d462f",
    "sig/codesep-checksig-in-scriptsig-signs-lock 0x1d462f",
    "sig/codesep-checksig-in-scriptsig-signs-scriptsig-only 0x3d462f",
    "sig/codesep-checksig-in-scriptsig-signs-scriptsig-only 0x1d462f",
    "sig/codesep-multisig-in-scriptsig-signs-lock 0x3d462f",
    "sig/codesep-multisig-in-scriptsig-signs-lock 0x1d462f",
    "sig/codesep-multisig-in-scriptsig-signs-scriptsig-only 0x3d462f",
    "sig/codesep-multisig-in-scriptsig-signs-scriptsig-only 0x1d462f",
    // A2 SIGHASH_CHRONICLE
    "advisory/2a-gen-00959 0x3d462f",
    "advisory/2a-gen-00959 0x3d47ff",
    "advisory/2b-eras-00064 0x1d462f",
    "sig/chronicle-sighash-checkmultisig 0x3d462f",
    "sig/chronicle-sighash-checkmultisig 0x3d47ff",
    // A3 number width
    "advisory/4-gen-00009 0x3d462f",
    "num/num2bin-33554432 0x3d462f",
    "num/lshiftnum-zero-at-limit 0x3d462f",
    "num/lshiftnum-zero-over-limit 0x3d462f",
    "num/lshiftnum-one-by-255999999 0x3d462f",
    "num/lshiftnum-one-by-256000000 0x3d462f",
    "c4/num2bin-32000001 0x3d462f",
    "c4/num2bin-33554432 0x3d462f",
    // A4 SUBSTR/LEFT/RIGHT operands
    "c7/10byte-nonminimal-4 0x3d462f",
    "c7/12byte-nonminimal-4 0x3d462f",
    // A5 result length
    "num/mul-chain-1mb-pre-chronicle-coin 0x1d462f",
    "x/mul-result-over-750000-post-genesis 0x1d462f",
    "x/add-result-over-750000-post-genesis 0x1d462f",
    // A6 multisig counts
    "num/checkmultisig-5-byte-nkeys-post-genesis 0x1d462f",
    // A7 op count
    "era/op-count-501-pre-genesis 0x15462f",
    "x/ops-unexecuted-pre-genesis 0x15462f",
    "x/ops-multisig-keys-pre-genesis 0x15462f",
    // A8 empty-signature pubkey check
    "sig/checksig-emptysig-badpktype 0x10607",
    "sig/checksig-emptysig-badpktype 0x3d462f",
    "sig/checksig-emptysig-badpktype 0x3d47ff",
    "sig/multisig-emptysig-badpktype 0x10607",
    "sig/multisig-emptysig-badpktype 0x3d462f",
    "sig/multisig-emptysig-badpktype 0x3d47ff",
    "sig/multisig-emptysig-2-keys-2nd-badpktype 0x10607",
    "sig/multisig-emptysig-2-keys-2nd-badpktype 0x3d462f",
    "sig/multisig-2of4-empty-real-bad-key1-v2 0x3d062f",
    "sig/multisig-2of4-empty-real-bad-key1-v2 0x3d462f",
    "sig/multisig-2of4-empty-real-bad-key1-v1 0x10607",
    "sig/multisig-2of4-empty-real-bad-key1-v1 0x3d062f",
    // A9 off-curve pubkey
    "sig/nullfail-offcurve-pk-x=5-v01 0x3d462f",
    "sig/nullfail-offcurve-pk-x=5-v01 0x3d47ff",
    "sig/nullfail-offcurve-pk-x=5-v02 0x3d462f",
    "sig/nullfail-offcurve-pk-x=5-v02 0x3d47ff",
    "sig/nullfail-offcurve-pk-x=7-v01 0x3d462f",
    "sig/nullfail-offcurve-pk-x=7-v01 0x3d47ff",
    "sig/nullfail-offcurve-pk-x=7-v02 0x3d462f",
    "sig/nullfail-offcurve-pk-x=7-v02 0x3d47ff",
    // A10 FindAndDelete
    "sig/multisig-op0-drop-sig-over-stripped 0x3d062f",
    "sig/multisig-op0-drop-sig-over-stripped 0x3d462f",
    "sig/multisig-op0-drop-sig-over-unstripped 0x3d462f",
    "sig/multisig-trailing-codesep-sig-over-full-lock 0x3d462f",
    "sig/multisig-trailing-codesep-sig-over-stripped-lock 0x3d462f",
    // A11 scriptCode in the scriptSig
    "sig/checksig-in-scriptsig-post-chronicle 0x3d460f",
    "sig/checksig-in-scriptsig-post-chronicle 0x3d47df",
    "sig/checksig-in-scriptsig-pre-chronicle 0xd460f",
    "sig/checksig-in-scriptsig-pre-chronicle 0xd47df",
    "sig/leading-codesep-sig-over-whole-lock-v2 0x3d462f",
    "sig/codesep-checksig-in-scriptsig-signs-scriptsig-only 0xd460f",
    "sig/codesep-multisig-in-scriptsig-signs-scriptsig-only 0xd460f",
    // A12 shift counts
    "num/lshift-count-2pow64 0x1d462f",
    "num/rshift-count-2pow64-plus-3 0x1d462f",
    "num/rshift-signflip-v1 0x3d462f",
    "num/rshift-signflip-v2 0x3d462f",
    "num/rshift-signflip-v2 0x3d47ff",
    "num/lshift-signflip-v1 0x3d462f",
    "num/lshift-signflip-v2 0x3d462f",
    "num/lshift-signflip-v2 0x3d47ff",
    // A13 CSV version
    "era/csv-zero-version-ffffffff 0x15462f",
    // A14 NUM2BIN size
    "mem/num2bin-2-pow-31 0x3d461f",
    "mem/num2bin-2-pow-31 0x3d460f",
    // A16 pre-UAHF words
    "advisory/8-gen-00995 0x605",
    "sig/hybrid-pubkey-pre-uahf 0x605",
    "sig/lax-der-long-form-outer-length 0x1",
    "sig/legacy-scriptcode-return-4c0501 0x80605",
    // A18 final-result order
    "script/cleanstack-false-top-is-eval-false 0x3d472f",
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

fn isKnownDifference(key: []const u8) bool {
    for (known_differences) |known| if (std.mem.eql(u8, known, key)) return true;
    return false;
}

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
    var differences: std.ArrayList([]u8) = .empty;
    defer {
        for (differences.items) |item| allocator.free(item);
        differences.deinit(allocator);
    }

    for (cases.value.cases, vectors.value.vectors) |case, vector| {
        try std.testing.expectEqualStrings(case.id, vector.id);
        try std.testing.expectEqual(case.words.len, vector.results.len);
        for (case.words, vector.results) |word_text, result| {
            try std.testing.expectEqualStrings(word_text, result.word);
            checked += 1;
            const word = try std.fmt.parseInt(u32, word_text, 0);
            const outcome = runCase(allocator, case, word) catch |err| {
                std.debug.print("node vector {s} {s}: cannot run: {s}\n", .{ case.id, word_text, @errorName(err) });
                return err;
            };
            const class = try nodeClass(result);
            const matches = corpus.outcomeMatches(class, outcome) catch |err| {
                std.debug.print("node vector {s} {s}: no bsvz outcomes listed for node class {s}\n", .{ case.id, word_text, class });
                return err;
            };
            if (!matches) {
                const key = try std.fmt.allocPrint(allocator, "{s} {s}", .{ case.id, word_text });
                try differences.append(allocator, key);
                if (!isKnownDifference(key)) {
                    var buf: [128]u8 = undefined;
                    var w: std.Io.Writer = .fixed(&buf);
                    outcome.writeDebug(&w) catch {};
                    std.debug.print("node vector {s}: node {s}, bsvz {s}\n", .{ key, class, w.buffered() });
                }
            }
        }
    }

    var stale: usize = 0;
    for (known_differences) |known| {
        var found = false;
        for (differences.items) |item| {
            if (std.mem.eql(u8, item, known)) found = true;
        }
        if (!found) {
            stale += 1;
            std.debug.print("known difference no longer differs: {s}\n", .{known});
        }
    }
    std.debug.print(
        "node vectors ({s}): {} cases, {} results checked, {} differ ({} listed as known)\n",
        .{ vectors.value.node, cases.value.cases.len, checked, differences.items.len, known_differences.len },
    );
    try std.testing.expectEqual(known_differences.len, differences.items.len);
    try std.testing.expectEqual(@as(usize, 0), stale);
}
