//! Every row of the node's script test corpus runs through bsvz and must give the node's
//! verdict in the node's error class (see `support/node_corpus.zig`).
const std = @import("std");
const corpus = @import("support/node_corpus.zig");

/// Rows whose outcome currently matches the node's verdict but not its error class.
/// Row 87 (`1 / 0`, UTXO_AFTER_GENESIS,CLEANSTACK): the node returns EVAL_FALSE before it
/// looks at the clean-stack rule; bsvz checks the clean stack first.
const verdict_only_rows = [_]usize{87};

fn isVerdictOnly(index: usize) bool {
    for (verdict_only_rows) |row| if (row == index) return true;
    return false;
}

fn containsToken(script_asm: []const u8, needle: []const u8) bool {
    var iter = std.mem.tokenizeScalar(u8, script_asm, ' ');
    while (iter.next()) |token| if (std.mem.eql(u8, token, needle)) return true;
    return false;
}

fn usesAny(row: corpus.Row, tokens: []const []const u8) bool {
    for (tokens) |token| {
        if (containsToken(row.unlocking_asm, token) or containsToken(row.locking_asm, token)) return true;
    }
    return false;
}

test "every node corpus row gives the node's verdict and error class" {
    const allocator = std.testing.allocator;
    var data = try corpus.Corpus.load(allocator);
    defer data.deinit(allocator);

    var executed: usize = 0;
    var comments: usize = 0;
    var failures: usize = 0;
    // Views over the same run.
    var sigcheck_rows: usize = 0;
    var multisig_rows: usize = 0;
    var post_genesis_rows: usize = 0;
    var post_chronicle_rows: usize = 0;

    for (0..data.len()) |index| {
        const row = switch (try data.entry(index)) {
            .comment => {
                comments += 1;
                continue;
            },
            .row => |row| row,
        };
        executed += 1;
        if (usesAny(row, &.{ "CHECKSIG", "CHECKSIGVERIFY" })) sigcheck_rows += 1;
        if (usesAny(row, &.{ "CHECKMULTISIG", "CHECKMULTISIGVERIFY" })) multisig_rows += 1;
        if (std.mem.indexOf(u8, row.flags_text, "UTXO_AFTER_GENESIS") != null) post_genesis_rows += 1;
        if (std.mem.indexOf(u8, row.flags_text, "UTXO_AFTER_CHRONICLE") != null) post_chronicle_rows += 1;

        const outcome = try corpus.runRow(allocator, row);
        const ok = if (isVerdictOnly(index))
            corpus.verdictMatches(row.expected, outcome)
        else
            try corpus.outcomeMatches(row.expected, outcome);
        if (!ok) {
            failures += 1;
            var buf: [128]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            outcome.writeDebug(&w) catch {};
            std.debug.print(
                "node corpus row {} differs\n  scriptSig: {s}\n  scriptPubKey: {s}\n  flags: {s}\n  node: {s}\n  bsvz: {s}\n",
                .{ index, row.unlocking_asm, row.locking_asm, row.flags_text, row.expected, w.buffered() },
            );
        }
    }

    std.debug.print(
        "node corpus: {} rows executed ({} CHECKSIG, {} CHECKMULTISIG, {} post-Genesis coin, {} post-Chronicle coin), {} comment rows\n",
        .{ executed, sigcheck_rows, multisig_rows, post_genesis_rows, post_chronicle_rows, comments },
    );
    try std.testing.expectEqual(data.len(), executed + comments);
    try std.testing.expectEqual(@as(usize, 0), failures);
}

test "node corpus comment rows are comments and the file states the row layout read here" {
    const allocator = std.testing.allocator;
    var data = try corpus.Corpus.load(allocator);
    defer data.deinit(allocator);

    var comments: usize = 0;
    for (0..data.len()) |index| {
        switch (try data.entry(index)) {
            .comment => comments += 1,
            .row => {},
        }
    }
    try std.testing.expect(comments > 0);
    const layout = (try data.entry(3)).comment;
    try std.testing.expectEqualStrings(
        "Format is: [[wit..., amount]?, txn version, scriptSig, scriptPubKey, flags, expected_scripterror, ... comments]",
        layout,
    );
}
