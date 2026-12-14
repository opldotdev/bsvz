//! Fuzz targets: `timeout 60 zig build fuzz` (or `zig test tests/root.zig --fuzz`).
//! The goal is that no input makes the library panic, hang or leak.

const std = @import("std");
const bsvz = @import("bsvz");

const max_input = 4096;

fn inputSlice(smith: *std.testing.Smith, buf: []u8) []const u8 {
    return buf[0..smith.slice(buf)];
}

test "fuzz transaction parse roundtrip" {
    try std.testing.fuzz({}, fuzzTransactionParse, .{});
}

fn fuzzTransactionParse(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [max_input]u8 = undefined;
    const input = inputSlice(smith, &buf);

    if (bsvz.transaction.Transaction.parse(allocator, input)) |tx| {
        var parsed = tx;
        defer parsed.deinit(allocator);
        const roundtrip = try parsed.serialize(allocator);
        defer allocator.free(roundtrip);
        var reparsed = try bsvz.transaction.Transaction.parse(allocator, roundtrip);
        reparsed.deinit(allocator);
    } else |_| {}
}

test "fuzz extended transaction parse" {
    try std.testing.fuzz({}, fuzzExtendedTransactionParse, .{});
}

fn fuzzExtendedTransactionParse(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [max_input]u8 = undefined;
    const input = inputSlice(smith, &buf);

    var cursor: usize = 0;
    if (bsvz.transaction.Transaction.parseFromCursor(allocator, input, &cursor)) |tx| {
        var parsed = tx;
        defer parsed.deinit(allocator);
    } else |_| {}
}

test "fuzz merkle path parse root and serialize" {
    try std.testing.fuzz({}, fuzzMerklePath, .{});
}

fn fuzzMerklePath(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [max_input]u8 = undefined;
    const input = inputSlice(smith, &buf);

    var path = bsvz.spv.MerklePath.parse(allocator, input) catch return;
    defer path.deinit(allocator);

    // computeRoot must be bounded (memo + budget) even for adversarial paths.
    _ = path.computeRoot(allocator, null) catch {};

    const out = path.bytes(allocator) catch return;
    allocator.free(out);
}

test "fuzz beef parse" {
    try std.testing.fuzz({}, fuzzBeef, .{});
}

fn fuzzBeef(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [max_input]u8 = undefined;
    const input = inputSlice(smith, &buf);

    var beef = bsvz.transaction.newBeefFromBytes(allocator, input) catch return;
    beef.deinit();
}

test "fuzz preimage parse" {
    try std.testing.fuzz({}, fuzzPreimage, .{});
}

fn fuzzPreimage(_: void, smith: *std.testing.Smith) !void {
    var buf: [max_input]u8 = undefined;
    const input = inputSlice(smith, &buf);
    _ = bsvz.transaction.preimage.Preimage.parse(input) catch return;
}

test "fuzz script execution" {
    try std.testing.fuzz({}, fuzzScriptExecution, .{});
}

fn fuzzScriptExecution(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [1024]u8 = undefined;
    const input = inputSlice(smith, &buf);

    var state: bsvz.script.context.ExecutionState = .{};
    defer state.deinit(allocator);
    bsvz.script.engine.executeLockingScript(.{
        .allocator = allocator,
        .flags = bsvz.script.engine.ExecutionFlags.postGenesisBsv(),
    }, &state, bsvz.script.Script.init(input)) catch {};
}

test "fuzz brc-77 verify" {
    try std.testing.fuzz({}, fuzzBrc77Verify, .{});
}

fn fuzzBrc77Verify(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const input = inputSlice(smith, &buf);
    _ = bsvz.message.signed.verify("fuzz", input, null) catch {};
}

test "fuzz brc-78 decrypt" {
    try std.testing.fuzz({}, fuzzBrc78Decrypt, .{});
}

fn fuzzBrc78Decrypt(_: void, smith: *std.testing.Smith) !void {
    const allocator = std.testing.allocator;
    var buf: [512]u8 = undefined;
    const input = inputSlice(smith, &buf);

    const recipient = try bsvz.primitives.ec.PrivateKey.fromBytes(@as([32]u8, @splat(1)));
    if (bsvz.message.encrypted.decryptAlloc(allocator, input, recipient)) |plain| {
        allocator.free(plain);
    } else |_| {}
}
