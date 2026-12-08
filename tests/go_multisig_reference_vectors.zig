const std = @import("std");

const bsvz = @import("bsvz");
const harness = @import("support/go_reference_harness.zig");

test "go multisig reference rows execute through bsvz" {
    const allocator = std.testing.allocator;

    const ExactRow = struct {
        name: []const u8,
        unlocking_asm: []const u8,
        locking_asm: []const u8,
        flags: bsvz.script.engine.ExecutionFlags,
        expected: harness.Expectation,
    };

    const relaxed = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
    var dersig = relaxed;
    dersig.der_signatures = true;
    var dersig_nullfail = dersig;
    dersig_nullfail.null_fail = true;
    var dersig_nullfail_nulldummy = dersig_nullfail;
    dersig_nullfail_nulldummy.null_dummy = true;

    const rows = [_]ExactRow{
        .{
            .name = "strict 2-of-3 multisig with parse-error signature",
            .unlocking_asm = "0 0x47 0x304402205451ce65ad844dbb978b8bdedf5082e33b43cae8279c30f2c74d9e9ee49a94f802203fe95a7ccf74da7a232ee523ef4a53cb4d14bdd16289680cdb97a63819b8f42f01 0x46 0x304402205451ce65ad844dbb978b8bdedf5082e33b43cae8279c30f2c74d9e9ee49a94f802203fe95a7ccf74da7a232ee523ef4a53cb4d14bdd16289680cdb97a63819b8f42f",
            .locking_asm = "2 0x21 0x02a673638cb9587cb68ea08dbef685c6f2d2a751a8b3c6f2a7e9a4999e6e4bfaf5 0x21 0x02a673638cb9587cb68ea08dbef685c6f2d2a751a8b3c6f2a7e9a4999e6e4bfaf5 0x21 0x02a673638cb9587cb68ea08dbef685c6f2d2a751a8b3c6f2a7e9a4999e6e4bfaf5 3 CHECKMULTISIG",
            .flags = blk: {
                var f = (try bsvz.script.engine.ExecutionFlags.fromNodeWord(0));
                f.strict_encoding = true;
                break :blk f;
            },
            .expected = .{ .err = error.InvalidSignatureEncoding },
        },
    };

    for (rows) |row| {
        harness.runCase(allocator, .{
            .name = row.name,
            .unlocking_asm = row.unlocking_asm,
            .locking_asm = row.locking_asm,
            .flags = row.flags,
            .expected = row.expected,
        }) catch |err| {
            std.debug.print(
                "go multisig reference row failed\n  name: {s}\n  unlocking: {s}\n  locking: {s}\n",
                .{ row.name, row.unlocking_asm, row.locking_asm },
            );
            return err;
        };
    }
}
