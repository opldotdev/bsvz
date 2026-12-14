const std = @import("std");
const bsvz = @import("bsvz");

pub fn main() !void {
    const digest = bsvz.crypto.hash.sha256("bsvz");
    var hex_buf: [64]u8 = undefined;
    const hex = try bsvz.primitives.hex.encodeLower(&digest.bytes, &hex_buf);
    std.debug.print("{s}\n", .{hex});
}
