//! Money amounts in satoshis and the 21 million BSV supply cap.

/// An amount in satoshis (signed so invalid values can be represented).
pub const Satoshis = i64;

/// Total supply cap: 21 million BSV expressed in satoshis.
pub const max_money: Satoshis = 21_000_000 * 100_000_000;

/// True when `value` is a representable amount (0 .. max_money).
pub fn isValidAmount(value: Satoshis) bool {
    return value >= 0 and value <= max_money;
}

test "max money is the 21 million BSV supply cap" {
    const std = @import("std");

    try std.testing.expectEqual(@as(Satoshis, 21_000_000 * 100_000_000), max_money);
    try std.testing.expectEqual(@as(Satoshis, 2_100_000_000_000_000), max_money);
}

test "isValidAmount accepts the full range from zero to max money" {
    const std = @import("std");

    try std.testing.expect(isValidAmount(0));
    try std.testing.expect(isValidAmount(1));
    try std.testing.expect(isValidAmount(max_money - 1));
    try std.testing.expect(isValidAmount(max_money));
}

test "isValidAmount rejects negative and above-max amounts" {
    const std = @import("std");

    try std.testing.expect(!isValidAmount(-1));
    try std.testing.expect(!isValidAmount(max_money + 1));
    try std.testing.expect(!isValidAmount(std.math.minInt(Satoshis)));
    try std.testing.expect(!isValidAmount(std.math.maxInt(Satoshis)));
}
