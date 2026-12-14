//! Script size limits.

/// Default maximum script size in bytes (10 kB policy cap, also the legacy
/// consensus limit).
pub const default_max_script_size: usize = 10_000;

test "default max script size is ten kilobytes" {
    const std = @import("std");

    try std.testing.expectEqual(@as(usize, 10_000), default_max_script_size);
    try std.testing.expect(default_max_script_size > 0);
    try std.testing.expect(default_max_script_size <= std.math.maxInt(u16));
}
