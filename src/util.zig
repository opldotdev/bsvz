//! Platform shim for std facilities removed in Zig 0.16.

const std = @import("std");
const builtin = @import("builtin");

/// Failure to read cryptographically secure random bytes from the OS.
pub const RandomError = error{RandomFailed};

/// Fill `buf` with cryptographically secure random bytes.
///
/// Returns `error.RandomFailed` when the OS CSPRNG cannot be read; callers
/// must not continue with a partially filled buffer.
pub fn randomBytes(buf: []u8) RandomError!void {
    if (buf.len == 0) return;
    if (builtin.os.tag == .linux) {
        var filled: usize = 0;
        while (filled < buf.len) {
            const rc = std.os.linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => filled += rc,
                .INTR => continue,
                else => return error.RandomFailed,
            }
        }
    } else if (builtin.os.tag == .windows) {
        if (ProcessPrng(buf.ptr, buf.len) == 0) return error.RandomFailed;
    } else {
        arc4random_buf(buf.ptr, buf.len);
    }
}

extern "bcryptprimitives" fn ProcessPrng(pbData: [*]u8, cbData: usize) callconv(.winapi) std.os.windows.BOOL;

extern "c" fn arc4random_buf(buf: [*]u8, nbytes: usize) void;

/// Milliseconds since the Unix epoch.
pub fn nowMilli() i64 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    } else {
        _ = std.c.clock_gettime(.REALTIME, &ts);
    }
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// Seconds since the Unix epoch.
pub fn nowSecs() u64 {
    var ts: std.c.timespec = .{ .sec = 0, .nsec = 0 };
    if (builtin.os.tag == .linux) {
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    } else {
        _ = std.c.clock_gettime(.REALTIME, &ts);
    }
    return @intCast(ts.sec);
}

test "nowSecs is plausible" {
    try std.testing.expect(nowSecs() > 1_700_000_000);
}

test "randomBytes fills the buffer" {
    var buf: [64]u8 = @splat(0);
    try randomBytes(&buf);
    try std.testing.expect(!std.mem.eql(u8, &buf, &(@as([64]u8, @splat(0)))));
}

/// Replacement for `std.testing.refAllDeclsRecursive`, removed in Zig 0.16.
/// Compatible with 0.16 (Declaration structs) and 0.17+ (plain name strings).
pub fn refAllDeclsRecursive(comptime T: type) void {
    if (!builtin.is_test) return;
    inline for (comptime std.meta.declarations(T)) |decl| {
        const D = if (comptime @typeInfo(@TypeOf(decl)) == .pointer)
            @field(T, decl)
        else
            @field(T, decl.name);
        if (comptime @TypeOf(D) == type) {
            switch (@typeInfo(D)) {
                .@"struct", .@"enum", .@"union", .@"opaque" => refAllDeclsRecursive(D),
                else => {},
            }
        }
        _ = &D;
    }
}
