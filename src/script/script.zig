//! Core script byte wrapper shared across the script package.
const std = @import("std");

/// Script bytes plus an ownership flag: `owned` bytes are freed by `deinit`.
pub const Script = struct {
    bytes: []const u8,
    owned: bool = false,

    /// Wraps borrowed bytes without taking ownership.
    pub fn init(bytes: []const u8) Script {
        return .{ .bytes = bytes };
    }

    /// Returns an empty script.
    pub fn empty() Script {
        return .{ .bytes = &.{} };
    }

    /// Returns an owned copy allocated with `allocator`; free it with `deinit`.
    pub fn clone(self: Script, allocator: std.mem.Allocator) !Script {
        return .{
            .bytes = try allocator.dupe(u8, self.bytes),
            .owned = true,
        };
    }

    /// Frees the bytes when owned and resets the script to empty.
    pub fn deinit(self: *Script, allocator: std.mem.Allocator) void {
        if (self.owned) allocator.free(self.bytes);
        self.* = Script.empty();
    }

    /// Number of script bytes.
    pub fn len(self: Script) usize {
        return self.bytes.len;
    }

    /// Whether the script has no bytes.
    pub fn isEmpty(self: Script) bool {
        return self.bytes.len == 0;
    }
};

/// Script used as a locking script (scriptPubKey).
pub const LockingScript = Script;
/// Script used as an unlocking script (scriptSig).
pub const UnlockingScript = Script;
