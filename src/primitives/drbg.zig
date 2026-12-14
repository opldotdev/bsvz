//! HMAC-DRBG (NIST SP 800-90A).
//!
//! Like any Zig value type, `DRBG` is bitwise copyable; a copy duplicates
//! the secret state. Do not copy an instance that is in use, and call
//! `deinit` on every instance to wipe its state.

const std = @import("std");
const hash = @import("../crypto/hash.zig");

/// HMAC-DRBG errors (insufficient entropy, reseed limit, oversized request) plus allocation errors.
pub const Error = error{
    NotEnoughEntropy,
    ReseedRequired,
    RequestTooLarge,
} || std.mem.Allocator.Error;

/// HMAC-DRBG generator state. Secrets are kept in `k`/`v`; call `deinit` when done.
pub const DRBG = struct {
    allocator: std.mem.Allocator,
    k: [32]u8,
    v: [32]u8,
    reseed_counter: usize,

    /// Initializes from at least 32 bytes of entropy plus a nonce (personalization).
    pub fn init(entropy: []const u8, nonce: []const u8, allocator: std.mem.Allocator) Error!DRBG {
        if (entropy.len < 32) return error.NotEnoughEntropy;
        var drbg = DRBG{
            .allocator = allocator,
            .k = @as([32]u8, @splat(0)),
            .v = @as([32]u8, @splat(0x01)),
            .reseed_counter = 1,
        };
        var seed_buf = try std.ArrayList(u8).initCapacity(allocator, entropy.len + nonce.len);
        defer {
            std.crypto.secureZero(u8, seed_buf.items);
            seed_buf.deinit(allocator);
        }
        try seed_buf.appendSlice(allocator, entropy);
        try seed_buf.appendSlice(allocator, nonce);
        try drbg.update(seed_buf.items);
        return drbg;
    }

    /// Wipe the secret state. The value must not be used afterwards.
    pub fn deinit(self: *DRBG) void {
        std.crypto.secureZero(u8, &self.k);
        std.crypto.secureZero(u8, &self.v);
        self.reseed_counter = 0;
    }

    /// Generates `length` bytes (at most 937 per request). Allocates; caller frees.
    /// Returns `error.ReseedRequired` after 10000 requests without reseeding.
    pub fn generate(self: *DRBG, length: usize) Error![]u8 {
        if (self.reseed_counter > 10000) return error.ReseedRequired;
        if (length > 937) return error.RequestTooLarge;

        const out = try self.allocator.alloc(u8, length);
        errdefer self.allocator.free(out);
        var filled: usize = 0;
        while (filled < length) {
            self.v = hash.hmacSha256(self.v[0..], self.k[0..]);
            const take = @min(self.v.len, length - filled);
            @memcpy(out[filled .. filled + take], self.v[0..take]);
            filled += take;
        }

        try self.update(null);
        self.reseed_counter += 1;
        return out;
    }

    /// Mixes in at least 32 fresh entropy bytes and resets the reseed counter.
    pub fn reseed(self: *DRBG, entropy: []const u8) Error!void {
        if (entropy.len < 32) return error.NotEnoughEntropy;
        try self.update(entropy);
        self.reseed_counter = 1;
    }

    fn update(self: *DRBG, seed: ?[]const u8) Error!void {
        const a = self.allocator;
        const seed_len = if (seed) |s| s.len else 0;
        var buf = try std.ArrayList(u8).initCapacity(a, self.v.len + 1 + seed_len);
        defer {
            std.crypto.secureZero(u8, buf.items);
            buf.deinit(a);
        }
        try buf.appendSlice(a, self.v[0..]);
        try buf.append(a, 0x00);
        if (seed) |s| try buf.appendSlice(a, s);
        self.k = hash.hmacSha256(buf.items, self.k[0..]);

        self.v = hash.hmacSha256(self.v[0..], self.k[0..]);
        if (seed) |s| {
            buf.clearRetainingCapacity();
            try buf.appendSlice(a, self.v[0..]);
            try buf.append(a, 0x01);
            try buf.appendSlice(a, s);
            self.k = hash.hmacSha256(buf.items, self.k[0..]);
            self.v = hash.hmacSha256(self.v[0..], self.k[0..]);
        }
    }
};

test "drbg generate length" {
    var entropy = @as([32]u8, @splat(0x01));
    var nonce = @as([16]u8, @splat(0x02));
    var d = try DRBG.init(&entropy, &nonce, std.testing.allocator);
    defer d.deinit();
    const out = try d.generate(64);
    defer std.testing.allocator.free(out);
    try std.testing.expectEqual(@as(usize, 64), out.len);

    const again = try d.generate(64);
    defer std.testing.allocator.free(again);
    try std.testing.expect(!std.mem.eql(u8, out, again));
}
