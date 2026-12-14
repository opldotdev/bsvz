//! Bitcoin-style 32-byte hashes with display-order hex conversion and hashing helpers.

const std = @import("std");

const crypto_hash = @import("../crypto/hash.zig");

/// Size of a hash in bytes.
pub const HashSize = 32;
/// Size of a hash hex string (two characters per byte).
pub const MaxHashStringSize = HashSize * 2;

/// Errors from hex hash decoding.
pub const DecodeError = error{
    HashStrTooLong,
    InvalidHex,
};

/// A 32-byte hash; hex conversion reverses to Bitcoin display order.
pub const Hash = struct {
    bytes: [HashSize]u8,

    /// Returns the all-zero hash.
    pub fn zero() Hash {
        return .{ .bytes = @as([HashSize]u8, @splat(0)) };
    }

    /// Byte equality between two hashes (not constant time).
    pub fn eql(self: Hash, other: Hash) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }

    /// Copies exactly `HashSize` bytes into the hash; rejects other lengths.
    pub fn setBytes(self: *Hash, new_bytes: []const u8) !void {
        if (new_bytes.len != HashSize) return error.InvalidHex;
        @memcpy(&self.bytes, new_bytes);
    }

    /// Writes the reversed (display-order) lowercase hex into `out` and returns it.
    pub fn toHex(self: Hash, out: *[MaxHashStringSize]u8) []const u8 {
        var tmp = self.bytes;
        reverseInPlace(&tmp);
        const encoded = std.fmt.bytesToHex(tmp, .lower);
        @memcpy(out, &encoded);
        return out[0..MaxHashStringSize];
    }

    /// Parses a display-order hex hash (short strings are left-padded with zeros).
    pub fn fromHex(hex_str: []const u8) !Hash {
        var h = Hash.zero();
        try decode(&h, hex_str);
        return h;
    }
};

/// Single SHA-256, returning raw bytes.
pub fn hashB(data: []const u8) [HashSize]u8 {
    return crypto_hash.sha256(data).bytes;
}

/// Single SHA-256, returning a `Hash`.
pub fn hashH(data: []const u8) Hash {
    return .{ .bytes = crypto_hash.sha256(data).bytes };
}

/// Double SHA-256 (Bitcoin hash256), returning raw bytes.
pub fn doubleHashB(data: []const u8) [HashSize]u8 {
    return crypto_hash.hash256(data).bytes;
}

/// Double SHA-256 (Bitcoin hash256), returning a `Hash`.
pub fn doubleHashH(data: []const u8) Hash {
    return .{ .bytes = crypto_hash.hash256(data).bytes };
}

/// Decodes display-order hex into `dst` (reversing byte order). Accepts odd-length input.
pub fn decode(dst: *Hash, src: []const u8) DecodeError!void {
    if (src.len > MaxHashStringSize) return error.HashStrTooLong;

    var buf: [MaxHashStringSize + 1]u8 = undefined;
    var src_len = src.len;
    if (src_len % 2 == 1) {
        buf[0] = '0';
        @memcpy(buf[1 .. 1 + src_len], src);
        src_len += 1;
    } else {
        @memcpy(buf[0..src_len], src);
    }

    const decoded_len = src_len / 2;
    var reversed: [HashSize]u8 = @as([HashSize]u8, @splat(0));
    const out_slice = reversed[HashSize - decoded_len .. HashSize];
    if (std.fmt.hexToBytes(out_slice, buf[0..src_len])) |_| {} else |_| {
        return error.InvalidHex;
    }

    for (0..HashSize) |i| {
        dst.bytes[i] = reversed[HashSize - 1 - i];
    }
}

fn reverseInPlace(bytes: *[HashSize]u8) void {
    var i: usize = 0;
    while (i < HashSize / 2) : (i += 1) {
        const j = HashSize - 1 - i;
        const tmp = bytes[i];
        bytes[i] = bytes[j];
        bytes[j] = tmp;
    }
}

test "hash string round trip (reverse hex)" {
    const input = "01";
    const h = try Hash.fromHex(input);
    var buf: [MaxHashStringSize]u8 = undefined;
    const out = h.toHex(&buf);
    try std.testing.expectEqual(@as(usize, MaxHashStringSize), out.len);
    try std.testing.expectEqualStrings(
        "0000000000000000000000000000000000000000000000000000000000000001",
        out,
    );
}

test "doubleHash matches hash256" {
    const data = "bsv";
    const h = doubleHashH(data);
    try std.testing.expectEqualSlices(u8, &h.bytes, &crypto_hash.hash256(data).bytes);
}
