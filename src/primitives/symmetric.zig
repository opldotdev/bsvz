const std = @import("std");
const util = @import("../util.zig");
const aesgcm = @import("aesgcm.zig");

pub const Error = error{
    InvalidCiphertext,
    InvalidKeyLength,
};

pub const SymmetricKey = struct {
    key: [32]u8,

    /// Exactly 32 bytes are required: shorter input used to be zero-padded
    /// and longer input truncated, silently weakening the key.
    pub fn newFromBytes(bytes: []const u8) Error!SymmetricKey {
        if (bytes.len != 32) return error.InvalidKeyLength;
        return .{ .key = bytes[0..32].* };
    }

    pub fn newFromRandom() util.RandomError!SymmetricKey {
        var out = @as([32]u8, @splat(0));
        try util.randomBytes(&out);
        return .{ .key = out };
    }

    pub fn newFromBase64(text: []const u8) !SymmetricKey {
        const out_len = std.base64.standard.Decoder.calcSizeForSlice(text) catch return error.InvalidCiphertext;
        var buf: [64]u8 = undefined;
        if (out_len > buf.len) return error.InvalidCiphertext;
        const out = buf[0..out_len];
        std.base64.standard.Decoder.decode(out, text) catch return error.InvalidCiphertext;
        return try newFromBytes(out);
    }

    pub fn toBytes(self: SymmetricKey) [32]u8 {
        return self.key;
    }

    pub fn encrypt(
        self: SymmetricKey,
        allocator: std.mem.Allocator,
        plaintext: []const u8,
    ) ![]u8 {
        var iv: [32]u8 = undefined;
        try util.randomBytes(&iv);
        const enc = try aesgcm.aesGcmEncrypt(allocator, plaintext, &self.key, &iv, "");
        defer allocator.free(enc.ciphertext);

        const out = try allocator.alloc(u8, iv.len + enc.ciphertext.len + aesgcm.TagLen);
        @memcpy(out[0..iv.len], &iv);
        @memcpy(out[iv.len .. iv.len + enc.ciphertext.len], enc.ciphertext);
        @memcpy(out[iv.len + enc.ciphertext.len ..], &enc.tag);
        return out;
    }

    pub fn decrypt(
        self: SymmetricKey,
        allocator: std.mem.Allocator,
        ciphertext: []const u8,
    ) ![]u8 {
        if (ciphertext.len < 32 + aesgcm.TagLen) return error.InvalidCiphertext;
        const iv = ciphertext[0..32];
        const tag_start = ciphertext.len - aesgcm.TagLen;
        const ct = ciphertext[32..tag_start];
        var tag: [aesgcm.TagLen]u8 = undefined;
        @memcpy(&tag, ciphertext[tag_start..]);
        return aesgcm.aesGcmDecrypt(allocator, ct, &self.key, iv, "", tag);
    }
};

test "symmetric key encrypt/decrypt roundtrip" {
    const allocator = std.testing.allocator;
    const key = try SymmetricKey.newFromRandom();
    const msg = "bsvz symmetric";
    const enc = try key.encrypt(allocator, msg);
    defer allocator.free(enc);
    const dec = try key.decrypt(allocator, enc);
    defer allocator.free(dec);
    try std.testing.expectEqualSlices(u8, msg, dec);
}

test "symmetric key requires exactly 32 bytes" {
    var long: [33]u8 = @splat(0);
    try std.testing.expectError(error.InvalidKeyLength, SymmetricKey.newFromBytes(&[_]u8{ 1, 2, 3 }));
    try std.testing.expectError(error.InvalidKeyLength, SymmetricKey.newFromBytes(&long));

    const key = try SymmetricKey.newFromBytes(&(@as([32]u8, @splat(7))));
    try std.testing.expectEqual(@as([32]u8, @splat(7)), key.toBytes());
}
