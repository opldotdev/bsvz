//! DER-encoded ECDSA signatures and the scriptSig checksig format.

const std = @import("std");

/// Maximum DER signature length accepted by Bitcoin's lax parser.
pub const max_der_signature_len: usize = 72;

/// DER-encoded ECDSA signature backed by a bounded buffer.
pub const DerSignature = struct {
    bytes: [max_der_signature_len]u8,
    len: usize,

    /// Copy a bounded DER buffer. This does not validate the DER structure:
    /// BIP66-style strictness is a script policy applied by the interpreter,
    /// while lenient contexts must still accept non-DER signatures.
    pub fn fromDer(der: []const u8) !DerSignature {
        if (der.len == 0 or der.len > max_der_signature_len) return error.InvalidEncoding;

        var out = DerSignature{
            .bytes = @as([max_der_signature_len]u8, @splat(0)),
            .len = der.len,
        };
        @memcpy(out.bytes[0..der.len], der);
        return out;
    }

    /// Borrow the valid prefix of `bytes`.
    pub fn asSlice(self: *const DerSignature) []const u8 {
        return self.bytes[0..self.len];
    }

    /// Convert a stdlib ECDSA signature into DER form.
    pub fn fromStdSignature(comptime Scheme: type, sig: Scheme.Signature) DerSignature {
        var buf: [Scheme.Signature.der_encoded_length_max]u8 = undefined;
        const der = sig.toDer(&buf);
        var out = DerSignature{
            .bytes = @as([max_der_signature_len]u8, @splat(0)),
            .len = der.len,
        };
        @memcpy(out.bytes[0..der.len], der);
        return out;
    }

    /// Parse as a stdlib ECDSA signature; `error.InvalidEncoding` when malformed.
    pub fn toStdSignature(self: *const DerSignature, comptime Scheme: type) !Scheme.Signature {
        return Scheme.Signature.fromDer(self.asSlice()) catch error.InvalidEncoding;
    }
};

/// DER signature with the trailing sighash byte used in scriptSig.
pub const TxSignature = struct {
    der: DerSignature,
    sighash_type: u8,

    /// Append the sighash byte. Caller frees the result.
    pub fn toChecksigFormat(self: *const TxSignature, allocator: std.mem.Allocator) ![]u8 {
        var out = try allocator.alloc(u8, self.der.len + 1);
        @memcpy(out[0..self.der.len], self.der.asSlice());
        out[self.der.len] = self.sighash_type;
        return out;
    }

    /// Split a checksig-format buffer into DER bytes and the sighash byte.
    pub fn fromChecksigFormat(buf: []const u8) !TxSignature {
        if (buf.len < 2) return error.InvalidEncoding;
        return .{
            .der = try DerSignature.fromDer(buf[0 .. buf.len - 1]),
            .sighash_type = buf[buf.len - 1],
        };
    }
};

const test_scheme = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;

fn testSignature() !test_scheme.Signature {
    var secret = @as([32]u8, @splat(0));
    secret[31] = 1;
    const secret_key = try test_scheme.SecretKey.fromBytes(secret);
    const key_pair = try test_scheme.KeyPair.fromSecretKey(secret_key);
    return key_pair.sign("bsvz signature", null);
}

test "der signature from DER preserves bytes and length" {
    const der_bytes = [_]u8{ 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };

    const sig = try DerSignature.fromDer(&der_bytes);
    try std.testing.expectEqual(der_bytes.len, sig.len);
    try std.testing.expectEqualSlices(u8, &der_bytes, sig.asSlice());
    try std.testing.expectEqual(@as(u8, 0), sig.bytes[der_bytes.len]);
}

test "der signature rejects empty and oversized DER buffers" {
    try std.testing.expectError(error.InvalidEncoding, DerSignature.fromDer(&[_]u8{}));

    const max = @as([max_der_signature_len]u8, @splat(0));
    const ok = try DerSignature.fromDer(&max);
    try std.testing.expectEqual(max_der_signature_len, ok.len);

    const too_long = @as([max_der_signature_len + 1]u8, @splat(0));
    try std.testing.expectError(error.InvalidEncoding, DerSignature.fromDer(&too_long));
}

test "der signature from std signature roundtrips through to std signature" {
    const der_sig = DerSignature.fromStdSignature(test_scheme, try testSignature());

    try std.testing.expect(der_sig.len > 0);
    try std.testing.expect(der_sig.len <= max_der_signature_len);

    const parsed = try der_sig.toStdSignature(test_scheme);
    var buf: [test_scheme.Signature.der_encoded_length_max]u8 = undefined;
    try std.testing.expectEqualSlices(u8, der_sig.asSlice(), parsed.toDer(&buf));
}

test "to std signature rejects malformed DER" {
    const malformed = [_]u8{ 0x30, 0x02, 0x01, 0x00 };

    const sig = try DerSignature.fromDer(&malformed);
    try std.testing.expectError(error.InvalidEncoding, sig.toStdSignature(test_scheme));
}

test "tx signature checksig format appends the sighash byte" {
    const allocator = std.testing.allocator;
    const der = DerSignature.fromStdSignature(test_scheme, try testSignature());
    const tx_sig = TxSignature{ .der = der, .sighash_type = 0x41 };

    const checksig = try tx_sig.toChecksigFormat(allocator);
    defer allocator.free(checksig);

    try std.testing.expectEqual(der.len + 1, checksig.len);
    try std.testing.expectEqual(@as(u8, 0x41), checksig[checksig.len - 1]);
    try std.testing.expectEqualSlices(u8, der.asSlice(), checksig[0 .. checksig.len - 1]);

    const parsed = try TxSignature.fromChecksigFormat(checksig);
    try std.testing.expectEqual(@as(u8, 0x41), parsed.sighash_type);
    try std.testing.expectEqualSlices(u8, der.asSlice(), parsed.der.asSlice());
}

test "from checksig format rejects buffers shorter than a sighash byte plus DER" {
    try std.testing.expectError(error.InvalidEncoding, TxSignature.fromChecksigFormat(&[_]u8{}));
    try std.testing.expectError(error.InvalidEncoding, TxSignature.fromChecksigFormat(&[_]u8{0x30}));
}
