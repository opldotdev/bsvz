//! BRC-52 identity certificates (go-sdk `auth/certificates` parity): the certificate, the bytes its
//! certifier signs (go-sdk `wallet/serializer` `SerializeCertificate`), verification against the
//! certifier's key, and the field cipher.
//!
//! Signing and the keyring are wallet operations (BRC-100 `createSignature`, `encrypt`); the
//! protocols and key IDs a certifier uses for them are here.
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const aesgcm = @import("../primitives/aesgcm.zig");
const symmetric = @import("../primitives/symmetric.zig");
const VarInt = @import("../primitives/varint.zig").VarInt;
const key_deriver = @import("../primitives/key_deriver.zig");
const ProtoWallet = @import("../wallet/proto_wallet.zig").ProtoWallet;

/// The certifier signs with this protocol, key ID `signatureKeyId`, counterparty anyone.
pub const signature_protocol = key_deriver.Protocol{ .security_level = 2, .name = "certificate signature" };
/// A field key is encrypted for the subject (or a verifier) with this protocol, key ID
/// `fieldEncryptionKeyIdAlloc`.
pub const field_encryption_protocol = key_deriver.Protocol{ .security_level = 2, .name = "certificate field encryption" };

/// Length of `signatureKeyId`: two base64 encodings of 32 bytes and a space.
pub const signature_key_id_len = 2 * std.base64.standard.Encoder.calcSize(32) + 1;

pub const Error = error{
    DuplicateField,
    InvalidCiphertext,
};

/// A field as the certificate holds it: `value` is base64 text (an encrypted value, or a plaintext
/// one in a certificate whose fields are revealed).
pub const Field = struct {
    name: []const u8,
    value: []const u8,
};

/// The revocation outpoint. `txid` is in display order (as written in `txid.index`).
pub const Outpoint = struct {
    txid: [32]u8 = @splat(0),
    index: u32 = 0,
};

pub const Certificate = struct {
    type_: [32]u8,
    serial_number: [32]u8,
    /// Compressed SEC1.
    subject: [33]u8,
    /// Compressed SEC1.
    certifier: [33]u8,
    revocation_outpoint: Outpoint = .{},
    /// In any order; serialized sorted by name.
    fields: []const Field = &.{},
    /// DER.
    signature: ?[]const u8 = null,

    /// go-sdk `Certificate.ToBinary`: type, serial number, subject, certifier, the outpoint (txid in
    /// display order, varint index), varint field count, then each field sorted by name as varint length
    /// and name, varint length and value; the signature last when `include_signature` and present.
    /// `toBinaryAlloc(a, false)` is what the certifier signs. Caller frees.
    pub fn toBinaryAlloc(self: Certificate, allocator: std.mem.Allocator, include_signature: bool) ![]u8 {
        const order = try allocator.alloc(usize, self.fields.len);
        defer allocator.free(order);
        for (order, 0..) |*o, i| o.* = i;
        std.mem.sort(usize, order, self.fields, fieldLessThan);
        if (order.len > 1) for (order[1..], order[0 .. order.len - 1]) |b, a| {
            if (std.mem.eql(u8, self.fields[a].name, self.fields[b].name)) return error.DuplicateField;
        };

        var len: usize = 32 + 32 + 33 + 33 + 32 + VarInt.encodedLen(self.revocation_outpoint.index) +
            VarInt.encodedLen(self.fields.len);
        for (self.fields) |f| {
            len += VarInt.encodedLen(f.name.len) + f.name.len + VarInt.encodedLen(f.value.len) + f.value.len;
        }
        const signature: []const u8 = if (include_signature) (self.signature orelse &.{}) else &.{};
        len += signature.len;

        const out = try allocator.alloc(u8, len);
        var w: usize = 0;
        for ([_][]const u8{ &self.type_, &self.serial_number, &self.subject, &self.certifier }) |part| {
            @memcpy(out[w..][0..part.len], part);
            w += part.len;
        }
        @memcpy(out[w..][0..32], &self.revocation_outpoint.txid);
        w += 32;
        w += try VarInt.encodeInto(out[w..], self.revocation_outpoint.index);
        w += try VarInt.encodeInto(out[w..], self.fields.len);
        for (order) |i| {
            const f = self.fields[i];
            for ([_][]const u8{ f.name, f.value }) |part| {
                w += try VarInt.encodeInto(out[w..], part.len);
                @memcpy(out[w..][0..part.len], part);
                w += part.len;
            }
        }
        @memcpy(out[w..][0..signature.len], signature);
        return out;
    }

    /// The certifier's signing key ID: `"<type> <serialNumber>"`, both base64.
    pub fn signatureKeyId(self: Certificate, out: *[signature_key_id_len]u8) []const u8 {
        const enc = std.base64.standard.Encoder;
        const half = enc.calcSize(32);
        _ = enc.encode(out[0..half], &self.type_);
        out[half] = ' ';
        _ = enc.encode(out[half + 1 ..][0..half], &self.serial_number);
        return out;
    }

    /// BRC-52 / go-sdk `Certificate.Verify`: the anyone ProtoWallet's `verifySignature` with
    /// `signature_protocol`, `signatureKeyId`, counterparty the certifier, over
    /// `toBinaryAlloc(false)`. False when the signature does not verify or the DER reader refuses it;
    /// `error.NoSignature` when there is none; other errors (the certifier's key does not parse, a
    /// repeated field name) are returned.
    pub fn verify(self: Certificate, allocator: std.mem.Allocator) !bool {
        const signature = self.signature orelse return error.NoSignature;
        const certifier = try ec.PublicKey.fromSec1(&self.certifier);
        const data = try self.toBinaryAlloc(allocator, false);
        defer allocator.free(data);
        var key_id: [signature_key_id_len]u8 = undefined;
        ProtoWallet.anyone().verifySignature(allocator, .{
            .protocol = signature_protocol,
            .key_id = self.signatureKeyId(&key_id),
            .counterparty = .{ .type_ = .other, .public_key = certifier },
            .data = data,
            .signature = signature,
        }) catch |err| switch (err) {
            error.InvalidSignature, error.InvalidEncoding => return false,
            else => |e| return e,
        };
        return true;
    }
};

fn fieldLessThan(fields: []const Field, a: usize, b: usize) bool {
    return std.mem.lessThan(u8, fields[a].name, fields[b].name);
}

/// go-sdk `GetCertificateEncryptionDetails` key ID: the field name, or `"<serialNumber> <name>"`
/// (serial number base64) for a keyring made for a verifier. Caller frees.
pub fn fieldEncryptionKeyIdAlloc(allocator: std.mem.Allocator, field_name: []const u8, serial_number: ?[32]u8) ![]u8 {
    const serial = serial_number orelse return allocator.dupe(u8, field_name);
    const enc = std.base64.standard.Encoder;
    const half = enc.calcSize(32);
    const out = try allocator.alloc(u8, half + 1 + field_name.len);
    _ = enc.encode(out[0..half], &serial);
    out[half] = ' ';
    @memcpy(out[half + 1 ..], field_name);
    return out;
}

/// A field value encrypted with its field key: AES-256-GCM, `iv ‖ ciphertext ‖ tag` (go-sdk
/// `SymmetricKey.Encrypt` with the IV given rather than drawn). The certificate holds it base64.
/// Caller frees.
///
/// The IV is the caller's: both references draw it at random inside `SymmetricKey.encrypt`. It is
/// taken here so that a ciphertext can be reproduced: the go-sdk fixture check in `vectors.zig`
/// re-encrypts with go-sdk's IV, and an issuer may draw its IVs from its own deterministic source.
/// Otherwise give a fresh random IV for every encryption.
pub fn encryptField(allocator: std.mem.Allocator, field_key: [32]u8, iv: [32]u8, plaintext: []const u8) ![]u8 {
    const enc = try aesgcm.aesGcmEncrypt(allocator, plaintext, &field_key, &iv, "");
    defer allocator.free(enc.ciphertext);
    const out = try allocator.alloc(u8, iv.len + enc.ciphertext.len + aesgcm.TagLen);
    @memcpy(out[0..iv.len], &iv);
    @memcpy(out[iv.len..][0..enc.ciphertext.len], enc.ciphertext);
    @memcpy(out[iv.len + enc.ciphertext.len ..], &enc.tag);
    return out;
}

/// A field value decrypted with its field key (go-sdk `SymmetricKey.Decrypt`). Caller frees.
pub fn decryptField(allocator: std.mem.Allocator, field_key: [32]u8, ciphertext: []const u8) ![]u8 {
    const key = symmetric.SymmetricKey{ .key = field_key };
    return key.decrypt(allocator, ciphertext) catch error.InvalidCiphertext;
}

test "a field roundtrips through its key" {
    const a = std.testing.allocator;
    const key: [32]u8 = @splat(7);
    const iv: [32]u8 = @splat(9);
    const ct = try encryptField(a, key, iv, "alice");
    defer a.free(ct);
    try std.testing.expectEqualSlices(u8, &iv, ct[0..32]);
    const pt = try decryptField(a, key, ct);
    defer a.free(pt);
    try std.testing.expectEqualStrings("alice", pt);
    const wrong: [32]u8 = @splat(8);
    try std.testing.expectError(error.InvalidCiphertext, decryptField(a, wrong, ct));
}

test "a repeated field name is refused" {
    const fields = [_]Field{ .{ .name = "a", .value = "" }, .{ .name = "a", .value = "" } };
    const c = Certificate{
        .type_ = @splat(1),
        .serial_number = @splat(2),
        .subject = @splat(3),
        .certifier = @splat(3),
        .fields = &fields,
    };
    try std.testing.expectError(error.DuplicateField, c.toBinaryAlloc(std.testing.allocator, false));
}

test "field encryption key IDs" {
    const a = std.testing.allocator;
    const plain = try fieldEncryptionKeyIdAlloc(a, "handle", null);
    defer a.free(plain);
    try std.testing.expectEqualStrings("handle", plain);
    const verifier = try fieldEncryptionKeyIdAlloc(a, "handle", @as([32]u8, @splat(0)));
    defer a.free(verifier);
    try std.testing.expectEqualStrings("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= handle", verifier);
}
