//! Cross-runtime fixtures from `tests/support/certificate_vectors` (certificates go-sdk issued and
//! signed).
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const key_deriver = @import("../primitives/key_deriver.zig");
const symmetric = @import("../primitives/symmetric.zig");
const certificates = @import("certificates.zig");

const fixture_json = @embedFile("fixtures/certificate_vectors.json");

const Doc = struct {
    issued: []Issued,
    signed: []Signed,
};

const Cert = struct {
    type: []const u8,
    serial_number: []const u8,
    subject_hex: []const u8,
    certifier_hex: []const u8,
    revocation_outpoint: []const u8,
    fields: []certificates.Field,
    signature_hex: []const u8,
    bytes_to_sign_hex: []const u8,
    binary_hex: []const u8,
};

const HolderField = struct {
    name: []const u8,
    plaintext: []const u8,
    field_key_hex: []const u8,
    keyring: []const u8,
};

const Issued = struct {
    case: []const u8,
    certifier_priv_hex: []const u8,
    subject_priv_hex: []const u8,
    certificate: Cert,
    fields: []HolderField,
};

const Signed = struct {
    case: []const u8,
    certifier_priv_hex: []const u8,
    certificate: Cert,
};

fn hexBytes(a: std.mem.Allocator, text: []const u8) ![]u8 {
    const buf = try a.alloc(u8, text.len / 2);
    _ = try std.fmt.hexToBytes(buf, text);
    return buf;
}

fn hexArray(comptime n: usize, text: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, text);
    return out;
}

fn b64Array(text: []const u8) ![32]u8 {
    var out: [32]u8 = undefined;
    try std.base64.standard.Decoder.decode(&out, text);
    return out;
}

fn b64Alloc(a: std.mem.Allocator, text: []const u8) ![]u8 {
    const out = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(text));
    try std.base64.standard.Decoder.decode(out, text);
    return out;
}

fn outpoint(text: []const u8) !certificates.Outpoint {
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return error.InvalidEncoding;
    return .{ .txid = try hexArray(32, text[0..dot]), .index = try std.fmt.parseInt(u32, text[dot + 1 ..], 10) };
}

fn certificate(a: std.mem.Allocator, c: Cert) !certificates.Certificate {
    return .{
        .type_ = try b64Array(c.type),
        .serial_number = try b64Array(c.serial_number),
        .subject = try hexArray(33, c.subject_hex),
        .certifier = try hexArray(33, c.certifier_hex),
        .revocation_outpoint = try outpoint(c.revocation_outpoint),
        .fields = c.fields,
        .signature = try hexBytes(a, c.signature_hex),
    };
}

/// The certificate serializes to go-sdk's bytes, verifies, and fails to verify once any part the
/// certifier signed is changed.
fn checkSigned(a: std.mem.Allocator, c: Cert) !certificates.Certificate {
    const cert = try certificate(a, c);
    var key_id: [certificates.signature_key_id_len]u8 = undefined;
    const want_key_id = try std.fmt.allocPrint(a, "{s} {s}", .{ c.type, c.serial_number });
    try std.testing.expectEqualStrings(want_key_id, cert.signatureKeyId(&key_id));

    const unsigned = try cert.toBinaryAlloc(std.testing.allocator, false);
    defer std.testing.allocator.free(unsigned);
    try std.testing.expectEqualSlices(u8, try hexBytes(a, c.bytes_to_sign_hex), unsigned);
    const full = try cert.toBinaryAlloc(std.testing.allocator, true);
    defer std.testing.allocator.free(full);
    try std.testing.expectEqualSlices(u8, try hexBytes(a, c.binary_hex), full);

    try std.testing.expect(try cert.verify(std.testing.allocator));

    var other = cert;
    other.serial_number[0] ^= 1;
    try std.testing.expect(!try other.verify(std.testing.allocator));
    other = cert;
    other.revocation_outpoint.index += 1;
    try std.testing.expect(!try other.verify(std.testing.allocator));
    other = cert;
    other.subject = other.certifier;
    try std.testing.expect(!try other.verify(std.testing.allocator));
    if (cert.fields.len > 0) {
        const fields = try a.dupe(certificates.Field, cert.fields);
        fields[0].value = "AA==";
        other = cert;
        other.fields = fields;
        try std.testing.expect(!try other.verify(std.testing.allocator));
    }
    return cert;
}

test "go-sdk certificate vectors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const parsed = try std.json.parseFromSlice(Doc, a, fixture_json, .{ .ignore_unknown_fields = true });
    const d = parsed.value;
    try std.testing.expect(d.issued.len > 0 and d.signed.len > 0);

    for (d.signed) |row| {
        const cert = try checkSigned(a, row.certificate);
        const certifier = try ec.PrivateKey.fromBytes(try hexArray(32, row.certifier_priv_hex));
        try std.testing.expectEqualSlices(u8, &(try certifier.publicKey()).toCompressedSec1(), &cert.certifier);
    }

    for (d.issued) |row| {
        const cert = try checkSigned(a, row.certificate);
        const subject = try ec.PrivateKey.fromBytes(try hexArray(32, row.subject_priv_hex));
        const certifier = try ec.PublicKey.fromSec1(&cert.certifier);
        try std.testing.expectEqual(row.fields.len, cert.fields.len);

        for (row.fields) |f| {
            const value = for (cert.fields) |cf| {
                if (std.mem.eql(u8, cf.name, f.name)) break try b64Alloc(a, cf.value);
            } else return error.TestMissingField;
            const field_key = try hexArray(32, f.field_key_hex);

            // The field decrypts with its key, and encrypting it again with go-sdk's IV gives go-sdk's bytes.
            const plain = try certificates.decryptField(a, field_key, value);
            try std.testing.expectEqualStrings(f.plaintext, plain);
            const again = try certificates.encryptField(a, field_key, value[0..32].*, f.plaintext);
            try std.testing.expectEqualSlices(u8, value, again);

            // The subject recovers the field key from the keyring (BRC-2 decrypt, `field_encryption_protocol`).
            const key_id = try certificates.fieldEncryptionKeyIdAlloc(a, f.name, null);
            const deriver = key_deriver.KeyDeriver.init(subject);
            const counterparty = key_deriver.Counterparty{ .type_ = .other, .public_key = certifier };
            const pub_key = try deriver.derivePublicKey(a, certificates.field_encryption_protocol, key_id, counterparty, false);
            const priv_key = try deriver.derivePrivateKey(a, certificates.field_encryption_protocol, key_id, counterparty);
            const shared = try priv_key.deriveSharedSecret(pub_key);
            const ring_key = symmetric.SymmetricKey.newFromBytes(shared.toCompressedSec1()[1..]);
            const recovered = try ring_key.decrypt(a, try b64Alloc(a, f.keyring));
            try std.testing.expectEqualSlices(u8, &field_key, recovered);
        }
    }
}
