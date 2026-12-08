//! ProtoWallet against the references' own vectors:
//! - `fixtures/getpublickey.json`, `fixtures/verifysignature.json`: the BRC-100 conformance corpus
//!   shared by ts-stack (`conformance/vectors/wallet/brc100/`) and go-sdk
//!   (`internal/conformance/testdata/vectors/wallet/brc100/`), copied from go-sdk as it is.
//! - the BRC-3 compliance vector (ts-sdk `ProtoWallet.test.ts`, go-sdk `wallet_test.go`).
//! - `fixtures/protowallet_vectors.json`: what the corpus does not cover (the identity key; forSelf
//!   for counterparty self, anyone and another key; signatures to anyone and to a key), written by
//!   go-sdk (`tests/support/protowallet_vectors`); ts-sdk gives the same answers.
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const key_deriver = @import("../primitives/key_deriver.zig");
const ProtoWallet = @import("proto_wallet.zig").ProtoWallet;

fn hexArray(comptime n: usize, text: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    if (text.len != 2 * n) return error.TestBadFixture;
    _ = try std.fmt.hexToBytes(&out, text);
    return out;
}

fn hexBytes(a: std.mem.Allocator, text: []const u8) ![]u8 {
    const buf = try a.alloc(u8, text.len / 2);
    _ = try std.fmt.hexToBytes(buf, text);
    return buf;
}

fn publicKey(text: []const u8) !ec.PublicKey {
    return ec.PublicKey.fromSec1(&try hexArray(33, text));
}

/// A wallet as the fixtures name it: "anyone" or a root private key in hex.
fn walletOf(text: []const u8) !ProtoWallet {
    if (std.mem.eql(u8, text, "anyone")) return ProtoWallet.anyone();
    return ProtoWallet.init(try ec.PrivateKey.fromBytes(try hexArray(32, text)));
}

fn counterpartyOf(text: []const u8) !key_deriver.Counterparty {
    if (std.mem.eql(u8, text, "self")) return .{ .type_ = .self };
    if (std.mem.eql(u8, text, "anyone")) return .{ .type_ = .anyone };
    return .{ .type_ = .other, .public_key = try publicKey(text) };
}

fn bytesOf(a: std.mem.Allocator, v: std.json.Value) ![]u8 {
    const items = v.array.items;
    const out = try a.alloc(u8, items.len);
    for (items, out) |x, *o| o.* = @intCast(x.integer);
    return out;
}

fn protocolOf(v: std.json.Value) key_deriver.Protocol {
    const t = v.array.items;
    return .{ .security_level = @intCast(t[0].integer), .name = t[1].string };
}

/// The conformance corpus's error, as the error bsvz returns for it; null for one not mapped.
fn expectedError(expected: std.json.ObjectMap) ?anyerror {
    if (expected.get("code")) |code| {
        if (std.mem.eql(u8, code.string, "ERR_INVALID_SIGNATURE")) return error.InvalidSignature;
    }
    if (expected.get("message")) |message| {
        const m = message.string;
        if (std.mem.eql(u8, m, "Signature is not valid")) return error.InvalidSignature;
        if (std.mem.eql(u8, m, "Protocol names must be 5 characters or more")) return error.ProtocolIdTooShort;
        if (std.mem.eql(u8, m, "Protocol names can only contain letters, numbers and spaces")) return error.InvalidProtocolCharacter;
    }
    return null;
}

test "BRC-100 getPublicKey conformance vectors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, @embedFile("fixtures/getpublickey.json"), .{});

    var keys: usize = 0;
    var errors: usize = 0;
    for (doc.object.get("vectors").?.array.items) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const result = wallet.getPublicKey(std.testing.allocator, .{
            .identity_key = if (args.get("identityKey")) |b| b.bool else false,
            .protocol = protocolOf(args.get("protocolID").?),
            .key_id = args.get("keyID").?.string,
            .counterparty = if (args.get("counterparty")) |c| try counterpartyOf(c.string) else null,
            .for_self = if (args.get("forSelf")) |b| b.bool else false,
        });
        if (expected.get("publicKey")) |want| {
            const got = try result;
            try std.testing.expectEqualSlices(u8, &try hexArray(33, want.string), &got.toCompressedSec1());
            keys += 1;
        } else {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 150), keys);
    try std.testing.expectEqual(@as(usize, 51), errors);
}

test "BRC-100 verifySignature conformance vectors" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const doc = try std.json.parseFromSliceLeaky(std.json.Value, a, @embedFile("fixtures/verifysignature.json"), .{});

    var valid: usize = 0;
    var errors: usize = 0;
    var unreadable: usize = 0;
    for (doc.object.get("vectors").?.array.items) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const hash: ?[32]u8 = if (args.get("hashToDirectlyVerify")) |h| blk: {
            const bytes = try bytesOf(a, h);
            if (bytes.len != 32) return error.TestBadFixture;
            break :blk bytes[0..32].*;
        } else null;
        const signature = try bytesOf(a, args.get("signature").?);
        const result = wallet.verifySignature(std.testing.allocator, .{
            .protocol = protocolOf(args.get("protocolID").?),
            .key_id = args.get("keyID").?.string,
            .counterparty = if (args.get("counterparty")) |c| try counterpartyOf(c.string) else null,
            .for_self = if (args.get("forSelf")) |b| b.bool else false,
            .data = if (args.get("data")) |d| try bytesOf(a, d) else null,
            .hash_to_directly_verify = hash,
            .signature = signature,
        });
        if (expected.get("valid")) |want| {
            try std.testing.expect(want.bool);
            try result;
            valid += 1;
            continue;
        }
        errors += 1;
        const want = expectedError(expected) orelse return error.TestUnknownExpectedError;
        if (want == error.InvalidSignature and signature.len == 0) {
            // The corpus labels an empty signature "Signature is not valid" (its reference was
            // @bsv/sdk 2.0.14). ts-sdk 4 refuses it before verifying, as an invalid parameter; bsvz's DER
            // reader refuses it. Both references' own runners assert only that an error is returned.
            try std.testing.expectError(error.InvalidEncoding, result);
            unreadable += 1;
        } else {
            try std.testing.expectError(want, result);
        }
    }
    try std.testing.expectEqual(@as(usize, 41), valid);
    try std.testing.expectEqual(@as(usize, 40), errors);
    try std.testing.expectEqual(@as(usize, 8), unreadable);
}

test "BRC-3 compliance vector: the anyone wallet verifies, counterparty another key" {
    const signature = [_]u8{
        48,  68,  2,  32,  43,  34,  58,  156, 219, 32,  50,  70,  29,  240, 155, 137, 88,
        60,  200, 95, 243, 198, 201, 21,  56,  82,  141, 112, 69,  196, 170, 73,  156, 6,
        44,  48,  2,  32,  118, 125, 254, 201, 44,  87,  177, 170, 93,  11,  193, 134, 18,
        70,  9,   31, 234, 27,  170, 177, 54,  96,  181, 140, 166, 196, 144, 14,  230, 118,
        106, 105,
    };
    const args: ProtoWallet.VerifySignatureArgs = .{
        .protocol = .{ .security_level = 2, .name = "BRC3 Test" },
        .key_id = "42",
        .counterparty = .{ .type_ = .other, .public_key = try publicKey("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1") },
        .data = "BRC-3 Compliance Validated!",
        .signature = &signature,
    };
    try ProtoWallet.anyone().verifySignature(std.testing.allocator, args);

    var other = args;
    other.data = "BRC-3 Compliance Validated?";
    try std.testing.expectError(error.InvalidSignature, ProtoWallet.anyone().verifySignature(std.testing.allocator, other));
}

const Fixture = struct {
    protocol: key_deriver.Protocol,
    key_id: []const u8,
    wallets: []const struct {
        wallet: []const u8,
        identity_key_hex: []const u8,
        public_keys: []const struct {
            counterparty: []const u8,
            for_self: bool,
            public_key_hex: []const u8,
        },
    },
    signatures: []const struct {
        case: []const u8,
        signer_root_hex: []const u8,
        signer_counterparty: []const u8,
        data_hex: []const u8,
        signature_hex: []const u8,
        verifier: []const u8,
        counterparty_hex: []const u8,
    },
};

test "go-sdk ProtoWallet vectors: identity key, forSelf, counterparty another key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f = try std.json.parseFromSliceLeaky(Fixture, a, @embedFile("fixtures/protowallet_vectors.json"), .{});
    try std.testing.expectEqual(@as(usize, 2), f.wallets.len);
    try std.testing.expectEqual(@as(usize, 2), f.signatures.len);

    for (f.wallets) |w| {
        const wallet = try walletOf(w.wallet);
        const identity = try wallet.getPublicKey(std.testing.allocator, .{ .identity_key = true });
        try std.testing.expectEqualSlices(u8, &try hexArray(33, w.identity_key_hex), &identity.toCompressedSec1());
        try std.testing.expectEqual(@as(usize, 6), w.public_keys.len);
        for (w.public_keys) |p| {
            const got = try wallet.getPublicKey(std.testing.allocator, .{
                .protocol = f.protocol,
                .key_id = f.key_id,
                .counterparty = try counterpartyOf(p.counterparty),
                .for_self = p.for_self,
            });
            try std.testing.expectEqualSlices(u8, &try hexArray(33, p.public_key_hex), &got.toCompressedSec1());
        }
    }

    for (f.signatures) |s| {
        const data = try hexBytes(a, s.data_hex);
        const args: ProtoWallet.VerifySignatureArgs = .{
            .protocol = f.protocol,
            .key_id = f.key_id,
            .counterparty = .{ .type_ = .other, .public_key = try publicKey(s.counterparty_hex) },
            .data = data,
            .signature = try hexBytes(a, s.signature_hex),
        };
        const verifier = try walletOf(s.verifier);
        try verifier.verifySignature(std.testing.allocator, args);

        // The signer's own wallet verifies its signature with forSelf true.
        const signer = try walletOf(s.signer_root_hex);
        var mine = args;
        mine.counterparty = try counterpartyOf(s.signer_counterparty);
        mine.for_self = true;
        try signer.verifySignature(std.testing.allocator, mine);

        // A third wallet, or the wrong key ID, does not verify it.
        var wrong = args;
        wrong.key_id = "5";
        try std.testing.expectError(error.InvalidSignature, verifier.verifySignature(std.testing.allocator, wrong));
        try std.testing.expectError(error.InvalidSignature, ProtoWallet.init(try ec.PrivateKey.fromBytes(@as([32]u8, @splat(7)))).verifySignature(std.testing.allocator, args));
    }
}

test "getPublicKey needs a protocol and a non-empty key ID unless it is asked for the identity key" {
    const wallet = ProtoWallet.anyone();
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "tests" };
    try std.testing.expectError(error.InvalidArguments, wallet.getPublicKey(std.testing.allocator, .{ .key_id = "4" }));
    try std.testing.expectError(error.InvalidArguments, wallet.getPublicKey(std.testing.allocator, .{ .protocol = protocol }));
    try std.testing.expectError(error.InvalidArguments, wallet.getPublicKey(std.testing.allocator, .{ .protocol = protocol, .key_id = "" }));
    try std.testing.expectError(error.InvalidSecurityLevel, wallet.getPublicKey(std.testing.allocator, .{ .protocol = .{ .security_level = 3, .name = "tests" }, .key_id = "4" }));
    try std.testing.expectError(error.ProtocolIdTooShort, wallet.getPublicKey(std.testing.allocator, .{ .protocol = .{ .security_level = 2, .name = "test" }, .key_id = "4" }));
    // The default counterparty is self.
    const self_key = try wallet.getPublicKey(std.testing.allocator, .{ .protocol = protocol, .key_id = "4", .counterparty = .{ .type_ = .self } });
    const default_key = try wallet.getPublicKey(std.testing.allocator, .{ .protocol = protocol, .key_id = "4" });
    try std.testing.expect(self_key.eql(default_key));
}

test "verifySignature takes exactly one of data and a 32-byte hash; empty data is data" {
    const a = std.testing.allocator;
    const root = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(9)));
    const wallet = ProtoWallet.init(root);
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "tests" };
    const counterparty: key_deriver.Counterparty = .{ .type_ = .anyone };

    // A signature over SHA-256 of empty data, by the key the wallet derives for itself.
    const key = try wallet.key_deriver.derivePrivateKey(a, protocol, "4", counterparty);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &digest, .{});
    const der = try key.signDigest(digest);
    const args: ProtoWallet.VerifySignatureArgs = .{
        .protocol = protocol,
        .key_id = "4",
        .counterparty = counterparty,
        .for_self = true,
        .data = "",
        .signature = der.asSlice(),
    };
    try wallet.verifySignature(a, args);

    var by_hash = args;
    by_hash.data = null;
    by_hash.hash_to_directly_verify = digest;
    try wallet.verifySignature(a, by_hash);

    var both = args;
    both.hash_to_directly_verify = digest;
    try std.testing.expectError(error.InvalidArguments, wallet.verifySignature(a, both));
    var neither = args;
    neither.data = null;
    try std.testing.expectError(error.InvalidArguments, wallet.verifySignature(a, neither));

    // A signature the DER reader refuses.
    var unreadable = args;
    unreadable.signature = &.{};
    try std.testing.expectError(error.InvalidEncoding, wallet.verifySignature(a, unreadable));
}
