//! ProtoWallet against the references' own vectors:
//! - `fixtures/<method>.json` for the nine methods: the BRC-100 conformance corpus shared by
//!   ts-stack (`conformance/vectors/wallet/brc100/`) and go-sdk
//!   (`internal/conformance/testdata/vectors/wallet/brc100/`), copied from go-sdk as it is.
//! - the BRC-2, BRC-3 and BRC-56 compliance vectors (ts-sdk `ProtoWallet.test.ts`, go-sdk
//!   `proto_wallet_brc_test.go`, `proto_wallet_brc56_hmac_test.go`).
//! - the references' key linkage tests (ts-sdk `ProtoWallet.test.ts`, go-sdk
//!   `proto_wallet_reveal_test.go`): the verifier decrypts, the proof verifies.
//! - `fixtures/protowallet_vectors.json`: what the corpus does not cover (the identity key; forSelf
//!   for counterparty self, anyone and another key; every method to another key), written by
//!   go-sdk (`tests/support/protowallet_vectors`); ts-sdk gives the same answers.
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const key_deriver = @import("../primitives/key_deriver.zig");
const schnorr = @import("../primitives/schnorr.zig");
const proto_wallet = @import("proto_wallet.zig");
const ProtoWallet = proto_wallet.ProtoWallet;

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
        if (std.mem.eql(u8, code.string, "ERR_INVALID_HMAC")) return error.InvalidHmac;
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
    const args: proto_wallet.VerifySignatureArgs = .{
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
    hmac: struct {
        signer_root_hex: []const u8,
        counterparty_hex: []const u8,
        data_hex: []const u8,
        hmac_hex: []const u8,
    },
    ciphertext: struct {
        sender_root_hex: []const u8,
        recipient_root_hex: []const u8,
        plaintext_hex: []const u8,
        ciphertext_hex: []const u8,
    },
    counterparty_linkage: LinkageCase,
    specific_linkage: LinkageCase,
};

const LinkageCase = struct {
    prover_root_hex: []const u8,
    counterparty_hex: []const u8,
    verifier_root_hex: []const u8,
    revelation_time: []const u8 = "",
    encrypted_linkage_hex: []const u8,
    encrypted_linkage_proof_hex: []const u8,
    linkage_hex: []const u8,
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
        const args: proto_wallet.VerifySignatureArgs = .{
            .protocol = f.protocol,
            .key_id = f.key_id,
            .counterparty = .{ .type_ = .other, .public_key = try publicKey(s.counterparty_hex) },
            .data = data,
            .signature = try hexBytes(a, s.signature_hex),
        };
        const verifier = try walletOf(s.verifier);
        try verifier.verifySignature(std.testing.allocator, args);

        // bsvz signs the same bytes (RFC 6979, low S).
        const signer = try walletOf(s.signer_root_hex);
        const ours = try signer.createSignature(std.testing.allocator, .{
            .protocol = f.protocol,
            .key_id = f.key_id,
            .counterparty = try counterpartyOf(s.signer_counterparty),
            .data = data,
        });
        try std.testing.expectEqualSlices(u8, args.signature, ours.asSlice());

        // The signer's own wallet verifies its signature with forSelf true.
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

test "createSignature and verifySignature take exactly one of data and a 32-byte hash; empty data is data" {
    const a = std.testing.allocator;
    const root = try ec.PrivateKey.fromBytes(@as([32]u8, @splat(9)));
    const wallet = ProtoWallet.init(root);
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "tests" };
    const counterparty: key_deriver.Counterparty = .{ .type_ = .anyone };

    // A signature over SHA-256 of empty data, by the key the wallet derives for itself.
    const der = try wallet.createSignature(a, .{ .protocol = protocol, .key_id = "4", .counterparty = counterparty, .data = "" });
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &digest, .{});
    try std.testing.expectEqualSlices(u8, der.asSlice(), (try wallet.createSignature(a, .{ .protocol = protocol, .key_id = "4", .counterparty = counterparty, .hash_to_directly_sign = digest })).asSlice());
    try std.testing.expectError(error.InvalidArguments, wallet.createSignature(a, .{ .protocol = protocol, .key_id = "4", .data = "", .hash_to_directly_sign = digest }));
    try std.testing.expectError(error.InvalidArguments, wallet.createSignature(a, .{ .protocol = protocol, .key_id = "4" }));
    const args: proto_wallet.VerifySignatureArgs = .{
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

/// A corpus `data` field: a UTF-8 string or a byte array.
fn dataOf(a: std.mem.Allocator, v: std.json.Value) ![]const u8 {
    return switch (v) {
        .string => |text| text,
        else => bytesOf(a, v),
    };
}

/// The derivation a corpus row names.
const Derivation = struct {
    protocol: key_deriver.Protocol,
    key_id: []const u8,
    counterparty: ?key_deriver.Counterparty,

    fn of(args: std.json.ObjectMap) !Derivation {
        return .{
            .protocol = protocolOf(args.get("protocolID").?),
            .key_id = args.get("keyID").?.string,
            .counterparty = if (args.get("counterparty")) |c| try counterpartyOf(c.string) else null,
        };
    }
};

const Corpus = struct {
    arena: std.heap.ArenaAllocator,
    vectors: []std.json.Value,

    fn load(comptime file: []const u8) !Corpus {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        errdefer arena.deinit();
        const doc = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), @embedFile("fixtures/" ++ file), .{});
        return .{ .arena = arena, .vectors = doc.object.get("vectors").?.array.items };
    }

    fn deinit(self: *Corpus) void {
        self.arena.deinit();
    }
};

test "BRC-100 createSignature conformance vectors: byte-equal signatures" {
    var corpus = try Corpus.load("createsignature.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();

    var signatures: usize = 0;
    var errors: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        const result = wallet.createSignature(std.testing.allocator, .{
            .protocol = d.protocol,
            .key_id = d.key_id,
            .counterparty = d.counterparty,
            .data = try dataOf(a, args.get("data").?),
        });
        if (expected.get("signature")) |want| {
            try std.testing.expectEqualSlices(u8, try bytesOf(a, want), (try result).asSlice());
            signatures += 1;
        } else {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 24), signatures);
    try std.testing.expectEqual(@as(usize, 12), errors);
}

test "BRC-100 encrypt conformance vectors" {
    var corpus = try Corpus.load("encrypt.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();
    const ta = std.testing.allocator;

    var ciphertexts: usize = 0;
    var errors: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        // The row's bytes are under "data"; encrypt takes them as the plaintext (as go-sdk's runner).
        const plaintext = try dataOf(a, args.get("data").?);
        const result = wallet.encrypt(ta, .{ .protocol = d.protocol, .key_id = d.key_id, .counterparty = d.counterparty, .plaintext = plaintext });
        const want = expected.get("ciphertext") orelse {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
            continue;
        };
        const ciphertext = try result;
        defer ta.free(ciphertext);
        const round = try wallet.decrypt(ta, .{ .protocol = d.protocol, .key_id = d.key_id, .counterparty = d.counterparty, .ciphertext = ciphertext });
        defer ta.free(round);
        try std.testing.expectEqualSlices(u8, plaintext, round);

        // The corpus's ciphertext was made without a plaintext (its generator passed `data`, which
        // encrypt does not take): it is 48 bytes, and @bsv/sdk 4.0.1 decrypts every one to empty.
        // The same wallet and arguments decrypt it here to the same.
        const theirs = try wallet.decrypt(ta, .{ .protocol = d.protocol, .key_id = d.key_id, .counterparty = d.counterparty, .ciphertext = try bytesOf(a, want) });
        defer ta.free(theirs);
        try std.testing.expectEqual(@as(usize, 0), theirs.len);
        ciphertexts += 1;
    }
    try std.testing.expectEqual(@as(usize, 24), ciphertexts);
    try std.testing.expectEqual(@as(usize, 12), errors);
}

test "BRC-100 decrypt conformance vectors: byte-equal plaintexts" {
    var corpus = try Corpus.load("decrypt.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();
    const ta = std.testing.allocator;

    var plaintexts: usize = 0;
    var errors: usize = 0;
    var tampered: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        const result = wallet.decrypt(ta, .{ .protocol = d.protocol, .key_id = d.key_id, .counterparty = d.counterparty, .ciphertext = try bytesOf(a, args.get("ciphertext").?) });
        if (expected.get("plaintext")) |want| {
            const got = try result;
            defer ta.free(got);
            try std.testing.expectEqualSlices(u8, try bytesOf(a, want), got);
            plaintexts += 1;
        } else if (expected.get("message") == null) {
            // "decrypt tampered ciphertext": the tag does not authenticate.
            try std.testing.expectError(error.AuthenticationFailed, result);
            tampered += 1;
        } else {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 32), plaintexts);
    try std.testing.expectEqual(@as(usize, 18), errors);
    try std.testing.expectEqual(@as(usize, 1), tampered);
}

test "BRC-100 createHmac conformance vectors: byte-equal HMACs" {
    var corpus = try Corpus.load("createhmac.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();

    var hmacs: usize = 0;
    var errors: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        const result = wallet.createHmac(std.testing.allocator, .{ .protocol = d.protocol, .key_id = d.key_id, .counterparty = d.counterparty, .data = try dataOf(a, args.get("data").?) });
        if (expected.get("hmac")) |want| {
            try std.testing.expectEqualSlices(u8, try bytesOf(a, want), &try result);
            hmacs += 1;
        } else {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 24), hmacs);
    try std.testing.expectEqual(@as(usize, 12), errors);
}

test "BRC-100 verifyHmac conformance vectors" {
    var corpus = try Corpus.load("verifyhmac.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();

    var valid: usize = 0;
    var invalid: usize = 0;
    var errors: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        const result = wallet.verifyHmac(std.testing.allocator, .{
            .protocol = d.protocol,
            .key_id = d.key_id,
            .counterparty = d.counterparty,
            .data = try dataOf(a, args.get("data").?),
            .hmac = try bytesOf(a, args.get("hmac").?),
        });
        if (expected.get("valid")) |want| {
            try std.testing.expect(want.bool);
            try result;
            valid += 1;
            continue;
        }
        const want = expectedError(expected) orelse return error.TestUnknownExpectedError;
        try std.testing.expectError(want, result);
        if (want == error.InvalidHmac) invalid += 1 else errors += 1;
    }
    try std.testing.expectEqual(@as(usize, 29), valid);
    try std.testing.expectEqual(@as(usize, 29), invalid);
    try std.testing.expectEqual(@as(usize, 12), errors);
}

test "BRC-100 revealCounterpartyKeyLinkage conformance vectors: none can be asked" {
    // Every row is an error, and none names a counterparty key or a verifier: the counterparty is
    // "self" or "anyone" (BRC-100 takes a public key here) and there is no verifier. As in
    // go-sdk's runner, the arguments cannot be formed. The method itself is tested below.
    var corpus = try Corpus.load("revealcounterpartykeylinkage.json");
    defer corpus.deinit();

    var rows: usize = 0;
    for (corpus.vectors) |v| {
        const args = v.object.get("input").?.object.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        try std.testing.expect(expected.get("error").?.bool);
        try std.testing.expect(args.get("verifier") == null);
        if (ec.PublicKey.fromHex(args.get("counterparty").?.string)) |_| return error.TestCounterpartyIsAKey else |_| {}
        rows += 1;
    }
    try std.testing.expectEqual(@as(usize, 36), rows);
}

test "BRC-100 revealSpecificKeyLinkage conformance vectors: the corpus linkage is ours" {
    var corpus = try Corpus.load("revealspecifickeylinkage.json");
    defer corpus.deinit();
    const a = corpus.arena.allocator();
    const ta = std.testing.allocator;
    const anyone = ProtoWallet.anyone();
    const one_g = try anyone.getPublicKey(ta, .{ .identity_key = true });

    var linkages: usize = 0;
    var to_self: usize = 0;
    var errors: usize = 0;
    for (corpus.vectors) |v| {
        const input = v.object.get("input").?.object;
        const args = input.get("args").?.object;
        const expected = v.object.get("expected").?.object;
        const wallet = try walletOf(input.get("root_key").?.string);
        const d = try Derivation.of(args);
        const verifier = try publicKey(args.get("verifier").?.string);
        const result = wallet.revealSpecificKeyLinkage(ta, .{ .counterparty = d.counterparty.?, .verifier = verifier, .protocol = d.protocol, .key_id = d.key_id });
        if (expected.get("prover") == null) {
            try std.testing.expectError(expectedError(expected) orelse return error.TestUnknownExpectedError, result);
            errors += 1;
            continue;
        }
        const r = try result;
        defer r.deinit(ta);
        try std.testing.expectEqualSlices(u8, &try hexArray(33, expected.get("prover").?.string), &r.prover.toCompressedSec1());
        try std.testing.expectEqualSlices(u8, &try hexArray(33, expected.get("verifier").?.string), &r.verifier.toCompressedSec1());
        try std.testing.expectEqualSlices(u8, &try hexArray(33, expected.get("counterparty").?.string), &r.counterparty.toCompressedSec1());
        const want_protocol = protocolOf(expected.get("protocolID").?);
        try std.testing.expectEqual(want_protocol.security_level, r.protocol.security_level);
        try std.testing.expectEqualStrings(want_protocol.name, r.protocol.name);
        try std.testing.expectEqualStrings(expected.get("keyID").?.string, r.key_id);
        try std.testing.expectEqual(@as(i64, r.proof_type), expected.get("proofType").?.integer);

        // Every verifier is 1·G, so the anyone wallet decrypts our linkage. The corpus's own
        // ciphertext decrypts the same way only for root 1 (where self, anyone and the verifier
        // are all 1·G). For root 2 it was encrypted to the prover itself (counterparty self), not
        // to the verifier: the anyone wallet cannot decrypt it (nor can @bsv/sdk 4.0.1's), the
        // prover's wallet can. Either way its plaintext is the linkage, and ours equals it.
        try std.testing.expect(verifier.eql(one_g));
        const revelation_protocol: key_deriver.Protocol = .{ .security_level = 2, .name = try std.fmt.allocPrint(a, "specific linkage revelation {d} {s}", .{ d.protocol.security_level, d.protocol.name }) };
        const to_verifier: proto_wallet.DecryptArgs = .{
            .protocol = revelation_protocol,
            .key_id = d.key_id,
            .counterparty = .{ .type_ = .other, .public_key = r.prover },
            .ciphertext = undefined,
        };
        var ours_args = to_verifier;
        ours_args.ciphertext = r.encrypted_linkage;
        const ours = try anyone.decrypt(a, ours_args);
        try std.testing.expectEqual(@as(usize, 32), ours.len);

        const theirs_ciphertext = try bytesOf(a, expected.get("encryptedLinkage").?);
        const theirs_proof_ciphertext = try bytesOf(a, expected.get("encryptedLinkageProof").?);
        var theirs_args = to_verifier;
        theirs_args.ciphertext = theirs_ciphertext;
        var theirs_wallet = anyone;
        if (!r.prover.eql(one_g)) {
            try std.testing.expectError(error.AuthenticationFailed, anyone.decrypt(a, theirs_args));
            theirs_args.counterparty = .{ .type_ = .self };
            theirs_wallet = wallet;
            to_self += 1;
        }
        try std.testing.expectEqualSlices(u8, try theirs_wallet.decrypt(a, theirs_args), ours);

        theirs_args.ciphertext = theirs_proof_ciphertext;
        ours_args.ciphertext = r.encrypted_linkage_proof;
        try std.testing.expectEqualSlices(u8, &.{0}, try theirs_wallet.decrypt(a, theirs_args));
        try std.testing.expectEqualSlices(u8, &.{0}, try anyone.decrypt(a, ours_args));
        linkages += 1;
    }
    try std.testing.expectEqual(@as(usize, 24), linkages);
    try std.testing.expectEqual(@as(usize, 12), to_self);
    try std.testing.expectEqual(@as(usize, 12), errors);
}

const brc2_counterparty_hex = "0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1";

test "BRC-2 encryption and HMAC compliance vectors" {
    // go-sdk wallet/proto_wallet_brc_test.go; ts-sdk ProtoWallet.test.ts.
    const ta = std.testing.allocator;
    const wallet = ProtoWallet.init(try ec.PrivateKey.fromHex("6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8"));
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "BRC2 Test" };
    const counterparty: key_deriver.Counterparty = .{ .type_ = .other, .public_key = try publicKey(brc2_counterparty_hex) };

    const ciphertext = [_]u8{ 252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43, 61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9, 188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213, 159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134, 65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35, 154, 112, 178, 55, 72, 124 };
    const plaintext = try wallet.decrypt(ta, .{ .protocol = protocol, .key_id = "42", .counterparty = counterparty, .ciphertext = &ciphertext });
    defer ta.free(plaintext);
    try std.testing.expectEqualStrings("BRC-2 Encryption Compliance Validated!", plaintext);

    const hmac = try wallet.createHmac(ta, .{ .protocol = protocol, .key_id = "42", .counterparty = counterparty, .data = "BRC-2 HMAC Compliance Validated!" });
    const want = [_]u8{ 81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209, 133, 82, 76, 254, 103, 46, 182, 86, 59, 219, 61, 126, 30, 176, 232, 233, 100, 234, 14 };
    try std.testing.expectEqualSlices(u8, &want, &hmac);
}

test "BRC-56 HMAC key vectors: createHmac, verifyHmac, and a zero-padded key's tag refused" {
    // go-sdk wallet/proto_wallet_brc56_hmac_test.go (BRCs wallet/0056.md at d4ce811).
    const ta = std.testing.allocator;
    const wallet = ProtoWallet.init(try ec.PrivateKey.fromHex("f0efba88c117ca2614554bb676d743f413822a31e3c8d70cfcc5fff119d20a07"));
    const other: key_deriver.Counterparty = .{ .type_ = .other, .public_key = try publicKey("03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7") };
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "hmac key vectors" };
    const data = try hexArray(16, "4252432d353620484d41432074657374");
    const rows = [_]struct { counterparty: key_deriver.Counterparty, key_id: []const u8, hmac: []const u8, padded_key_tag: ?[]const u8 = null }{
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k0", .hmac = "99455edf49ea2156f6109466fb344c3027d4c14485581a50bf5ff0850328a269" },
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k95", .hmac = "3a968ebaa25eaa4b1cfad138f96105bb1eb738defc066d01e37b32595900d48b", .padded_key_tag = "054a0fc6a3b0e21b31dc627fb1d645f2eea4127dff71eac95b1f71b7cb13c787" },
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k91538", .hmac = "5a8b84fb2a7d9ce7b12feb8319f14dc6169e0be005a1a8e58d9b9b2d1ac29d47", .padded_key_tag = "ff43127cb1ddfbd19776d01ce34b8c3e83916b51fa55ac045a355b731e6999f5" },
        .{ .counterparty = other, .key_id = "k0", .hmac = "986af579272261acf3e890bb1650124b0dfbc0b1edacda202f8ed0c3b876c072" },
        .{ .counterparty = other, .key_id = "k497", .hmac = "3a5ea2bf5bcc9bc1461041737384bf258b0a3e5a475fb281a19c2972cdb1cff6", .padded_key_tag = "aa39467c48a116ffb00fd7b56ff158bd9af37d1298df2f031c0125458c30f574" },
        .{ .counterparty = other, .key_id = "k29510", .hmac = "ecca769bb17b1775ce8ae4326fe721ba0f7ba272300741bf4a5b068cf0cebd60", .padded_key_tag = "2677674035f1aaac3219b3405cf8569ec07922a3ceffbd4f7c8a7948b2d3c553" },
    };
    for (rows) |row| {
        const want = try hexArray(32, row.hmac);
        const created = try wallet.createHmac(ta, .{ .protocol = protocol, .key_id = row.key_id, .counterparty = row.counterparty, .data = &data });
        try std.testing.expectEqualSlices(u8, &want, &created);
        const args: proto_wallet.VerifyHmacArgs = .{ .protocol = protocol, .key_id = row.key_id, .counterparty = row.counterparty, .data = &data, .hmac = &want };
        try wallet.verifyHmac(ta, args);

        if (row.padded_key_tag) |tag_hex| {
            var padded = args;
            padded.hmac = &try hexArray(32, tag_hex);
            try std.testing.expectError(error.InvalidHmac, wallet.verifyHmac(ta, padded));
        }
        var tampered_tag = want;
        tampered_tag[31] ^= 1;
        var tampered = args;
        tampered.hmac = &tampered_tag;
        try std.testing.expectError(error.InvalidHmac, wallet.verifyHmac(ta, tampered));
        var short = args;
        short.hmac = want[0..31];
        try std.testing.expectError(error.InvalidHmac, wallet.verifyHmac(ta, short));
    }
}

test "createSignature defaults to anyone and the other methods to self (ts-sdk ProtoWallet.test.ts)" {
    const ta = std.testing.allocator;
    const wallet = ProtoWallet.init(try ec.PrivateKey.fromBytes(@as([32]u8, @splat(9))));
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "tests" };
    const data = "sample data";

    const hmac = try wallet.createHmac(ta, .{ .protocol = protocol, .key_id = "4", .data = data });
    try wallet.verifyHmac(ta, .{ .protocol = protocol, .key_id = "4", .data = data, .hmac = &hmac });
    try wallet.verifyHmac(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = .{ .type_ = .self }, .data = data, .hmac = &hmac });

    const ciphertext = try wallet.encrypt(ta, .{ .protocol = protocol, .key_id = "4", .plaintext = data });
    defer ta.free(ciphertext);
    const plaintext = try wallet.decrypt(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = .{ .type_ = .self }, .ciphertext = ciphertext });
    defer ta.free(plaintext);
    try std.testing.expectEqualStrings(data, plaintext);

    const by_default = try wallet.createSignature(ta, .{ .protocol = protocol, .key_id = "4", .data = data });
    const to_anyone = try wallet.createSignature(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = .{ .type_ = .anyone }, .data = data });
    try std.testing.expectEqualSlices(u8, to_anyone.asSlice(), by_default.asSlice());
    // The anyone wallet verifies it with the signer as counterparty.
    const signer = try wallet.getPublicKey(ta, .{ .identity_key = true });
    try ProtoWallet.anyone().verifySignature(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = .{ .type_ = .other, .public_key = signer }, .data = data, .signature = by_default.asSlice() });
}

test "a counterparty .other without a key is refused before any key operation" {
    const ta = std.testing.allocator;
    const wallet = ProtoWallet.anyone();
    const protocol: key_deriver.Protocol = .{ .security_level = 2, .name = "tests" };
    const nobody: key_deriver.Counterparty = .{ .type_ = .other };
    try std.testing.expectError(error.InvalidArguments, wallet.getPublicKey(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = nobody }));
    try std.testing.expectError(error.InvalidArguments, wallet.createSignature(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = nobody, .data = "x" }));
    try std.testing.expectError(error.InvalidArguments, wallet.encrypt(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = nobody, .plaintext = "x" }));
    try std.testing.expectError(error.InvalidArguments, wallet.createHmac(ta, .{ .protocol = protocol, .key_id = "4", .counterparty = nobody, .data = "x" }));
    try std.testing.expectError(error.InvalidArguments, wallet.revealSpecificKeyLinkage(ta, .{ .counterparty = nobody, .verifier = try wallet.getPublicKey(ta, .{ .identity_key = true }), .protocol = protocol, .key_id = "4" }));
}

fn keyOf(last: u8) !ec.PrivateKey {
    var bytes: [32]u8 = @splat(0);
    bytes[31] = last;
    return ec.PrivateKey.fromBytes(bytes);
}

/// R ‖ S' ‖ z, as both references write the counterparty linkage proof.
fn proofOf(bytes: []const u8) !schnorr.Proof {
    if (bytes.len != 98) return error.TestBadProof;
    return .{
        .r = try ec.PublicKey.fromSec1(bytes[0..33]),
        .s_prime = try ec.PublicKey.fromSec1(bytes[33..66]),
        .z = bytes[66..98].*,
    };
}

test "revealCounterpartyKeyLinkage: the verifier decrypts root·counterparty and its proof verifies" {
    // ts-sdk ProtoWallet.test.ts "Validates the revealCounterpartyKeyLinkage function"; go-sdk
    // proto_wallet_reveal_test.go.
    const ta = std.testing.allocator;
    const prover_key = try keyOf(42);
    const counterparty_key = try keyOf(69);
    const verifier_key = try keyOf(7);
    const prover = ProtoWallet.init(prover_key);
    const counterparty = try counterparty_key.publicKey();
    const verifier = try verifier_key.publicKey();

    const r = try prover.revealCounterpartyKeyLinkage(ta, .{ .counterparty = counterparty, .verifier = verifier });
    defer r.deinit(ta);
    try std.testing.expect(r.prover.eql(try prover_key.publicKey()));
    try std.testing.expect(r.counterparty.eql(counterparty));
    try std.testing.expect(r.verifier.eql(verifier));
    // ts-sdk's form: YYYY-MM-DDTHH:MM:SS.mmmZ.
    try std.testing.expectEqual(@as(usize, 24), r.revelation_time.len);
    try std.testing.expect(r.revelation_time[10] == 'T' and r.revelation_time[19] == '.' and r.revelation_time[23] == 'Z');

    const by_verifier = ProtoWallet.init(verifier_key);
    var args: proto_wallet.DecryptArgs = .{
        .protocol = .{ .security_level = 2, .name = "counterparty linkage revelation" },
        .key_id = r.revelation_time,
        .counterparty = .{ .type_ = .other, .public_key = r.prover },
        .ciphertext = r.encrypted_linkage,
    };
    const linkage = try by_verifier.decrypt(ta, args);
    defer ta.free(linkage);
    try std.testing.expectEqualSlices(u8, &(try prover_key.deriveSharedSecret(counterparty)).toCompressedSec1(), linkage);
    try std.testing.expectEqualSlices(u8, &(try counterparty_key.deriveSharedSecret(r.prover)).toCompressedSec1(), linkage);

    args.ciphertext = r.encrypted_linkage_proof;
    const proof = try by_verifier.decrypt(ta, args);
    defer ta.free(proof);
    try std.testing.expect(try schnorr.Schnorr.verifyProof(r.prover, counterparty, try ec.PublicKey.fromSec1(linkage), try proofOf(proof)));

    // Refused when the counterparty is the prover itself.
    try std.testing.expectError(error.CounterpartyIsSelf, prover.revealCounterpartyKeyLinkage(ta, .{ .counterparty = r.prover, .verifier = verifier }));
}

test "revealSpecificKeyLinkage: the verifier decrypts HMAC(root·counterparty, invoice); symbolic counterparties are reported as keys" {
    // ts-sdk ProtoWallet.test.ts "Validates the revealSpecificKeyLinkage function" and "returns
    // canonical public keys for symbolic specific-linkage counterparties"; go-sdk
    // proto_wallet_reveal_test.go.
    const ta = std.testing.allocator;
    const prover_key = try keyOf(42);
    const counterparty_key = try keyOf(69);
    const verifier_key = try keyOf(7);
    const prover = ProtoWallet.init(prover_key);
    const verifier = try verifier_key.publicKey();
    const protocol: key_deriver.Protocol = .{ .security_level = 0, .name = "tests" };
    const counterparty: key_deriver.Counterparty = .{ .type_ = .other, .public_key = try counterparty_key.publicKey() };

    const r = try prover.revealSpecificKeyLinkage(ta, .{ .counterparty = counterparty, .verifier = verifier, .protocol = protocol, .key_id = "test key id" });
    defer r.deinit(ta);
    try std.testing.expect(r.counterparty.eql(counterparty.public_key.?));
    try std.testing.expectEqual(@as(u8, 0), r.proof_type);

    const by_verifier = ProtoWallet.init(verifier_key);
    var args: proto_wallet.DecryptArgs = .{
        .protocol = .{ .security_level = 2, .name = "specific linkage revelation 0 tests" },
        .key_id = "test key id",
        .counterparty = .{ .type_ = .other, .public_key = r.prover },
        .ciphertext = r.encrypted_linkage,
    };
    const linkage = try by_verifier.decrypt(ta, args);
    defer ta.free(linkage);
    const crypto_hash = @import("../crypto/hash.zig");
    const shared = (try prover_key.deriveSharedSecret(counterparty.public_key.?)).toCompressedSec1();
    try std.testing.expectEqualSlices(u8, &crypto_hash.hmacSha256("0-tests-test key id", &shared), linkage);
    // The counterparty's own key deriver reveals the same.
    const theirs = try key_deriver.KeyDeriver.init(counterparty_key).revealSpecificSecret(ta, .{ .type_ = .other, .public_key = r.prover }, protocol, "test key id");
    try std.testing.expectEqualSlices(u8, &theirs, linkage);

    args.ciphertext = r.encrypted_linkage_proof;
    const proof = try by_verifier.decrypt(ta, args);
    defer ta.free(proof);
    try std.testing.expectEqualSlices(u8, &.{0}, proof);

    const for_self = try prover.revealSpecificKeyLinkage(ta, .{ .counterparty = .{ .type_ = .self }, .verifier = verifier, .protocol = protocol, .key_id = "test key id" });
    defer for_self.deinit(ta);
    try std.testing.expect(for_self.counterparty.eql(r.prover));
    const for_anyone = try prover.revealSpecificKeyLinkage(ta, .{ .counterparty = .{ .type_ = .anyone }, .verifier = verifier, .protocol = protocol, .key_id = "test key id" });
    defer for_anyone.deinit(ta);
    try std.testing.expect(for_anyone.counterparty.eql(try (try keyOf(1)).publicKey()));
}

test "go-sdk ProtoWallet vectors: HMAC, encryption and both key linkages to another key" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ta = std.testing.allocator;
    const f = try std.json.parseFromSliceLeaky(Fixture, a, @embedFile("fixtures/protowallet_vectors.json"), .{});

    // createHmac: byte-equal.
    const h = f.hmac;
    const hmac_args: proto_wallet.CreateHmacArgs = .{ .protocol = f.protocol, .key_id = f.key_id, .counterparty = try counterpartyOf(h.counterparty_hex), .data = try hexBytes(a, h.data_hex) };
    try std.testing.expectEqualSlices(u8, &try hexArray(32, h.hmac_hex), &try (try walletOf(h.signer_root_hex)).createHmac(ta, hmac_args));

    // go-sdk's ciphertext decrypts here, and ours decrypts there.
    const c = f.ciphertext;
    const sender = try walletOf(c.sender_root_hex);
    const recipient = try walletOf(c.recipient_root_hex);
    const plaintext = try hexBytes(a, c.plaintext_hex);
    const from_sender: proto_wallet.DecryptArgs = .{ .protocol = f.protocol, .key_id = f.key_id, .counterparty = .{ .type_ = .other, .public_key = try sender.getPublicKey(ta, .{ .identity_key = true }) }, .ciphertext = try hexBytes(a, c.ciphertext_hex) };
    try std.testing.expectEqualSlices(u8, plaintext, try recipient.decrypt(a, from_sender));
    var ours = from_sender;
    ours.ciphertext = try sender.encrypt(a, .{ .protocol = f.protocol, .key_id = f.key_id, .counterparty = .{ .type_ = .other, .public_key = try recipient.getPublicKey(ta, .{ .identity_key = true }) }, .plaintext = plaintext });
    try std.testing.expectEqualSlices(u8, plaintext, try recipient.decrypt(a, ours));

    // Counterparty linkage: go-sdk's decrypts to root·counterparty and its proof verifies with
    // bsvz's Schnorr; ours decrypts to the same.
    const cl = f.counterparty_linkage;
    const cl_prover = try walletOf(cl.prover_root_hex);
    const cl_verifier = try walletOf(cl.verifier_root_hex);
    const cl_counterparty = try publicKey(cl.counterparty_hex);
    const prover_key = try cl_prover.getPublicKey(ta, .{ .identity_key = true });
    const linkage = try hexArray(33, cl.linkage_hex);
    var revelation: proto_wallet.DecryptArgs = .{
        .protocol = .{ .security_level = 2, .name = "counterparty linkage revelation" },
        .key_id = cl.revelation_time,
        .counterparty = .{ .type_ = .other, .public_key = prover_key },
        .ciphertext = try hexBytes(a, cl.encrypted_linkage_hex),
    };
    try std.testing.expectEqualSlices(u8, &linkage, try cl_verifier.decrypt(a, revelation));
    revelation.ciphertext = try hexBytes(a, cl.encrypted_linkage_proof_hex);
    try std.testing.expect(try schnorr.Schnorr.verifyProof(prover_key, cl_counterparty, try ec.PublicKey.fromSec1(&linkage), try proofOf(try cl_verifier.decrypt(a, revelation))));

    const mine = try cl_prover.revealCounterpartyKeyLinkage(ta, .{ .counterparty = cl_counterparty, .verifier = try cl_verifier.getPublicKey(ta, .{ .identity_key = true }) });
    defer mine.deinit(ta);
    revelation.key_id = mine.revelation_time;
    revelation.ciphertext = mine.encrypted_linkage;
    try std.testing.expectEqualSlices(u8, &linkage, try cl_verifier.decrypt(a, revelation));

    // Specific linkage: go-sdk's and ours decrypt to the same HMAC.
    const sl = f.specific_linkage;
    const sl_prover = try walletOf(sl.prover_root_hex);
    const sl_verifier = try walletOf(sl.verifier_root_hex);
    const specific = try hexArray(32, sl.linkage_hex);
    var specific_revelation: proto_wallet.DecryptArgs = .{
        .protocol = .{ .security_level = 2, .name = try std.fmt.allocPrint(a, "specific linkage revelation {d} {s}", .{ f.protocol.security_level, f.protocol.name }) },
        .key_id = f.key_id,
        .counterparty = .{ .type_ = .other, .public_key = try sl_prover.getPublicKey(ta, .{ .identity_key = true }) },
        .ciphertext = try hexBytes(a, sl.encrypted_linkage_hex),
    };
    try std.testing.expectEqualSlices(u8, &specific, try sl_verifier.decrypt(a, specific_revelation));
    specific_revelation.ciphertext = try hexBytes(a, sl.encrypted_linkage_proof_hex);
    try std.testing.expectEqualSlices(u8, &.{0}, try sl_verifier.decrypt(a, specific_revelation));

    const mine_specific = try sl_prover.revealSpecificKeyLinkage(ta, .{ .counterparty = try counterpartyOf(sl.counterparty_hex), .verifier = try sl_verifier.getPublicKey(ta, .{ .identity_key = true }), .protocol = f.protocol, .key_id = f.key_id });
    defer mine_specific.deinit(ta);
    specific_revelation.ciphertext = mine_specific.encrypted_linkage;
    try std.testing.expectEqualSlices(u8, &specific, try sl_verifier.decrypt(a, specific_revelation));
}
