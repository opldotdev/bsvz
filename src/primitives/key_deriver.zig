//! KeyDeriver — BRC-42/43 protocol key derivation.
//! Matches Go `wallet.KeyDeriver` from go-sdk. Uses `ec.PrivateKey.deriveChild` (BRC-42)
//! and `brc43.formatInvoice` to produce protocol-scoped derived keys.
//! https://bsv.brc.dev/key-derivation/0042, https://bsv.brc.dev/key-derivation/0043

const std = @import("std");
const ec = @import("ec.zig");
const brc43 = @import("brc43.zig");
const hex = @import("hex.zig");
const SymmetricKey = @import("symmetric.zig").SymmetricKey;

/// Counterparty type for key derivation, matching Go `wallet.CounterpartyType`.
pub const CounterpartyType = enum {
    self,
    other,
    anyone,
};

/// Counterparty specification for derivation calls.
pub const Counterparty = struct {
    type_: CounterpartyType = .self,
    /// Required when `type_ == .other`. Compressed SEC1 public key.
    public_key: ?ec.PublicKey = null,
};

/// Protocol specification matching Go `wallet.Protocol`.
pub const Protocol = struct {
    security_level: u8,
    name: []const u8,
};

/// The "anyone" private key: a 32-byte key with value 1 (matches Go `AnyoneKey()`).
fn anyonePrivateKey() ec.PrivateKey {
    var bytes = @as([32]u8, @splat(0));
    bytes[31] = 1;
    return ec.PrivateKey.fromBytes(bytes) catch unreachable;
}

/// The "anyone" public key: public key of the anyone private key.
fn anyonePublicKey() ec.PublicKey {
    return anyonePrivateKey().publicKey() catch unreachable;
}

/// KeyDeriver wraps a root private key and provides BRC-42/43 key derivation.
/// Matches Go `wallet.KeyDeriver`.
pub const KeyDeriver = struct {
    root_key: ec.PrivateKey,

    /// Create a new KeyDeriver. If `private_key` is null, uses the "anyone" key.
    pub fn init(private_key: ?ec.PrivateKey) KeyDeriver {
        return .{
            .root_key = private_key orelse anyonePrivateKey(),
        };
    }

    /// Returns the root public key (identity key).
    pub fn identityKey(self: *const KeyDeriver) !ec.PublicKey {
        return self.root_key.publicKey();
    }

    /// Returns identity key as 66-char hex string.
    pub fn identityKeyHex(self: *const KeyDeriver, out: *[66]u8) ![]const u8 {
        const pub_key = try self.identityKey();
        const compressed = pub_key.toCompressedSec1();
        return hex.encodeLower(&compressed, out);
    }

    /// Normalize the counterparty to a concrete PublicKey.
    fn normalizeCounterparty(self: *const KeyDeriver, counterparty: Counterparty) !ec.PublicKey {
        return switch (counterparty.type_) {
            .self => try self.root_key.publicKey(),
            .other => counterparty.public_key orelse return error.InvalidEncoding,
            .anyone => anyonePublicKey(),
        };
    }

    /// Derive a public key using BRC-42/43. Matches Go `KeyDeriver.DerivePublicKey`.
    ///
    /// When `for_self` is true, derives private key first then extracts public key
    /// (used when you own the root key and need the derived public key for yourself).
    /// When `for_self` is false, derives the counterparty's child public key
    /// (used to derive what the counterparty's derived pubkey would be).
    pub fn derivePublicKey(
        self: *const KeyDeriver,
        allocator: std.mem.Allocator,
        protocol: Protocol,
        key_id: []const u8,
        counterparty: Counterparty,
        for_self: bool,
    ) !ec.PublicKey {
        const counterparty_key = try self.normalizeCounterparty(counterparty);
        const invoice = try brc43.formatInvoice(allocator, protocol.security_level, protocol.name, key_id);
        defer allocator.free(invoice);

        if (for_self) {
            const derived_priv = try self.root_key.deriveChild(counterparty_key, invoice);
            return derived_priv.publicKey();
        }

        return counterparty_key.deriveChild(self.root_key, invoice);
    }

    /// Derive a private key using BRC-42/43. Matches Go `KeyDeriver.DerivePrivateKey`.
    pub fn derivePrivateKey(
        self: *const KeyDeriver,
        allocator: std.mem.Allocator,
        protocol: Protocol,
        key_id: []const u8,
        counterparty: Counterparty,
    ) !ec.PrivateKey {
        const counterparty_key = try self.normalizeCounterparty(counterparty);
        const invoice = try brc43.formatInvoice(allocator, protocol.security_level, protocol.name, key_id);
        defer allocator.free(invoice);

        return self.root_key.deriveChild(counterparty_key, invoice);
    }

    /// Reveal the specific key association (HMAC of shared secret + invoice).
    /// Matches Go `KeyDeriver.RevealSpecificSecret`.
    pub fn revealSpecificSecret(
        self: *const KeyDeriver,
        allocator: std.mem.Allocator,
        counterparty: Counterparty,
        protocol: Protocol,
        key_id: []const u8,
    ) ![32]u8 {
        const counterparty_key = try self.normalizeCounterparty(counterparty);
        const shared = try self.root_key.deriveSharedSecret(counterparty_key);
        const comp = shared.toCompressedSec1();

        const invoice = try brc43.formatInvoice(allocator, protocol.security_level, protocol.name, key_id);
        defer allocator.free(invoice);

        const crypto_hash = @import("../crypto/hash.zig");
        return crypto_hash.hmacSha256(invoice, &comp);
    }

    /// The symmetric key for (protocol, key_id, counterparty): the x coordinate of the derived
    /// private key times the derived public key (forSelf false), which both parties compute alike.
    /// `anyone` is 1·G, as in both references (ts-sdk `KeyDeriver.deriveSymmetricKey`, go-sdk
    /// `KeyDeriver.DeriveSymmetricKey`). The key holds x as 32 bytes; HMAC keys use x with its
    /// leading zero bytes dropped (BRC-56), which is the HMAC's own business.
    pub fn deriveSymmetricKey(
        self: *const KeyDeriver,
        allocator: std.mem.Allocator,
        protocol: Protocol,
        key_id: []const u8,
        counterparty: Counterparty,
    ) !SymmetricKey {
        const derived_public = try self.derivePublicKey(allocator, protocol, key_id, counterparty, false);
        const derived_private = try self.derivePrivateKey(allocator, protocol, key_id, counterparty);
        const shared = try derived_private.deriveSharedSecret(derived_public);
        const compressed = shared.toCompressedSec1();
        return SymmetricKey.newFromBytes(compressed[1..]);
    }

    /// The linkage between this root and the counterparty: root·C. Refused for `self`, and for any
    /// counterparty key that derives as self does (the "test" derivation check of both references:
    /// ts-sdk `KeyDeriver.revealCounterpartySecret`, go-sdk `KeyDeriver.RevealCounterpartySecret`).
    pub fn revealCounterpartySecret(self: *const KeyDeriver, counterparty: Counterparty) !ec.PublicKey {
        if (counterparty.type_ == .self) return error.CounterpartyIsSelf;
        const counterparty_key = try self.normalizeCounterparty(counterparty);

        const self_key = try self.root_key.publicKey();
        const derived_by_self = try self.root_key.deriveChild(self_key, "test");
        const derived_by_counterparty = try self.root_key.deriveChild(counterparty_key, "test");
        if (std.mem.eql(u8, &derived_by_self.toBytes(), &derived_by_counterparty.toBytes())) {
            return error.CounterpartyIsSelf;
        }

        return self.root_key.deriveSharedSecret(counterparty_key);
    }
};

// ── Tests ──────────────────────────────────────────────────────────────

/// A 32-byte scalar that is zero except for its last byte.
fn testKeyBytes(last: u8) [32]u8 {
    var bytes: [32]u8 = @splat(0);
    bytes[31] = last;
    return bytes;
}

test "KeyDeriver identity key matches root public key" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const identity = try kd.identityKey();
    const root_pub = try root_key.publicKey();
    try std.testing.expect(identity.eql(root_pub));
}

test "KeyDeriver identity key hex" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    var buf: [66]u8 = undefined;
    const hex_str = try kd.identityKeyHex(&buf);
    try std.testing.expectEqual(@as(usize, 66), hex_str.len);
    try std.testing.expect(hex_str[0] == '0' and (hex_str[1] == '2' or hex_str[1] == '3'));
}

test "KeyDeriver nil uses anyone key" {
    const kd = KeyDeriver.init(null);
    const anyone_pub = anyonePublicKey();
    const identity = try kd.identityKey();
    try std.testing.expect(identity.eql(anyone_pub));
}

test "KeyDeriver normalizeCounterparty self" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const root_pub = try root_key.publicKey();
    const normalized = try kd.normalizeCounterparty(.{ .type_ = .self });
    try std.testing.expect(normalized.eql(root_pub));
}

test "KeyDeriver normalizeCounterparty anyone" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const anyone_pub = anyonePublicKey();
    const normalized = try kd.normalizeCounterparty(.{ .type_ = .anyone });
    try std.testing.expect(normalized.eql(anyone_pub));
}

test "KeyDeriver normalizeCounterparty other" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const normalized = try kd.normalizeCounterparty(.{ .type_ = .other, .public_key = cp_pub });
    try std.testing.expect(normalized.eql(cp_pub));
}

test "KeyDeriver normalizeCounterparty other without key fails" {
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    try std.testing.expectError(error.InvalidEncoding, kd.normalizeCounterparty(.{ .type_ = .other }));
}

test "KeyDeriver derivePublicKey for self" {
    const a = std.testing.allocator;
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const derived = try kd.derivePublicKey(a, protocol, "12345", .{ .type_ = .other, .public_key = cp_pub }, true);

    // Verify this is a valid compressed public key
    const comp = derived.toCompressedSec1();
    try std.testing.expect(comp[0] == 0x02 or comp[0] == 0x03);
}

test "KeyDeriver derivePublicKey for counterparty" {
    const a = std.testing.allocator;
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const derived = try kd.derivePublicKey(a, protocol, "12345", .{ .type_ = .other, .public_key = cp_pub }, false);

    const comp = derived.toCompressedSec1();
    try std.testing.expect(comp[0] == 0x02 or comp[0] == 0x03);
}

test "KeyDeriver derivePrivateKey" {
    const a = std.testing.allocator;
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const derived = try kd.derivePrivateKey(a, protocol, "12345", .{ .type_ = .other, .public_key = cp_pub });

    // Derived private key should produce a valid public key
    const derived_pub = try derived.publicKey();
    const comp = derived_pub.toCompressedSec1();
    try std.testing.expect(comp[0] == 0x02 or comp[0] == 0x03);
}

test "KeyDeriver forSelf derived pubkey matches private derivation" {
    const a = std.testing.allocator;
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const counterparty = Counterparty{ .type_ = .other, .public_key = cp_pub };

    // forSelf: derive private then get pubkey
    const for_self_pub = try kd.derivePublicKey(a, protocol, "12345", counterparty, true);

    // Also derive private key directly and check pubkeys match
    const derived_priv = try kd.derivePrivateKey(a, protocol, "12345", counterparty);
    const priv_pub = try derived_priv.publicKey();

    try std.testing.expect(for_self_pub.eql(priv_pub));
}

test "KeyDeriver anyone derivation works" {
    const a = std.testing.allocator;
    const kd = KeyDeriver.init(null);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const derived = try kd.derivePublicKey(a, protocol, "12345", .{ .type_ = .other, .public_key = cp_pub }, false);

    const comp = derived.toCompressedSec1();
    try std.testing.expect(comp[0] == 0x02 or comp[0] == 0x03);
}

test "KeyDeriver revealSpecificSecret" {
    const a = std.testing.allocator;
    const root_bytes = testKeyBytes(42);
    const root_key = try ec.PrivateKey.fromBytes(root_bytes);
    const kd = KeyDeriver.init(root_key);

    const cp_bytes = testKeyBytes(69);
    const cp_key = try ec.PrivateKey.fromBytes(cp_bytes);
    const cp_pub = try cp_key.publicKey();

    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const secret = try kd.revealSpecificSecret(a, .{ .type_ = .other, .public_key = cp_pub }, protocol, "12345");

    // Should be 32 bytes (HMAC-SHA256 output)
    try std.testing.expectEqual(@as(usize, 32), secret.len);

    // Verify manually: HMAC(invoice, sharedSecret.compressed)
    const shared = try root_key.deriveSharedSecret(cp_pub);
    const comp = shared.toCompressedSec1();
    const crypto_hash = @import("../crypto/hash.zig");
    const invoice = try brc43.formatInvoice(a, 0, "testprotocol", "12345");
    defer a.free(invoice);
    const expected = crypto_hash.hmacSha256(invoice, &comp);
    try std.testing.expectEqualSlices(u8, &expected, &secret);
}

fn hexBytes(comptime n: usize, text: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, text);
    return out;
}

/// `key` without its leading zero bytes: the BRC-56 HMAC key encoding.
fn minimalKey(key: []const u8) []const u8 {
    var i: usize = 0;
    while (i < key.len and key[i] == 0) i += 1;
    return key[i..];
}

test "KeyDeriver deriveSymmetricKey matches go-sdk's fixed vector and the derivation it names" {
    const a = std.testing.allocator;
    const root_key = try ec.PrivateKey.fromBytes(testKeyBytes(42));
    const cp_pub = try (try ec.PrivateKey.fromBytes(testKeyBytes(69))).publicKey();
    const kd = KeyDeriver.init(root_key);
    const protocol = Protocol{ .security_level = 0, .name = "testprotocol" };
    const counterparty = Counterparty{ .type_ = .other, .public_key = cp_pub };

    // go-sdk wallet/key_deriver_test.go "should derive the correct symmetric key".
    const key = try kd.deriveSymmetricKey(a, protocol, "12345", counterparty);
    try std.testing.expectEqualSlices(u8, &try hexBytes(32, "4ce8e868f2006e3fa8fc61ea4bc4be77d397b412b44b4dca047fb7ec3ca7cfd8"), &key.toBytes());

    // ts-sdk KeyDeriver.test.ts: x of root.deriveChild(C, inv) · C.deriveChild(root, inv).
    const priv = try root_key.deriveChild(cp_pub, "0-testprotocol-12345");
    const pub_key = try cp_pub.deriveChild(root_key, "0-testprotocol-12345");
    const shared = (try priv.deriveSharedSecret(pub_key)).toCompressedSec1();
    try std.testing.expectEqualSlices(u8, shared[1..], &key.toBytes());

    // Both sides of the pair derive the same key.
    const other_side = KeyDeriver.init(try ec.PrivateKey.fromBytes(testKeyBytes(69)));
    const mirrored = try other_side.deriveSymmetricKey(a, protocol, "12345", .{ .type_ = .other, .public_key = try root_key.publicKey() });
    try std.testing.expectEqualSlices(u8, &key.toBytes(), &mirrored.toBytes());

    // `anyone` is 1·G.
    const with_anyone = try kd.deriveSymmetricKey(a, protocol, "12345", .{ .type_ = .anyone });
    const with_one = try kd.deriveSymmetricKey(a, protocol, "12345", .{ .type_ = .other, .public_key = anyonePublicKey() });
    try std.testing.expectEqualSlices(u8, &with_one.toBytes(), &with_anyone.toBytes());
}

test "KeyDeriver deriveSymmetricKey: BRC-2 encryption and HMAC compliance vectors" {
    // go-sdk wallet/proto_wallet_brc_test.go; ts-sdk ProtoWallet.test.ts (BRC-2).
    const a = std.testing.allocator;
    const kd = KeyDeriver.init(try ec.PrivateKey.fromHex("6a2991c9de20e38b31d7ea147bf55f5039e4bbc073160f5e0d541d1f17e321b8"));
    const counterparty = Counterparty{ .type_ = .other, .public_key = try ec.PublicKey.fromHex("0294c479f762f6baa97fbcd4393564c1d7bd8336ebd15928135bbcf575cd1a71a1") };
    const protocol = Protocol{ .security_level = 2, .name = "BRC2 Test" };
    const key = try kd.deriveSymmetricKey(a, protocol, "42", counterparty);

    const ciphertext = [_]u8{ 252, 203, 216, 184, 29, 161, 223, 212, 16, 193, 94, 99, 31, 140, 99, 43, 61, 236, 184, 67, 54, 105, 199, 47, 11, 19, 184, 127, 2, 165, 125, 9, 188, 195, 196, 39, 120, 130, 213, 95, 186, 89, 64, 28, 1, 80, 20, 213, 159, 133, 98, 253, 128, 105, 113, 247, 197, 152, 236, 64, 166, 207, 113, 134, 65, 38, 58, 24, 127, 145, 140, 206, 47, 70, 146, 84, 186, 72, 95, 35, 154, 112, 178, 55, 72, 124 };
    const plaintext = try key.decrypt(a, &ciphertext);
    defer a.free(plaintext);
    try std.testing.expectEqualStrings("BRC-2 Encryption Compliance Validated!", plaintext);

    const key_bytes = key.toBytes();
    const crypto_hash = @import("../crypto/hash.zig");
    const tag = crypto_hash.hmacSha256("BRC-2 HMAC Compliance Validated!", minimalKey(&key_bytes));
    const want = [_]u8{ 81, 240, 18, 153, 163, 45, 174, 85, 9, 246, 142, 125, 209, 133, 82, 76, 254, 103, 46, 182, 86, 59, 219, 61, 126, 30, 176, 232, 233, 100, 234, 14 };
    try std.testing.expectEqualSlices(u8, &want, &tag);
}

test "KeyDeriver deriveSymmetricKey: BRC-56 HMAC key vectors" {
    // go-sdk wallet/proto_wallet_brc56_hmac_test.go (BRCs wallet/0056.md at d4ce811): the HMAC key
    // is x without leading zero bytes; four of the six keys have them.
    const a = std.testing.allocator;
    const crypto_hash = @import("../crypto/hash.zig");
    const kd = KeyDeriver.init(try ec.PrivateKey.fromHex("f0efba88c117ca2614554bb676d743f413822a31e3c8d70cfcc5fff119d20a07"));
    var root_hex: [66]u8 = undefined;
    try std.testing.expectEqualStrings("035818cd7cc614fea816c8b39eebe6e43cafc635451ec5a873f8757b418aaae91a", try kd.identityKeyHex(&root_hex));
    const other = Counterparty{ .type_ = .other, .public_key = try ec.PublicKey.fromHex("03458d551018414b8fe1adbcef2d0afc17e1074bfab3fdde3e1b0750bdde58a9a7") };
    const protocol = Protocol{ .security_level = 2, .name = "hmac key vectors" };
    const data = try hexBytes(16, "4252432d353620484d41432074657374");
    const rows = [_]struct { counterparty: Counterparty, key_id: []const u8, hmac_key: []const u8, hmac: []const u8 }{
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k0", .hmac_key = "b1273850ff41cee365a4d590e3c323822129f66c5a9b2eacb8b9e790e000e396", .hmac = "99455edf49ea2156f6109466fb344c3027d4c14485581a50bf5ff0850328a269" },
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k95", .hmac_key = "0c82ac78dc853158f24883ccfda332be6ba34f821765357cc4ef2a190a28fd", .hmac = "3a968ebaa25eaa4b1cfad138f96105bb1eb738defc066d01e37b32595900d48b" },
        .{ .counterparty = .{ .type_ = .self }, .key_id = "k91538", .hmac_key = "9dc11102cc72eca3c6e4e232460eac581e9b2cee1bb35c395b635d3f6393", .hmac = "5a8b84fb2a7d9ce7b12feb8319f14dc6169e0be005a1a8e58d9b9b2d1ac29d47" },
        .{ .counterparty = other, .key_id = "k0", .hmac_key = "1896e0210afac8dbb4ca3bd4ea25c8377d0352ab83e62fe6ffabeca78c1a6113", .hmac = "986af579272261acf3e890bb1650124b0dfbc0b1edacda202f8ed0c3b876c072" },
        .{ .counterparty = other, .key_id = "k497", .hmac_key = "1829e1dd58fc2c45b6edcbb277eecdecbab1c884b42fd779e131fea5881b45", .hmac = "3a5ea2bf5bcc9bc1461041737384bf258b0a3e5a475fb281a19c2972cdb1cff6" },
        .{ .counterparty = other, .key_id = "k29510", .hmac_key = "a52a35523175d6c181e90f463a27cdbf70f4ecf055e912d6fc24ac7d0e3c", .hmac = "ecca769bb17b1775ce8ae4326fe721ba0f7ba272300741bf4a5b068cf0cebd60" },
    };
    for (rows) |row| {
        const key = (try kd.deriveSymmetricKey(a, protocol, row.key_id, row.counterparty)).toBytes();
        var want_key: [32]u8 = undefined;
        const want_key_slice = try std.fmt.hexToBytes(&want_key, row.hmac_key);
        try std.testing.expectEqualSlices(u8, want_key_slice, minimalKey(&key));
        try std.testing.expectEqualSlices(u8, &try hexBytes(32, row.hmac), &crypto_hash.hmacSha256(&data, minimalKey(&key)));
    }
}

test "KeyDeriver revealCounterpartySecret" {
    const root_key = try ec.PrivateKey.fromBytes(testKeyBytes(42));
    const cp_pub = try (try ec.PrivateKey.fromBytes(testKeyBytes(69))).publicKey();
    const kd = KeyDeriver.init(root_key);

    // Both references: root·C, compressed.
    const secret = try kd.revealCounterpartySecret(.{ .type_ = .other, .public_key = cp_pub });
    try std.testing.expect(secret.eql(try root_key.deriveSharedSecret(cp_pub)));

    // Refused for self, by name and by key.
    try std.testing.expectError(error.CounterpartyIsSelf, kd.revealCounterpartySecret(.{ .type_ = .self }));
    try std.testing.expectError(error.CounterpartyIsSelf, kd.revealCounterpartySecret(.{ .type_ = .other, .public_key = try root_key.publicKey() }));

    // The anyone wallet's own key is 1·G, so `anyone` is self for it.
    try std.testing.expectError(error.CounterpartyIsSelf, KeyDeriver.init(null).revealCounterpartySecret(.{ .type_ = .anyone }));
    const for_anyone = try kd.revealCounterpartySecret(.{ .type_ = .anyone });
    try std.testing.expect(for_anyone.eql(try root_key.publicKey()));
}
