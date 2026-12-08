//! BRC-100 ProtoWallet (go-sdk `wallet/proto_wallet.go` and `proto_wallet_reveal.go`, ts-sdk
//! `wallet/ProtoWallet.ts`): the nine wallet operations done with keys alone.
//! https://bsv.brc.dev/wallet/0100
//!
//! `ProtoWalletWith(KeyOps)` holds the nine methods, written once; `KeyOps` supplies the
//! operations that need the root private key. `ProtoWallet` is that over `LocalKeyOps`, a key
//! deriver in hand.
//!
//! Each method's rules are stated on it. The references' wider argument validation (ts-sdk
//! `validationHelpers.ts`) is not run here. `privileged` and its reason are not taken: neither
//! reference's ProtoWallet acts on them.
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const key_deriver = @import("../primitives/key_deriver.zig");
const brc43 = @import("../primitives/brc43.zig");
const schnorr = @import("../primitives/schnorr.zig");
const crypto_hash = @import("../crypto/hash.zig");
const util = @import("../util.zig");
const DerSignature = @import("../crypto/signature.zig").DerSignature;

const KeyDeriver = key_deriver.KeyDeriver;
const Counterparty = key_deriver.Counterparty;
const Protocol = key_deriver.Protocol;

pub const GetPublicKeyArgs = struct {
    identity_key: bool = false,
    protocol: ?Protocol = null,
    key_id: ?[]const u8 = null,
    /// null: self (both references' default for getPublicKey).
    counterparty: ?Counterparty = null,
    for_self: bool = false,
};

pub const CreateSignatureArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: anyone (both references' default for createSignature).
    counterparty: ?Counterparty = null,
    /// Exactly one of `data` and `hash_to_directly_sign`.
    data: ?[]const u8 = null,
    hash_to_directly_sign: ?[32]u8 = null,
};

pub const VerifySignatureArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: self (both references' default for verifySignature).
    counterparty: ?Counterparty = null,
    for_self: bool = false,
    /// Exactly one of `data` and `hash_to_directly_verify`.
    data: ?[]const u8 = null,
    hash_to_directly_verify: ?[32]u8 = null,
    /// DER.
    signature: []const u8,
};

pub const EncryptArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: self.
    counterparty: ?Counterparty = null,
    plaintext: []const u8,
};

pub const DecryptArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: self.
    counterparty: ?Counterparty = null,
    /// IV (32) ‖ AES-256-GCM ciphertext ‖ tag (16), as `encrypt` returns it.
    ciphertext: []const u8,
};

pub const CreateHmacArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: self.
    counterparty: ?Counterparty = null,
    data: []const u8,
};

pub const VerifyHmacArgs = struct {
    protocol: Protocol,
    key_id: []const u8,
    /// null: self.
    counterparty: ?Counterparty = null,
    data: []const u8,
    hmac: []const u8,
};

pub const RevealCounterpartyKeyLinkageArgs = struct {
    counterparty: ec.PublicKey,
    verifier: ec.PublicKey,
};

pub const RevealSpecificKeyLinkageArgs = struct {
    counterparty: Counterparty,
    verifier: ec.PublicKey,
    protocol: Protocol,
    key_id: []const u8,
};

/// What `KeyOps.revealCounterpartyLinkage` returns; the slices are the caller's.
pub const EncryptedCounterpartyLinkage = struct {
    revelation_time: []u8,
    encrypted_linkage: []u8,
    encrypted_linkage_proof: []u8,
};

/// What `KeyOps.revealSpecificLinkage` returns; the slices are the caller's.
pub const EncryptedSpecificLinkage = struct {
    encrypted_linkage: []u8,
    encrypted_linkage_proof: []u8,
};

pub const RevealCounterpartyKeyLinkageResult = struct {
    prover: ec.PublicKey,
    verifier: ec.PublicKey,
    counterparty: ec.PublicKey,
    revelation_time: []u8,
    encrypted_linkage: []u8,
    encrypted_linkage_proof: []u8,

    pub fn deinit(self: RevealCounterpartyKeyLinkageResult, allocator: std.mem.Allocator) void {
        allocator.free(self.revelation_time);
        allocator.free(self.encrypted_linkage);
        allocator.free(self.encrypted_linkage_proof);
    }
};

pub const RevealSpecificKeyLinkageResult = struct {
    prover: ec.PublicKey,
    verifier: ec.PublicKey,
    /// The counterparty as a key: self is the prover's identity key, anyone is 1·G.
    counterparty: ec.PublicKey,
    /// The arguments' own.
    protocol: Protocol,
    key_id: []const u8,
    encrypted_linkage: []u8,
    encrypted_linkage_proof: []u8,
    /// 0: no proof (the proof plaintext is the single byte 0).
    proof_type: u8 = 0,

    pub fn deinit(self: RevealSpecificKeyLinkageResult, allocator: std.mem.Allocator) void {
        allocator.free(self.encrypted_linkage);
        allocator.free(self.encrypted_linkage_proof);
    }
};

const self_counterparty: Counterparty = .{ .type_ = .self };
const anyone_counterparty: Counterparty = .{ .type_ = .anyone };

/// The BRC-100 ProtoWallet's nine methods over `KeyOps`. `KeyOps` must supply these, each
/// returning an error union (a method returns the error as it gets it) and none returning a
/// secret; `protocol`, `key_id` and `counterparty` name a BRC-42/43 derivation as in BRC-100, and
/// slices returned are allocated with `allocator` and belong to the caller:
///
///     identityKey(self) !ec.PublicKey
///         the root public key.
///     derivePublicKey(self, allocator, protocol, key_id, counterparty, for_self: bool) !ec.PublicKey
///         the derived public key: the counterparty's child, or with `for_self` our own.
///     signDigest(self, allocator, protocol, key_id, counterparty, digest: [32]u8) !DerSignature
///         ECDSA over `digest` with the derived private key; RFC 6979 nonce, low S.
///     encrypt(self, allocator, protocol, key_id, counterparty, plaintext: []const u8) ![]u8
///         AES-256-GCM under the derived symmetric key: a fresh 32-byte IV ‖ ciphertext ‖ tag.
///     decrypt(self, allocator, protocol, key_id, counterparty, ciphertext: []const u8) ![]u8
///         the plaintext of `encrypt`'s output.
///     hmac(self, allocator, protocol, key_id, counterparty, data: []const u8) ![32]u8
///         HMAC-SHA256 of `data`, keyed by the derived symmetric key without its leading zero
///         bytes (BRC-56).
///     revealCounterpartyLinkage(self, allocator, counterparty: ec.PublicKey, verifier: ec.PublicKey)
///             !EncryptedCounterpartyLinkage
///         root·counterparty (33 bytes compressed) and its BRC-94 proof (R ‖ S' ‖ z, 98 bytes),
///         each encrypted for `verifier` under protocol [2, "counterparty linkage revelation"] with
///         the revelation time (ISO 8601, UTC) as key ID; the time is returned with them. Refused
///         when the counterparty is the root key itself.
///     revealSpecificLinkage(self, allocator, counterparty, protocol, key_id, verifier: ec.PublicKey)
///             !EncryptedSpecificLinkage
///         HMAC-SHA256(root·counterparty compressed, invoice) and the byte 0, each encrypted for
///         `verifier` under protocol [2, "specific linkage revelation <level> <name>"], key `key_id`.
pub fn ProtoWalletWith(comptime KeyOps: type) type {
    return struct {
        const Self = @This();

        key_ops: KeyOps,

        /// `ProtoWallet` only (go-sdk `NewProtoWallet{PrivateKey}`, ts-sdk `new ProtoWallet(key)`);
        /// null is the anyone wallet.
        pub fn init(root: ?ec.PrivateKey) Self {
            return fromKeyDeriver(KeyDeriver.init(root));
        }

        /// `ProtoWallet` only (go-sdk `NewProtoWallet{Type: anyone}`, ts-sdk
        /// `new ProtoWallet('anyone')`): root key 1 (BRC-43 "anyone").
        pub fn anyone() Self {
            return init(null);
        }

        /// `ProtoWallet` only (go-sdk `NewProtoWallet{KeyDeriver}`, ts-sdk
        /// `new ProtoWallet(keyDeriver)`).
        pub fn fromKeyDeriver(kd: KeyDeriver) Self {
            return .{ .key_ops = LocalKeyOps{ .key_deriver = kd } };
        }

        /// `identity_key`: the root public key; the other arguments are not used. Otherwise the
        /// BRC-42/43 key for `protocol`, `key_id` and the counterparty: with `for_self` false the
        /// counterparty's child key, with `for_self` true our own. `error.InvalidArguments` when
        /// `protocol` or a non-empty `key_id` is missing (both references refuse it).
        pub fn getPublicKey(self: Self, allocator: std.mem.Allocator, args: GetPublicKeyArgs) !ec.PublicKey {
            if (args.identity_key) return try self.key_ops.identityKey();
            const protocol = args.protocol orelse return error.InvalidArguments;
            const key_id = args.key_id orelse return error.InvalidArguments;
            if (key_id.len == 0) return error.InvalidArguments;
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(protocol, key_id, counterparty);
            return try self.key_ops.derivePublicKey(allocator, protocol, key_id, counterparty, args.for_self);
        }

        /// A DER signature over SHA-256(`data`), or over `hash_to_directly_sign`, with our derived
        /// private key; RFC 6979, low S, so the same arguments give the same signature (both
        /// references). Data and hash as in `verifySignature`.
        pub fn createSignature(self: Self, allocator: std.mem.Allocator, args: CreateSignatureArgs) !DerSignature {
            const digest = try digestOf(args.data, args.hash_to_directly_sign);
            const counterparty = args.counterparty orelse anyone_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            return try self.key_ops.signDigest(allocator, args.protocol, args.key_id, counterparty, digest);
        }

        /// Verifies `signature` over SHA-256(`data`), or over `hash_to_directly_verify`, with the
        /// key `getPublicKey` gives for `protocol`, `key_id`, the counterparty and `for_self`.
        /// Returns when it verifies; `error.InvalidSignature` when it does not (ts-sdk
        /// ERR_INVALID_SIGNATURE, go-sdk `ErrInvalidSignature`; BRC-100 types the result
        /// `{ valid: true }`).
        ///
        /// Data and hash follow BRC-100 and ts-sdk: exactly one is given (`error.InvalidArguments`
        /// otherwise; go-sdk lets the hash win), the hash is 32 bytes, and empty data is data (its
        /// SHA-256 is verified; go-sdk refuses it).
        ///
        /// The signature is read by Zig std's DER reader; one it refuses is `error.InvalidEncoding`,
        /// as are r or s of zero or not below n. The references read DER differently from it and
        /// from each other (ts-sdk strict canonical DER, go-sdk BER). A digest that is zero modulo n
        /// never verifies here (`error.InvalidSignature`); both references accept it.
        pub fn verifySignature(self: Self, allocator: std.mem.Allocator, args: VerifySignatureArgs) !void {
            const digest = try digestOf(args.data, args.hash_to_directly_verify);
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            const key = try self.key_ops.derivePublicKey(allocator, args.protocol, args.key_id, counterparty, args.for_self);
            const der = try DerSignature.fromDer(args.signature);
            if (!try key.verifyDigest(digest, der)) return error.InvalidSignature;
        }

        /// `plaintext` encrypted under the symmetric key shared with the counterparty: a fresh
        /// 32-byte IV ‖ AES-256-GCM ciphertext ‖ tag. The caller frees it.
        pub fn encrypt(self: Self, allocator: std.mem.Allocator, args: EncryptArgs) ![]u8 {
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            return try self.key_ops.encrypt(allocator, args.protocol, args.key_id, counterparty, args.plaintext);
        }

        /// The plaintext of `encrypt`'s output for the same protocol, key ID and counterparty. The
        /// caller frees it.
        pub fn decrypt(self: Self, allocator: std.mem.Allocator, args: DecryptArgs) ![]u8 {
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            return try self.key_ops.decrypt(allocator, args.protocol, args.key_id, counterparty, args.ciphertext);
        }

        /// HMAC-SHA256 of `data` under the symmetric key shared with the counterparty, keyed by
        /// that key without its leading zero bytes (BRC-56; both references).
        pub fn createHmac(self: Self, allocator: std.mem.Allocator, args: CreateHmacArgs) ![32]u8 {
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            return try self.key_ops.hmac(allocator, args.protocol, args.key_id, counterparty, args.data);
        }

        /// Returns when `hmac` is `createHmac`'s answer for the same arguments, compared in
        /// constant time; `error.InvalidHmac` otherwise (ts-sdk ERR_INVALID_HMAC, go-sdk
        /// `ErrInvalidHMAC`), a length other than 32 included.
        pub fn verifyHmac(self: Self, allocator: std.mem.Allocator, args: VerifyHmacArgs) !void {
            const counterparty = args.counterparty orelse self_counterparty;
            try checkDerivation(args.protocol, args.key_id, counterparty);
            const computed = try self.key_ops.hmac(allocator, args.protocol, args.key_id, counterparty, args.data);
            if (args.hmac.len != computed.len) return error.InvalidHmac;
            if (!std.crypto.timing_safe.eql([32]u8, computed, args.hmac[0..32].*)) return error.InvalidHmac;
        }

        /// The linkage between our identity key and `counterparty`, with its BRC-94 proof, both
        /// encrypted for `verifier`, who decrypts them with protocol [2, "counterparty linkage
        /// revelation"], the revelation time as key ID, and our identity key as counterparty.
        /// `deinit` frees the result.
        pub fn revealCounterpartyKeyLinkage(self: Self, allocator: std.mem.Allocator, args: RevealCounterpartyKeyLinkageArgs) !RevealCounterpartyKeyLinkageResult {
            const prover = try self.key_ops.identityKey();
            const linkage = try self.key_ops.revealCounterpartyLinkage(allocator, args.counterparty, args.verifier);
            return .{
                .prover = prover,
                .verifier = args.verifier,
                .counterparty = args.counterparty,
                .revelation_time = linkage.revelation_time,
                .encrypted_linkage = linkage.encrypted_linkage,
                .encrypted_linkage_proof = linkage.encrypted_linkage_proof,
            };
        }

        /// The linkage of the one key named by `protocol`, `key_id` and the counterparty, encrypted
        /// for `verifier`, who decrypts it with protocol [2, "specific linkage revelation <level>
        /// <name>"], `key_id`, and our identity key as counterparty. The proof is type 0 (none).
        /// `deinit` frees the result.
        pub fn revealSpecificKeyLinkage(self: Self, allocator: std.mem.Allocator, args: RevealSpecificKeyLinkageArgs) !RevealSpecificKeyLinkageResult {
            try checkDerivation(args.protocol, args.key_id, args.counterparty);
            const prover = try self.key_ops.identityKey();
            const linkage = try self.key_ops.revealSpecificLinkage(allocator, args.counterparty, args.protocol, args.key_id, args.verifier);
            return .{
                .prover = prover,
                .verifier = args.verifier,
                .counterparty = switch (args.counterparty.type_) {
                    .self => prover,
                    .anyone => anyonePublicKey(),
                    .other => args.counterparty.public_key.?,
                },
                .protocol = args.protocol,
                .key_id = args.key_id,
                .encrypted_linkage = linkage.encrypted_linkage,
                .encrypted_linkage_proof = linkage.encrypted_linkage_proof,
            };
        }
    };
}

/// SHA-256(`data`), or `hash`: exactly one is given (`error.InvalidArguments` otherwise).
fn digestOf(data: ?[]const u8, hash: ?[32]u8) ![32]u8 {
    if (data) |bytes| {
        if (hash != null) return error.InvalidArguments;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        return digest;
    }
    return hash orelse error.InvalidArguments;
}

/// The derivation's own rules, before any key operation: the BRC-43 invoice (`primitives.brc43`,
/// its errors as they are) and a key for counterparty `.other` (`error.InvalidArguments`).
fn checkDerivation(protocol: Protocol, key_id: []const u8, counterparty: Counterparty) !void {
    if (counterparty.type_ == .other and counterparty.public_key == null) return error.InvalidArguments;
    var buf: [8 + brc43.protocol_name_max_linkage + brc43.key_id_max]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    _ = try brc43.formatInvoice(fba.allocator(), protocol.security_level, protocol.name, key_id);
}

fn anyonePublicKey() ec.PublicKey {
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    return (ec.PrivateKey.fromBytes(one) catch unreachable).publicKey() catch unreachable;
}

/// The key operations with the root key in hand, over `primitives.key_deriver`.
pub const LocalKeyOps = struct {
    key_deriver: KeyDeriver,

    pub fn identityKey(self: LocalKeyOps) !ec.PublicKey {
        return self.key_deriver.identityKey();
    }

    pub fn derivePublicKey(self: LocalKeyOps, allocator: std.mem.Allocator, protocol: Protocol, key_id: []const u8, counterparty: Counterparty, for_self: bool) !ec.PublicKey {
        return self.key_deriver.derivePublicKey(allocator, protocol, key_id, counterparty, for_self);
    }

    pub fn signDigest(self: LocalKeyOps, allocator: std.mem.Allocator, protocol: Protocol, key_id: []const u8, counterparty: Counterparty, digest: [32]u8) !DerSignature {
        const key = try self.key_deriver.derivePrivateKey(allocator, protocol, key_id, counterparty);
        return key.signDigest(digest);
    }

    pub fn encrypt(self: LocalKeyOps, allocator: std.mem.Allocator, protocol: Protocol, key_id: []const u8, counterparty: Counterparty, plaintext: []const u8) ![]u8 {
        const key = try self.key_deriver.deriveSymmetricKey(allocator, protocol, key_id, counterparty);
        return key.encrypt(allocator, plaintext);
    }

    pub fn decrypt(self: LocalKeyOps, allocator: std.mem.Allocator, protocol: Protocol, key_id: []const u8, counterparty: Counterparty, ciphertext: []const u8) ![]u8 {
        const key = try self.key_deriver.deriveSymmetricKey(allocator, protocol, key_id, counterparty);
        return key.decrypt(allocator, ciphertext);
    }

    /// go-sdk `minimalHMACKey`; ts-sdk `sha256hmac(key.toArray(), data)`.
    pub fn hmac(self: LocalKeyOps, allocator: std.mem.Allocator, protocol: Protocol, key_id: []const u8, counterparty: Counterparty, data: []const u8) ![32]u8 {
        const key = (try self.key_deriver.deriveSymmetricKey(allocator, protocol, key_id, counterparty)).toBytes();
        var start: usize = 0;
        while (start < key.len and key[start] == 0) start += 1;
        return crypto_hash.hmacSha256(data, key[start..]);
    }

    /// ts-sdk `ProtoWallet.revealCounterpartyKeyLinkage`, go-sdk `RevealCounterpartyKeyLinkage`;
    /// the revelation time is ts-sdk's form (`Date.toISOString`, milliseconds).
    pub fn revealCounterpartyLinkage(self: LocalKeyOps, allocator: std.mem.Allocator, counterparty: ec.PublicKey, verifier: ec.PublicKey) !EncryptedCounterpartyLinkage {
        const kd = &self.key_deriver;
        const linkage = try kd.revealCounterpartySecret(.{ .type_ = .other, .public_key = counterparty });
        const proof = try schnorr.Schnorr.generateProof(kd.root_key, try kd.identityKey(), counterparty, linkage);
        var proof_bytes: [98]u8 = undefined;
        proof_bytes[0..33].* = proof.r.toCompressedSec1();
        proof_bytes[33..66].* = proof.s_prime.toCompressedSec1();
        proof_bytes[66..98].* = proof.z;

        const revelation_time = try isoTime(allocator, util.unixMilliseconds());
        errdefer allocator.free(revelation_time);
        const key = try kd.deriveSymmetricKey(allocator, .{ .security_level = 2, .name = "counterparty linkage revelation" }, revelation_time, .{ .type_ = .other, .public_key = verifier });
        const encrypted_linkage = try key.encrypt(allocator, &linkage.toCompressedSec1());
        errdefer allocator.free(encrypted_linkage);
        const encrypted_linkage_proof = try key.encrypt(allocator, &proof_bytes);
        return .{
            .revelation_time = revelation_time,
            .encrypted_linkage = encrypted_linkage,
            .encrypted_linkage_proof = encrypted_linkage_proof,
        };
    }

    /// ts-sdk `ProtoWallet.revealSpecificKeyLinkage`, go-sdk `RevealSpecificKeyLinkage`.
    pub fn revealSpecificLinkage(self: LocalKeyOps, allocator: std.mem.Allocator, counterparty: Counterparty, protocol: Protocol, key_id: []const u8, verifier: ec.PublicKey) !EncryptedSpecificLinkage {
        const kd = &self.key_deriver;
        const linkage = try kd.revealSpecificSecret(allocator, counterparty, protocol, key_id);
        const name = try std.fmt.allocPrint(allocator, "specific linkage revelation {d} {s}", .{ protocol.security_level, protocol.name });
        defer allocator.free(name);
        const key = try kd.deriveSymmetricKey(allocator, .{ .security_level = 2, .name = name }, key_id, .{ .type_ = .other, .public_key = verifier });
        const encrypted_linkage = try key.encrypt(allocator, &linkage);
        errdefer allocator.free(encrypted_linkage);
        const encrypted_linkage_proof = try key.encrypt(allocator, &.{0});
        return .{ .encrypted_linkage = encrypted_linkage, .encrypted_linkage_proof = encrypted_linkage_proof };
    }
};

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` for milliseconds since the Unix epoch.
fn isoTime(allocator: std.mem.Allocator, unix_ms: i64) ![]u8 {
    const ms: u64 = @intCast(@max(unix_ms, 0));
    const seconds = std.time.epoch.EpochSeconds{ .secs = ms / 1000 };
    const year_day = seconds.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = seconds.getDaySeconds();
    return std.fmt.allocPrint(allocator, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        year_day.year,
        month_day.month.numeric(),
        @as(u8, month_day.day_index) + 1,
        day_seconds.getHoursIntoDay(),
        day_seconds.getMinutesIntoHour(),
        day_seconds.getSecondsIntoMinute(),
        ms % 1000,
    });
}

/// bsvz's BRC-100 ProtoWallet: `ProtoWalletWith(LocalKeyOps)`.
pub const ProtoWallet = ProtoWalletWith(LocalKeyOps);

test "isoTime is ts-sdk's Date.toISOString form" {
    const a = std.testing.allocator;
    const t = try isoTime(a, 1_733_601_234_005);
    defer a.free(t);
    try std.testing.expectEqualStrings("2024-12-07T19:53:54.005Z", t);
    const epoch = try isoTime(a, 0);
    defer a.free(epoch);
    try std.testing.expectEqualStrings("1970-01-01T00:00:00.000Z", epoch);
}
