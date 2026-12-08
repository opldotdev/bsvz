//! BRC-100 ProtoWallet (go-sdk `wallet/proto_wallet.go`, ts-sdk `wallet/ProtoWallet.ts`): wallet
//! operations done with a key deriver alone. Two of them are here, the two the anyone wallet can
//! answer: `getPublicKey` and `verifySignature`.
//! https://bsv.brc.dev/wallet/0100
//!
//! The references' argument validation (ts-sdk `validationHelpers.ts`) is not run here; what the
//! key deriver refuses (`primitives.brc43` invoice rules, a counterparty `.other` without a key) is
//! returned as it refuses it. `privileged` and its reason are not taken: neither reference's
//! ProtoWallet acts on them.
const std = @import("std");
const ec = @import("../primitives/ec.zig");
const key_deriver = @import("../primitives/key_deriver.zig");
const DerSignature = @import("../crypto/signature.zig").DerSignature;

const KeyDeriver = key_deriver.KeyDeriver;
const Counterparty = key_deriver.Counterparty;
const Protocol = key_deriver.Protocol;

pub const ProtoWallet = struct {
    key_deriver: KeyDeriver,

    /// go-sdk `NewProtoWallet{PrivateKey}` / ts-sdk `new ProtoWallet(key)`; null is the anyone wallet.
    pub fn init(root: ?ec.PrivateKey) ProtoWallet {
        return fromKeyDeriver(KeyDeriver.init(root));
    }

    /// go-sdk `NewProtoWallet{Type: anyone}` / ts-sdk `new ProtoWallet('anyone')`: root key 1 (BRC-43
    /// "anyone").
    pub fn anyone() ProtoWallet {
        return init(null);
    }

    /// go-sdk `NewProtoWallet{KeyDeriver}` / ts-sdk `new ProtoWallet(keyDeriver)`.
    pub fn fromKeyDeriver(kd: KeyDeriver) ProtoWallet {
        return .{ .key_deriver = kd };
    }

    pub const GetPublicKeyArgs = struct {
        identity_key: bool = false,
        protocol: ?Protocol = null,
        key_id: ?[]const u8 = null,
        /// null: self (both references' default for getPublicKey).
        counterparty: ?Counterparty = null,
        for_self: bool = false,
    };

    /// `identity_key`: the root public key; the other arguments are not used. Otherwise the BRC-42/43
    /// key for `protocol`, `key_id` and the counterparty (`KeyDeriver.derivePublicKey`): with
    /// `for_self` false the counterparty's child key, with `for_self` true our own.
    /// `error.InvalidArguments` when `protocol` or a non-empty `key_id` is missing (both references
    /// refuse it).
    pub fn getPublicKey(self: ProtoWallet, allocator: std.mem.Allocator, args: GetPublicKeyArgs) !ec.PublicKey {
        if (args.identity_key) return self.key_deriver.identityKey();
        const protocol = args.protocol orelse return error.InvalidArguments;
        const key_id = args.key_id orelse return error.InvalidArguments;
        if (key_id.len == 0) return error.InvalidArguments;
        return self.key_deriver.derivePublicKey(allocator, protocol, key_id, args.counterparty orelse .{ .type_ = .self }, args.for_self);
    }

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

    /// Verifies `signature` over SHA-256(`data`), or over `hash_to_directly_verify`, with the key
    /// `getPublicKey` gives for `protocol`, `key_id`, the counterparty and `for_self`. Returns when it
    /// verifies; `error.InvalidSignature` when it does not (ts-sdk ERR_INVALID_SIGNATURE, go-sdk
    /// `ErrInvalidSignature`; BRC-100 types the result `{ valid: true }`).
    ///
    /// Data and hash follow BRC-100 and ts-sdk: exactly one is given (`error.InvalidArguments`
    /// otherwise; go-sdk lets the hash win), the hash is 32 bytes, and empty data is data (its
    /// SHA-256 is verified; go-sdk refuses it).
    ///
    /// The signature is read by Zig std's DER reader; one it refuses is `error.InvalidEncoding`, as
    /// are r or s of zero or not below n. The references read DER differently from it and from each
    /// other (ts-sdk strict canonical DER, go-sdk BER). A digest that is zero modulo n never
    /// verifies here (`error.InvalidSignature`); both references accept it.
    pub fn verifySignature(self: ProtoWallet, allocator: std.mem.Allocator, args: VerifySignatureArgs) !void {
        var digest: [32]u8 = undefined;
        if (args.data) |data| {
            if (args.hash_to_directly_verify != null) return error.InvalidArguments;
            std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
        } else {
            digest = args.hash_to_directly_verify orelse return error.InvalidArguments;
        }
        const key = try self.key_deriver.derivePublicKey(allocator, args.protocol, args.key_id, args.counterparty orelse .{ .type_ = .self }, args.for_self);
        const der = try DerSignature.fromDer(args.signature);
        if (!try key.verifyDigest(digest, der)) return error.InvalidSignature;
    }
};
