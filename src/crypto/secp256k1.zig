const std = @import("std");
const signature = @import("signature.zig");

const StdPoint = std.crypto.ecc.Secp256k1;
const EcdsaSha256 = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
const EcdsaSha256d = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256oSha256;

pub const Error = error{
    InvalidLength,
    InvalidEncoding,
    SignatureVerificationFailed,
};

pub const Sec1Bytes = struct {
    bytes: [65]u8,
    len: usize,

    pub fn slice(self: *const Sec1Bytes) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const AffineBytes32 = struct {
    x: [32]u8,
    y: [32]u8,
};

pub const Point = struct {
    inner: StdPoint,

    pub fn identity() Point {
        return .{ .inner = StdPoint.identityElement };
    }

    pub fn fromSec1(sec1: []const u8) !Point {
        const parsed = StdPoint.fromSec1(sec1) catch return error.InvalidEncoding;
        return .{ .inner = parsed };
    }

    pub fn fromCompressedSec1(sec1: []const u8) !Point {
        if (sec1.len == 1 and sec1[0] == 0x00) return identity();
        if (sec1.len != 33) return error.InvalidLength;
        return fromSec1(sec1);
    }

    pub fn fromUncompressedSec1(sec1: []const u8) !Point {
        if (sec1.len == 1 and sec1[0] == 0x00) return identity();
        if (sec1.len != 65) return error.InvalidLength;
        return fromSec1(sec1);
    }

    pub fn fromAffineBytes32(x: [32]u8, y: [32]u8) !Point {
        if (std.mem.allEqual(u8, &x, 0) and std.mem.allEqual(u8, &y, 0)) return error.InvalidEncoding;
        const parsed = StdPoint.fromSerializedAffineCoordinates(x, y, .big) catch return error.InvalidEncoding;
        return .{ .inner = parsed };
    }

    pub fn fromRaw64(raw: []const u8) !Point {
        if (raw.len != 64) return error.InvalidLength;
        if (std.mem.allEqual(u8, raw, 0)) return error.InvalidEncoding;

        var x: [32]u8 = undefined;
        var y: [32]u8 = undefined;
        @memcpy(&x, raw[0..32]);
        @memcpy(&y, raw[32..64]);
        return fromAffineBytes32(x, y);
    }

    pub fn toCompressedSec1(self: Point) Sec1Bytes {
        var out = Sec1Bytes{
            .bytes = @as([65]u8, @splat(0)),
            .len = 1,
        };
        if (self.isIdentity()) {
            out.bytes[0] = 0x00;
            return out;
        }

        const compressed = self.inner.toCompressedSec1();
        out.len = compressed.len;
        @memcpy(out.bytes[0..compressed.len], &compressed);
        return out;
    }

    pub fn toUncompressedSec1(self: Point) Sec1Bytes {
        var out = Sec1Bytes{
            .bytes = @as([65]u8, @splat(0)),
            .len = 1,
        };
        if (self.isIdentity()) {
            out.bytes[0] = 0x00;
            return out;
        }

        const uncompressed = self.inner.toUncompressedSec1();
        out.len = uncompressed.len;
        @memcpy(out.bytes[0..uncompressed.len], &uncompressed);
        return out;
    }

    pub fn toRaw64(self: Point) [64]u8 {
        var out = @as([64]u8, @splat(0));
        if (self.isIdentity()) return out;

        const affine = self.inner.affineCoordinates();
        out[0..32].* = affine.x.toBytes(.big);
        out[32..64].* = affine.y.toBytes(.big);
        return out;
    }

    pub fn add(self: Point, other: Point) Point {
        return .{ .inner = self.inner.add(other.inner) };
    }

    pub fn mul(self: Point, scalar32: [32]u8) !Point {
        const result = self.inner.mul(scalar32, .big) catch |err| switch (err) {
            error.IdentityElement => return identity(),
        };
        return .{ .inner = result };
    }

    pub fn basePointMul(scalar32: [32]u8) !Point {
        const result = StdPoint.basePoint.mul(scalar32, .big) catch |err| switch (err) {
            error.IdentityElement => return identity(),
        };
        return .{ .inner = result };
    }

    pub fn negate(self: Point) Point {
        return .{ .inner = self.inner.neg() };
    }

    pub fn isOnCurve(self: Point) bool {
        if (self.isIdentity()) return true;

        const affine = self.affineBytes32();
        _ = StdPoint.fromSerializedAffineCoordinates(affine.x, affine.y, .big) catch return false;
        return true;
    }

    pub fn isIdentity(self: Point) bool {
        return self.inner.equivalent(StdPoint.identityElement);
    }

    pub fn affineBytes32(self: Point) AffineBytes32 {
        if (self.isIdentity()) {
            return .{
                .x = @as([32]u8, @splat(0)),
                .y = @as([32]u8, @splat(0)),
            };
        }

        const affine = self.inner.affineCoordinates();
        return .{
            .x = affine.x.toBytes(.big),
            .y = affine.y.toBytes(.big),
        };
    }

    pub fn xBytes32(self: Point) [32]u8 {
        return self.affineBytes32().x;
    }

    pub fn yBytes32(self: Point) [32]u8 {
        return self.affineBytes32().y;
    }
};

pub const PrivateKey = struct {
    bytes: [32]u8,

    pub fn fromBytes(bytes: [32]u8) !PrivateKey {
        _ = try EcdsaSha256.SecretKey.fromBytes(bytes);
        return .{ .bytes = bytes };
    }

    pub fn toBytes(self: PrivateKey) [32]u8 {
        return self.bytes;
    }

    pub fn publicKey(self: PrivateKey) !PublicKey {
        const key_pair = try EcdsaSha256.KeyPair.fromSecretKey(try self.stdSecretKeySha256());
        return PublicKey{ .bytes = key_pair.public_key.toCompressedSec1() };
    }

    /// `signDigest256` over SHA-256(`message`).
    pub fn signSha256(self: PrivateKey, message: []const u8) !signature.DerSignature {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(message, &digest, .{});
        return self.signDigest256(digest);
    }

    /// `signDigest256` over SHA-256(SHA-256(`message`)).
    pub fn signHash256(self: PrivateKey, message: []const u8) !signature.DerSignature {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(message, &digest, .{});
        std.crypto.hash.sha2.Sha256.hash(&digest, &digest, .{});
        return self.signDigest256(digest);
    }

    /// bsvz's one ECDSA signer: the nonce by RFC 6979 (HMAC-SHA256, the key and the digest reduced
    /// mod n), s made low (BIP 62). go-sdk `PrivateKey.Sign` → `signRFC6979`/`nonceRFC6979`
    /// (primitives/ec/signature.go); ts-sdk `ECDSA.sign(…, forceLowS = true)` with its `DRBG`
    /// (primitives/ECDSA.ts, DRBG.ts). A candidate nonce out of [1, n-1], or one giving r or s of
    /// zero, is followed by the next one (RFC 6979 3.2 step h3; ts-sdk does the same, go-sdk
    /// refuses the zero r or s instead).
    pub fn signDigest256(self: PrivateKey, digest: [32]u8) !signature.DerSignature {
        const x = try Scalar.fromBytes(self.bytes, .big);
        const e = reduceToScalar(digest);
        var nonces = Rfc6979.init(self.bytes, e.toBytes(.big));
        while (true) {
            const k_bytes = nonces.next();
            const k = Scalar.fromBytes(k_bytes, .big) catch continue;
            if (k.isZero()) continue;
            const big_r = StdPoint.basePoint.mul(k_bytes, .big) catch continue;
            const r = reduceToScalar(big_r.affineCoordinates().x.toBytes(.big));
            if (r.isZero()) continue;
            var s = k.invert().mul(e.add(r.mul(x)));
            if (s.isZero()) continue;
            if (std.mem.order(u8, &s.toBytes(.big), &half_order) == .gt) s = s.neg();
            const sig = EcdsaSha256d.Signature{ .r = r.toBytes(.big), .s = s.toBytes(.big) };
            return signature.DerSignature.fromStdSignature(EcdsaSha256d, sig);
        }
    }

    fn stdSecretKeySha256(self: PrivateKey) !EcdsaSha256.SecretKey {
        return EcdsaSha256.SecretKey.fromBytes(self.bytes);
    }
};

const Scalar = StdPoint.scalar.Scalar;

/// (n - 1) / 2, big-endian: an s above it is made n - s.
const half_order = [32]u8{
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
};

/// A 32-byte big-endian integer mod n (RFC 6979 bits2int then mod n, for a 256-bit input).
fn reduceToScalar(be: [32]u8) Scalar {
    var wide: [48]u8 = @splat(0);
    @memcpy(wide[16..], &be);
    return Scalar.fromBytes48(wide, .big);
}

/// RFC 6979 3.2's HMAC-SHA256 generator for secp256k1 (qlen = hlen = 256): seeded with
/// int2octets(x) ‖ bits2octets(h1); `next` gives each candidate k in turn (step h, and the
/// K/V update between candidates). go-sdk `nonceRFC6979`; ts-sdk `DRBG`.
const Rfc6979 = struct {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;

    k: [32]u8,
    v: [32]u8,
    started: bool = false,

    fn init(x: [32]u8, h1: [32]u8) Rfc6979 {
        var g: Rfc6979 = .{ .k = @splat(0x00), .v = @splat(0x01) };
        inline for (.{ 0x00, 0x01 }) |sep| { // steps d-g
            var m = Hmac.init(&g.k);
            m.update(&g.v);
            m.update(&.{sep});
            m.update(&x);
            m.update(&h1);
            m.final(&g.k);
            Hmac.create(&g.v, &g.v, &g.k);
        }
        return g;
    }

    fn next(g: *Rfc6979) [32]u8 {
        if (g.started) { // step h3: K = HMAC_K(V ‖ 0x00), V = HMAC_K(V)
            var m = Hmac.init(&g.k);
            m.update(&g.v);
            m.update(&.{0x00});
            m.final(&g.k);
            Hmac.create(&g.v, &g.v, &g.k);
        }
        g.started = true;
        Hmac.create(&g.v, &g.v, &g.k); // step h2
        return g.v;
    }
};

pub const PublicKey = struct {
    bytes: [33]u8,

    pub fn fromSec1(sec1: []const u8) !PublicKey {
        const parsed = EcdsaSha256.PublicKey.fromSec1(sec1) catch return error.InvalidEncoding;
        return .{ .bytes = parsed.toCompressedSec1() };
    }

    pub fn fromSec1Relaxed(sec1: []const u8) !PublicKey {
        if (sec1.len == 65 and (sec1[0] == 0x06 or sec1[0] == 0x07)) {
            const y_is_odd = (sec1[64] & 1) != 0;
            const prefix_is_odd = sec1[0] == 0x07;
            if (y_is_odd != prefix_is_odd) return error.InvalidEncoding;

            var uncompressed: [65]u8 = undefined;
            @memcpy(&uncompressed, sec1);
            uncompressed[0] = 0x04;
            return fromSec1(&uncompressed);
        }
        return fromSec1(sec1);
    }

    pub fn toCompressedSec1(self: PublicKey) [33]u8 {
        return self.bytes;
    }

    pub fn toUncompressedSec1(self: PublicKey) [65]u8 {
        return self.toPoint().toUncompressedSec1().bytes[0..65].*;
    }

    pub fn toPoint(self: PublicKey) Point {
        return .{ .inner = StdPoint.fromSec1(&self.bytes) catch unreachable };
    }

    pub fn fromPoint(point: Point) !PublicKey {
        if (point.isIdentity()) return error.InvalidEncoding;
        return .{ .bytes = point.inner.toCompressedSec1() };
    }

    pub fn verifySha256(self: PublicKey, message: []const u8, sig: signature.DerSignature) !bool {
        const public_key = EcdsaSha256.PublicKey.fromSec1(&self.bytes) catch return error.InvalidEncoding;
        const parsed_sig = sig.toStdSignature(EcdsaSha256) catch return error.InvalidEncoding;
        parsed_sig.verify(message, public_key) catch |err| switch (err) {
            error.SignatureVerificationFailed => return false,
            else => return error.InvalidEncoding,
        };
        return true;
    }

    pub fn verifyHash256(self: PublicKey, message: []const u8, sig: signature.DerSignature) !bool {
        const public_key = EcdsaSha256d.PublicKey.fromSec1(&self.bytes) catch return error.InvalidEncoding;
        const parsed_sig = sig.toStdSignature(EcdsaSha256d) catch return error.InvalidEncoding;
        parsed_sig.verify(message, public_key) catch |err| switch (err) {
            error.SignatureVerificationFailed => return false,
            else => return error.InvalidEncoding,
        };
        return true;
    }

    pub fn verifyDigest256(self: PublicKey, digest: [32]u8, sig: signature.DerSignature) !bool {
        return verifyDigest256Sec1(&self.bytes, digest, sig);
    }

    pub fn verifyDigest256Relaxed(self: PublicKey, digest: [32]u8, der_bytes: []const u8) !bool {
        return verifyDigest256RelaxedSec1(&self.bytes, digest, der_bytes);
    }
};

pub fn verifyDigest256Sec1(sec1: []const u8, digest: [32]u8, sig: signature.DerSignature) !bool {
    const public_key = EcdsaSha256d.PublicKey.fromSec1(sec1) catch return error.InvalidEncoding;
    return verifyDigest256WithParsedKey(public_key, digest, sig);
}

pub fn verifyDigest256RelaxedSec1(sec1: []const u8, digest: [32]u8, der_bytes: []const u8) !bool {
    const public_key = try parseStdPublicKeyRelaxed(sec1);
    return verifyDigest256RelaxedWithParsedKey(public_key, digest, der_bytes);
}

fn verifyDigest256WithParsedKey(
    public_key: EcdsaSha256d.PublicKey,
    digest: [32]u8,
    sig: signature.DerSignature,
) !bool {
    const parsed_sig = sig.toStdSignature(EcdsaSha256d) catch return error.InvalidEncoding;
    return verifyDigest256WithStdlib(public_key, digest, parsed_sig);
}

fn verifyDigest256RelaxedWithParsedKey(
    public_key: EcdsaSha256d.PublicKey,
    digest: [32]u8,
    der_bytes: []const u8,
) !bool {
    const parsed = try parseDerLax(der_bytes);
    // The all-zero signature the node substitutes on overflow never verifies.
    if (std.mem.allEqual(u8, &parsed.r, 0) or std.mem.allEqual(u8, &parsed.s, 0)) return false;
    return verifyDigest256WithStdlib(public_key, digest, .{ .r = parsed.r, .s = parsed.s });
}

fn verifyDigest256WithStdlib(
    public_key: EcdsaSha256d.PublicKey,
    digest: [32]u8,
    parsed_sig: EcdsaSha256d.Signature,
) !bool {
    parsed_sig.verifyPrehashed(digest, public_key) catch |err| switch (err) {
        error.SignatureVerificationFailed => return false,
        else => return error.InvalidEncoding,
    };
    return true;
}

fn parseStdPublicKeyRelaxed(sec1: []const u8) !EcdsaSha256d.PublicKey {
    if (sec1.len == 65 and (sec1[0] == 0x06 or sec1[0] == 0x07)) {
        const y_is_odd = (sec1[64] & 1) != 0;
        const prefix_is_odd = sec1[0] == 0x07;
        if (y_is_odd != prefix_is_odd) return error.InvalidEncoding;

        var uncompressed: [65]u8 = undefined;
        @memcpy(&uncompressed, sec1);
        uncompressed[0] = 0x04;
        return EcdsaSha256d.PublicKey.fromSec1(&uncompressed) catch error.InvalidEncoding;
    }
    return EcdsaSha256d.PublicKey.fromSec1(sec1) catch error.InvalidEncoding;
}

/// R and S as the node's lax DER parser reads them, big-endian.
pub const LaxDerSignature = struct {
    r: [32]u8,
    s: [32]u8,
};

const curve_order_be = [32]u8{
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
};

/// The node's ecdsa_signature_parse_der_lax (bitcoin-sv pubkey.cpp), which
/// CPubKey::Verify and CPubKey::CheckLowS use whatever the script flags are.
/// It accepts long-form and zero-padded length bytes, an unread sequence
/// length, padded or negative integers and bytes after S.
/// `error.InvalidEncoding` where the node's parser returns 0. Where it
/// succeeds but R or S has more than 32 significant bytes or is not below
/// the group order, R and S are both zero (the node's all-zero signature).
pub fn parseDerLax(der: []const u8) Error!LaxDerSignature {
    var pos: usize = 0;

    if (pos == der.len or der[pos] != 0x30) return error.InvalidEncoding;
    pos += 1;
    if (pos == der.len) return error.InvalidEncoding;
    var len_byte: usize = der[pos];
    pos += 1;
    if (len_byte & 0x80 != 0) {
        len_byte -= 0x80;
        if (len_byte > der.len - pos) return error.InvalidEncoding;
        pos += len_byte;
    }

    if (pos == der.len or der[pos] != 0x02) return error.InvalidEncoding;
    pos += 1;
    var r_len = try readLaxDerLength(der, &pos);
    if (r_len > der.len - pos) return error.InvalidEncoding;
    var r_pos = pos;
    pos += r_len;

    if (pos == der.len or der[pos] != 0x02) return error.InvalidEncoding;
    pos += 1;
    var s_len = try readLaxDerLength(der, &pos);
    if (s_len > der.len - pos) return error.InvalidEncoding;
    var s_pos = pos;

    while (r_len > 0 and der[r_pos] == 0) {
        r_len -= 1;
        r_pos += 1;
    }
    while (s_len > 0 and der[s_pos] == 0) {
        s_len -= 1;
        s_pos += 1;
    }

    const zero: LaxDerSignature = .{ .r = @splat(0), .s = @splat(0) };
    if (r_len > 32 or s_len > 32) return zero;
    var out = zero;
    @memcpy(out.r[32 - r_len ..], der[r_pos .. r_pos + r_len]);
    @memcpy(out.s[32 - s_len ..], der[s_pos .. s_pos + s_len]);
    if (std.mem.order(u8, &out.r, &curve_order_be) != .lt or std.mem.order(u8, &out.s, &curve_order_be) != .lt) return zero;
    return out;
}

/// An integer's length in the node's lax parser: short form, or long form
/// with its leading zero bytes skipped and fewer than 8 significant bytes.
fn readLaxDerLength(der: []const u8, pos: *usize) Error!usize {
    if (pos.* == der.len) return error.InvalidEncoding;
    var len_byte: usize = der[pos.*];
    pos.* += 1;
    if (len_byte & 0x80 == 0) return len_byte;
    len_byte -= 0x80;
    if (len_byte > der.len - pos.*) return error.InvalidEncoding;
    while (len_byte > 0 and der[pos.*] == 0) {
        pos.* += 1;
        len_byte -= 1;
    }
    if (len_byte >= @sizeOf(usize)) return error.InvalidEncoding;
    var len: usize = 0;
    while (len_byte > 0) : (len_byte -= 1) {
        len = (len << 8) + der[pos.*];
        pos.* += 1;
    }
    return len;
}

test "public key derivation and sha256 sign/verify roundtrip" {
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const sig = try private_key.signSha256("bsvz");
    const std_secret_key = try EcdsaSha256.SecretKey.fromBytes(key_bytes);
    const std_key_pair = try EcdsaSha256.KeyPair.fromSecretKey(std_secret_key);
    const std_sig = try sig.toStdSignature(EcdsaSha256);

    try std.testing.expectEqualSlices(u8, &std_key_pair.public_key.toCompressedSec1(), &public_key.bytes);
    try std_sig.verify("bsvz", std_key_pair.public_key);

    try std.testing.expect(try public_key.verifySha256("bsvz", sig));
    try std.testing.expect(!(try public_key.verifySha256("wrong", sig)));
}

test "RFC 6979 low-S signatures match go-sdk TestRFC6979 (Trezor and CoreBitcoin vectors)" {
    // go-sdk primitives/ec/signature_test.go TestRFC6979: key, message (signed as SHA-256), the
    // RFC 6979 nonce, the DER signature. The second row's raw s is above n/2.
    const rows = [_]struct { key: []const u8, msg: []const u8, nonce: []const u8, sig: []const u8 }{
        .{ .key = "cca9fbcc1b41e5a95d369eaa6ddcff73b61a4efaa279cfc6567e8daa39cbaf50", .msg = "sample", .nonce = "2df40ca70e639d89528a6b670d9d48d9165fdc0febc0974056bdce192b8e16a3", .sig = "3045022100af340daf02cc15c8d5d08d7735dfe6b98a474ed373bdb5fbecf7571be52b384202205009fb27f37034a9b24b707b7c6b79ca23ddef9e25f7282e8a797efe53a8f124" },
        .{ .key = "0000000000000000000000000000000000000000000000000000000000000001", .msg = "Satoshi Nakamoto", .nonce = "8f8a276c19f4149656b280621e358cce24f5f52542772691ee69063b74f15d15", .sig = "3045022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d802202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5" },
        .{ .key = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", .msg = "Satoshi Nakamoto", .nonce = "33a19b60e25fb6f4435af53a3d42d493644827367e6453928554f43e49aa6f90", .sig = "3045022100fd567d121db66e382991534ada77a6bd3106f0a1098c231e47993447cd6af2d002206b39cd0eb1bc8603e159ef5c20a5c8ad685a45b06ce9bebed3f153d10d93bed5" },
        .{ .key = "f8b8af8ce3c7cca5e300d33939540c10d45ce001b8f252bfbc57ba0342904181", .msg = "Alan Turing", .nonce = "525a82b70e67874398067543fd84c83d30c175fdc45fdeee082fe13b1d7cfdf1", .sig = "304402207063ae83e7f62bbb171798131b4a0564b956930092b33b07b395615d9ec7e15c022058dfcc1e00a35e1572f366ffe34ba0fc47db1e7189759b9fb233c5b05ab388ea" },
        .{ .key = "0000000000000000000000000000000000000000000000000000000000000001", .msg = "All those moments will be lost in time, like tears in rain. Time to die...", .nonce = "38aa22d72376b4dbc472e06c3ba403ee0a394da63fc58d88686c611aba98d6b3", .sig = "30450221008600dbd41e348fe5c9465ab92d23e3db8b98b873beecd930736488696438cb6b0220547fe64427496db33bf66019dacbf0039c04199abb0122918601db38a72cfc21" },
        .{ .key = "e91671c46231f833a6406ccbea0e3e392c76c167bac1cb013f6f1013980455c2", .msg = "There is a computer disease that anybody who works with computers knows about. It's a very serious disease and it interferes completely with the work. The trouble with computers is that you 'play' with them!", .nonce = "1f4b84c23a86a221d233f2521be018d9318639d5b8bbd6374a8a59232d16ad3d", .sig = "3045022100b552edd27580141f3b2a5463048cb7cd3e047b97c9f98076c32dbdf85a68718b0220279fa72dd19bfae05577e06c7c0c1900c371fcd5893f7e1d56a37d30174671f6" },
    };
    for (rows) |row| {
        var key: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, row.key);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(row.msg, &digest, .{});
        var want_nonce: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want_nonce, row.nonce);
        var nonces = Rfc6979.init(key, reduceToScalar(digest).toBytes(.big));
        try std.testing.expectEqualSlices(u8, &want_nonce, &nonces.next());

        var want_sig: [72]u8 = undefined;
        const want = try std.fmt.hexToBytes(&want_sig, row.sig);
        const private_key = try PrivateKey.fromBytes(key);
        try std.testing.expectEqualSlices(u8, want, (try private_key.signDigest256(digest)).asSlice());
        try std.testing.expectEqualSlices(u8, want, (try private_key.signSha256(row.msg)).asSlice());
        try std.testing.expect(try (try private_key.publicKey()).verifySha256(row.msg, try private_key.signSha256(row.msg)));
    }
}

test "relaxed der parser accepts padded integers that strict der rejects" {
    const lax_sig =
        "\x30\x44\x02\x20\x00\x5e\xce\x13\x35\xe7\xf6\x57\xa1\xa1\xf4\x76\xa7\xfb\x5b\xd9\x09\x64\xe8\xa0\x22\x48\x9f\x89\x06\x14\xa0\x4a\xcf\xb7\x34\xc0" ++
        "\x02\x20\x6c\x12\xb8\x29\x4a\x65\x13\xc7\x71\x0e\x8c\x82\xd3\xc2\x3d\x75\xcd\xbf\xe8\x32\x00\xeb\x7e\xfb\x49\x57\x01\x95\x85\x01\xa5\xd6";

    const parsed = try parseDerLax(lax_sig);
    try std.testing.expect(!std.mem.allEqual(u8, &parsed.r, 0));
    try std.testing.expect(!std.mem.allEqual(u8, &parsed.s, 0));
}

test "the lax DER parser follows the node's ecdsa_signature_parse_der_lax" {
    const r: [32]u8 = @splat(0x11);
    const s: [32]u8 = @splat(0x22);
    // Long-form sequence length, long-form zero-padded integer lengths, bytes after S.
    const lax = [_]u8{ 0x30, 0x81, 0x46, 0x02, 0x82, 0x00, 0x20 } ++ r ++ [_]u8{ 0x02, 0x20 } ++ s ++ [_]u8{ 0xde, 0xad };
    const parsed = try parseDerLax(&lax);
    try std.testing.expectEqualSlices(u8, &r, &parsed.r);
    try std.testing.expectEqualSlices(u8, &s, &parsed.s);

    // 33 significant bytes, or a value not below the order, is the all-zero signature.
    const wide = [_]u8{ 0x30, 0x45, 0x02, 0x21, 0x01 } ++ r ++ [_]u8{ 0x02, 0x20 } ++ s;
    const zeroed = try parseDerLax(&wide);
    try std.testing.expect(std.mem.allEqual(u8, &zeroed.r, 0) and std.mem.allEqual(u8, &zeroed.s, 0));
    const at_order = [_]u8{ 0x30, 0x45, 0x02, 0x20 } ++ r ++ [_]u8{ 0x02, 0x21, 0x00 } ++ curve_order_be;
    const zeroed_s = try parseDerLax(&at_order);
    try std.testing.expect(std.mem.allEqual(u8, &zeroed_s.r, 0) and std.mem.allEqual(u8, &zeroed_s.s, 0));

    // Where the node's parser returns 0.
    try std.testing.expectError(error.InvalidEncoding, parseDerLax(&[_]u8{ 0x31, 0x00 }));
    try std.testing.expectError(error.InvalidEncoding, parseDerLax(&[_]u8{ 0x30, 0x06, 0x02, 0x05, 0x01 }));
    try std.testing.expectError(error.InvalidEncoding, parseDerLax(&[_]u8{ 0x30, 0x06, 0x02, 0x88, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 }));
}

test "digest verification helpers match expected truth values" {
    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;

    const private_key = try PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const digest = @as([32]u8, @splat(0x42));
    const wrong_digest = @as([32]u8, @splat(0x24));
    const sig = try private_key.signDigest256(digest);

    try std.testing.expect(try verifyDigest256Sec1(&public_key.bytes, digest, sig));
    try std.testing.expect(!(try verifyDigest256Sec1(&public_key.bytes, wrong_digest, sig)));
    try std.testing.expect(try public_key.verifyDigest256(digest, sig));
    try std.testing.expect(!(try public_key.verifyDigest256(wrong_digest, sig)));
}

test "point sec1 and arithmetic wrap stdlib secp256k1" {
    var scalar_one = @as([32]u8, @splat(0));
    scalar_one[31] = 1;

    var scalar_two = @as([32]u8, @splat(0));
    scalar_two[31] = 2;

    const g = try Point.basePointMul(scalar_one);
    const g2 = try Point.basePointMul(scalar_two);

    try std.testing.expect(!g.isIdentity());
    try std.testing.expect(g.isOnCurve());
    try std.testing.expectEqualSlices(u8, StdPoint.basePoint.toCompressedSec1()[0..], g.toCompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, StdPoint.basePoint.toUncompressedSec1()[0..], g.toUncompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, g2.toCompressedSec1().slice(), g.add(g).toCompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, Point.identity().toCompressedSec1().slice(), g.add(g.negate()).toCompressedSec1().slice());
}

test "point raw64 and public key bridging" {
    var scalar = @as([32]u8, @splat(0));
    scalar[31] = 1;

    const point = try Point.basePointMul(scalar);
    const raw = point.toRaw64();
    const reparsed = try Point.fromRaw64(&raw);
    const public_key = try PublicKey.fromPoint(point);
    const x = point.xBytes32();
    const y = point.yBytes32();

    try std.testing.expectEqualSlices(u8, point.toCompressedSec1().slice(), reparsed.toCompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, &public_key.toCompressedSec1(), point.toCompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, &public_key.toUncompressedSec1(), point.toUncompressedSec1().slice());
    try std.testing.expectEqualSlices(u8, raw[0..32], &x);
    try std.testing.expectEqualSlices(u8, raw[32..64], &y);
    try std.testing.expectEqualSlices(u8, Point.identity().toCompressedSec1().slice(), (try point.mul(@as([32]u8, @splat(0)))).toCompressedSec1().slice());
}

test "point affine/raw/sec1 roundtrips stay aligned" {
    const scalars = [_]u8{ 1, 2, 3, 7, 42 };

    for (scalars) |scalar_value| {
        var scalar = @as([32]u8, @splat(0));
        scalar[31] = scalar_value;

        const point = try Point.basePointMul(scalar);
        const affine = point.affineBytes32();
        const raw = point.toRaw64();

        const from_affine = try Point.fromAffineBytes32(affine.x, affine.y);
        const from_raw = try Point.fromRaw64(&raw);
        const from_compressed = try Point.fromCompressedSec1(point.toCompressedSec1().slice());
        const from_uncompressed = try Point.fromUncompressedSec1(point.toUncompressedSec1().slice());

        try std.testing.expect(point.isOnCurve());
        try std.testing.expectEqualSlices(u8, point.toCompressedSec1().slice(), from_affine.toCompressedSec1().slice());
        try std.testing.expectEqualSlices(u8, point.toCompressedSec1().slice(), from_raw.toCompressedSec1().slice());
        try std.testing.expectEqualSlices(u8, point.toCompressedSec1().slice(), from_compressed.toCompressedSec1().slice());
        try std.testing.expectEqualSlices(u8, point.toCompressedSec1().slice(), from_uncompressed.toCompressedSec1().slice());
        try std.testing.expectEqualSlices(u8, raw[0..32], &affine.x);
        try std.testing.expectEqualSlices(u8, raw[32..64], &affine.y);
        try std.testing.expectEqualSlices(u8, &affine.x, &point.xBytes32());
        try std.testing.expectEqualSlices(u8, &affine.y, &point.yBytes32());
    }
}

test "point identity encodings roundtrip across public helpers" {
    const identity = Point.identity();
    const compressed = identity.toCompressedSec1();
    const uncompressed = identity.toUncompressedSec1();
    const affine = identity.affineBytes32();
    const raw = identity.toRaw64();

    try std.testing.expect(identity.isIdentity());
    try std.testing.expect(identity.isOnCurve());
    try std.testing.expectEqual(@as(usize, 1), compressed.len);
    try std.testing.expectEqual(@as(u8, 0x00), compressed.bytes[0]);
    try std.testing.expectEqual(@as(usize, 1), uncompressed.len);
    try std.testing.expectEqual(@as(u8, 0x00), uncompressed.bytes[0]);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0))), &affine.x);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0))), &affine.y);
    try std.testing.expectEqualSlices(u8, &(@as([64]u8, @splat(0))), &raw);
    try std.testing.expect((try Point.fromCompressedSec1(compressed.slice())).isIdentity());
    try std.testing.expect((try Point.fromUncompressedSec1(uncompressed.slice())).isIdentity());
    try std.testing.expectError(error.InvalidEncoding, Point.fromAffineBytes32(affine.x, affine.y));
    try std.testing.expectError(error.InvalidEncoding, Point.fromRaw64(&raw));
    try std.testing.expectError(error.InvalidEncoding, PublicKey.fromPoint(identity));
}
