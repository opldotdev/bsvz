//! 80-byte Bitcoin block header: parse, serialize, hash, proof-of-work
//! target check and merkle root validation against a MerklePath.
//!
//! Hashes are stored in wire (internal) byte order, like the rest of the
//! library's `Hash256`; display order is the reverse.

const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const primitives = @import("../primitives/lib.zig");
const MerklePath = @import("merkle_path.zig").MerklePath;

/// An 80-byte Bitcoin block header; integer fields are little-endian on the wire.
pub const BlockHeader = struct {
    version: i32,
    previous_block: crypto.Hash256,
    merkle_root: crypto.Hash256,
    timestamp: u32,
    bits: u32,
    nonce: u32,

    /// Size of a serialized header in bytes.
    pub const serialized_len: usize = 80;

    /// Parse a header from `bytes`; trailing bytes are ignored.
    /// Returns `error.EndOfStream` when fewer than 80 bytes are available.
    pub fn parse(bytes: []const u8) !BlockHeader {
        if (bytes.len < serialized_len) return error.EndOfStream;
        return .{
            .version = std.mem.readInt(i32, bytes[0..4], .little),
            .previous_block = .{ .bytes = bytes[4..36].* },
            .merkle_root = .{ .bytes = bytes[36..68].* },
            .timestamp = std.mem.readInt(u32, bytes[68..72], .little),
            .bits = std.mem.readInt(u32, bytes[72..76], .little),
            .nonce = std.mem.readInt(u32, bytes[76..80], .little),
        };
    }

    /// Serialize to the canonical 80-byte wire format.
    pub fn serialize(self: BlockHeader) [serialized_len]u8 {
        var out: [serialized_len]u8 = undefined;
        std.mem.writeInt(i32, out[0..4], self.version, .little);
        @memcpy(out[4..36], &self.previous_block.bytes);
        @memcpy(out[36..68], &self.merkle_root.bytes);
        std.mem.writeInt(u32, out[68..72], self.timestamp, .little);
        std.mem.writeInt(u32, out[72..76], self.bits, .little);
        std.mem.writeInt(u32, out[76..80], self.nonce, .little);
        return out;
    }

    /// Double-SHA256 of the serialized header (wire order).
    pub fn hash(self: BlockHeader) crypto.Hash256 {
        const raw = self.serialize();
        return crypto.hash.hash256(&raw);
    }

    /// Proof-of-work target decoded from the compact `bits` field.
    /// Null when the encoding is negative, zero or overflows 256 bits.
    pub fn target(self: BlockHeader) ?u256 {
        const exponent: u32 = self.bits >> 24;
        const mantissa: u32 = self.bits & 0x007f_ffff;
        if ((self.bits & 0x0080_0000) != 0) return null; // negative target
        if (mantissa == 0) return null;

        if (exponent <= 3) {
            const shift: u5 = @intCast(8 * (3 - exponent));
            return @as(u256, mantissa) >> shift;
        }

        const shift_u32: u32 = 8 * (exponent - 3);
        if (shift_u32 >= 256) return null;
        const shift: u8 = @intCast(shift_u32);
        const shifted = @as(u256, mantissa) << shift;
        if (shifted >> shift != mantissa) return null;
        return shifted;
    }

    /// True when the header hash meets the target (hash is compared as a
    /// little-endian 256-bit integer, as the node does).
    pub fn powValid(self: BlockHeader) bool {
        const limit = self.target() orelse return false;
        const h = self.hash();
        return std.mem.readInt(u256, &h.bytes, .little) <= limit;
    }

    /// Check that `path` proves a transaction whose merkle root is this
    /// header's merkle root. `txid` null picks the first hashed leaf.
    pub fn validateMerkleRoot(
        self: BlockHeader,
        allocator: std.mem.Allocator,
        path: *const MerklePath,
        txid: ?crypto.Hash256,
    ) !bool {
        const root = try path.computeRoot(allocator, txid);
        return std.mem.eql(u8, &root.bytes, &self.merkle_root.bytes);
    }
};

const genesis_header_hex = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
const genesis_hash_display = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
const genesis_coinbase_display = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

test "block header parses genesis and validates hash, PoW and merkle root" {
    const allocator = std.testing.allocator;

    const raw = try primitives.hex.decode(allocator, genesis_header_hex);
    defer allocator.free(raw);

    const header = try BlockHeader.parse(raw);
    try std.testing.expectEqual(@as(i32, 1), header.version);
    try std.testing.expectEqual(@as(u32, 1_231_006_505), header.timestamp);
    try std.testing.expectEqual(@as(u32, 0x1d00ffff), header.bits);
    try std.testing.expectEqual(@as(u32, 2_083_236_893), header.nonce);

    const roundtrip = header.serialize();
    try std.testing.expectEqualSlices(u8, raw, &roundtrip);

    const expected_hash = try primitives.chainhash.Hash.fromHex(genesis_hash_display);
    const actual_hash = header.hash();
    try std.testing.expectEqualSlices(u8, &expected_hash.bytes, &actual_hash.bytes);

    try std.testing.expect(header.powValid());
    try std.testing.expectEqual(@as(u256, 0xffff) << 208, header.target().?);

    const coinbase = try primitives.chainhash.Hash.fromHex(genesis_coinbase_display);
    const coinbase_hash = crypto.Hash256{ .bytes = coinbase.bytes };
    var path = MerklePath{
        .block_height = 0,
        .path = try allocator.alloc([]@import("merkle_path.zig").PathElement, 1),
    };
    defer path.deinit(allocator);
    path.path[0] = try allocator.alloc(@import("merkle_path.zig").PathElement, 1);
    path.path[0][0] = .{ .offset = 0, .hash = coinbase_hash, .txid = true };

    try std.testing.expect(try header.validateMerkleRoot(allocator, &path, coinbase_hash));
}

test "block header rejects invalid compact targets" {
    const header = BlockHeader{
        .version = 1,
        .previous_block = crypto.Hash256.zero(),
        .merkle_root = crypto.Hash256.zero(),
        .timestamp = 0,
        .bits = 0x1d80ffff, // negative
        .nonce = 0,
    };
    try std.testing.expectEqual(@as(?u256, null), header.target());
    try std.testing.expect(!header.powValid());

    const zero_mantissa = BlockHeader{
        .version = 1,
        .previous_block = crypto.Hash256.zero(),
        .merkle_root = crypto.Hash256.zero(),
        .timestamp = 0,
        .bits = 0x1d000000,
        .nonce = 0,
    };
    try std.testing.expectEqual(@as(?u256, null), zero_mantissa.target());
}
