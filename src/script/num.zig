//! Script numbers with an i64 fast path and an arbitrary-precision fallback.
const std = @import("std");
const big = std.math.big.int;

/// Errors from script number decoding and arithmetic.
pub const Error = error{
    Overflow,
    InvalidEncoding,
    NonMinimalEncoding,
    OutOfMemory,
};

/// Script number: `small` fits in i64, `big` holds a managed big integer.
pub const ScriptNum = union(enum) {
    small: i64,
    big: big.Managed,

    /// Creates a value from an i64 without allocating.
    pub fn fromInt(value: i64) ScriptNum {
        return .{ .small = value };
    }

    /// Creates a value from an integer of any width, allocating for big values;
    /// caller must `deinit` the result.
    pub fn fromValue(allocator: std.mem.Allocator, value: anytype) !ScriptNum {
        const T = @TypeOf(value);
        switch (@typeInfo(T)) {
            .int, .comptime_int => {
                if (std.math.cast(i64, value)) |small| return .{ .small = small };
                return .{ .big = try big.Managed.initSet(allocator, value) };
            },
            else => {
                if (T == ScriptNum) {
                    return value.clone(allocator);
                }
                @compileError("unsupported ScriptNum source type: " ++ @typeName(T));
            },
        }
    }

    /// Deep-copies the value into `allocator`; caller must `deinit` the copy.
    pub fn clone(self: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return switch (self.*) {
            .small => |value| .{ .small = value },
            .big => |value| .{ .big = try value.cloneWithDifferentAllocator(allocator) },
        };
    }

    /// Releases big-integer storage and resets the value to zero.
    pub fn deinit(self: *ScriptNum) void {
        switch (self.*) {
            .small => {},
            .big => |*value| value.deinit(),
        }
        self.* = .{ .small = 0 };
    }

    /// Decodes a sign-magnitude script number; caller must `deinit` the result.
    pub fn decodeOwned(allocator: std.mem.Allocator, bytes: []const u8) Error!ScriptNum {
        return decodeInternal(allocator, bytes, false);
    }

    /// Like `decodeOwned` but rejects non-minimal encodings.
    pub fn decodeMinimalOwned(allocator: std.mem.Allocator, bytes: []const u8) Error!ScriptNum {
        return decodeInternal(allocator, bytes, true);
    }

    /// Encodes an integer to minimal script-number bytes; caller frees.
    pub fn encode(allocator: std.mem.Allocator, value: anytype) ![]u8 {
        var script_num = try fromValue(allocator, value);
        defer script_num.deinit();
        return script_num.encodeOwned(allocator);
    }

    /// Encodes to minimal script-number bytes; caller frees.
    pub fn encodeOwned(self: *const ScriptNum, allocator: std.mem.Allocator) ![]u8 {
        const negative = self.isNegative();
        const magnitude = try self.magnitudeBytes(allocator);
        defer allocator.free(magnitude);

        if (magnitude.len == 0) return allocator.alloc(u8, 0);

        const needs_extra = (magnitude[magnitude.len - 1] & 0x80) != 0;
        const len = magnitude.len + @intFromBool(needs_extra);
        var out = try allocator.alloc(u8, len);
        @memcpy(out[0..magnitude.len], magnitude);

        if (needs_extra) {
            out[len - 1] = if (negative) 0x80 else 0x00;
        } else if (negative) {
            out[len - 1] |= 0x80;
        }

        return out;
    }

    /// Encodes an integer into exactly `size` bytes; caller frees.
    pub fn num2bin(allocator: std.mem.Allocator, value: anytype, size: usize) ![]u8 {
        var script_num = try fromValue(allocator, value);
        defer script_num.deinit();
        return script_num.num2binOwned(allocator, size);
    }

    /// Encodes into exactly `size` bytes (OP_NUM2BIN semantics); caller frees.
    pub fn num2binOwned(self: *const ScriptNum, allocator: std.mem.Allocator, size: usize) ![]u8 {
        if (size == 0) {
            if (self.isZero()) return allocator.alloc(u8, 0);
            return error.InvalidEncoding;
        }

        const magnitude = try self.magnitudeBytes(allocator);
        defer allocator.free(magnitude);

        if (magnitude.len > size) return error.InvalidEncoding;
        if (magnitude.len == size and magnitude.len != 0 and (magnitude[magnitude.len - 1] & 0x80) != 0) {
            return error.InvalidEncoding;
        }

        var out = try allocator.alloc(u8, size);
        @memset(out, 0);
        @memcpy(out[0..magnitude.len], magnitude);
        if (self.isNegative() and !self.isZero()) out[size - 1] |= 0x80;
        return out;
    }

    /// Decodes script-number bytes (alias of `decodeOwned`); caller must `deinit`.
    pub fn bin2num(allocator: std.mem.Allocator, bytes: []const u8) Error!ScriptNum {
        return decodeOwned(allocator, bytes);
    }

    /// Whether the value is zero.
    pub fn isZero(self: *const ScriptNum) bool {
        return switch (self.*) {
            .small => |value| value == 0,
            .big => |value| value.eqlZero(),
        };
    }

    /// Whether the value is negative (negative zero counts as zero).
    pub fn isNegative(self: *const ScriptNum) bool {
        return switch (self.*) {
            .small => |value| value < 0,
            .big => |value| !value.isPositive() and !value.eqlZero(),
        };
    }

    /// Compares two values across the small/big representations.
    pub fn order(lhs: *const ScriptNum, rhs: *const ScriptNum) std.math.Order {
        return switch (lhs.*) {
            .small => |left_value| switch (rhs.*) {
                .small => |right_value| std.math.order(left_value, right_value),
                .big => |right_value| invertOrder(right_value.toConst().orderAgainstScalar(left_value)),
            },
            .big => |left_value| switch (rhs.*) {
                .small => |right_value| left_value.toConst().orderAgainstScalar(right_value),
                .big => |right_value| left_value.order(right_value),
            },
        };
    }

    /// Numeric equality.
    pub fn eql(lhs: *const ScriptNum, rhs: *const ScriptNum) bool {
        return order(lhs, rhs) == .eq;
    }

    /// Converts to a non-negative stack index, rejecting negatives and overflow.
    pub fn toIndex(self: *const ScriptNum) Error!usize {
        return switch (self.*) {
            .small => |value| blk: {
                if (value < 0) return error.InvalidEncoding;
                break :blk std.math.cast(usize, value) orelse error.Overflow;
            },
            .big => |value| blk: {
                if (!value.isPositive() and !value.eqlZero()) return error.InvalidEncoding;
                break :blk value.toInt(usize) catch return error.Overflow;
            },
        };
    }

    /// Returns the negation; caller must `deinit` the result.
    pub fn negate(self: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return switch (self.*) {
            .small => |value| blk: {
                if (value == std.math.minInt(i64)) {
                    var promoted = try big.Managed.initSet(allocator, value);
                    promoted.negate();
                    break :blk normalizeManaged(promoted);
                }
                break :blk .{ .small = -value };
            },
            .big => |value| blk: {
                var out = try value.cloneWithDifferentAllocator(allocator);
                out.negate();
                break :blk normalizeManaged(out);
            },
        };
    }

    /// Returns the absolute value; caller must `deinit` the result.
    pub fn abs(self: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return switch (self.*) {
            .small => |value| blk: {
                if (value == std.math.minInt(i64)) {
                    var promoted = try big.Managed.initSet(allocator, value);
                    promoted.abs();
                    break :blk normalizeManaged(promoted);
                }
                break :blk .{ .small = if (value < 0) -value else value };
            },
            .big => |value| blk: {
                var out = try value.cloneWithDifferentAllocator(allocator);
                out.abs();
                break :blk normalizeManaged(out);
            },
        };
    }

    /// Returns `lhs + rhs`; caller must `deinit` the result.
    pub fn add(lhs: *const ScriptNum, rhs: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return smallBinaryOp(lhs, rhs, .add, allocator) orelse try bigBinaryOp(lhs, rhs, .add, allocator);
    }

    /// Returns `lhs - rhs`; caller must `deinit` the result.
    pub fn sub(lhs: *const ScriptNum, rhs: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return smallBinaryOp(lhs, rhs, .sub, allocator) orelse try bigBinaryOp(lhs, rhs, .sub, allocator);
    }

    /// Returns `lhs * rhs`; caller must `deinit` the result.
    pub fn mul(lhs: *const ScriptNum, rhs: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return smallBinaryOp(lhs, rhs, .mul, allocator) orelse try bigBinaryOp(lhs, rhs, .mul, allocator);
    }

    /// Returns `lhs / rhs` truncated toward zero; caller must `deinit` the result.
    pub fn divTrunc(lhs: *const ScriptNum, rhs: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return smallBinaryOp(lhs, rhs, .div_trunc, allocator) orelse try bigBinaryOp(lhs, rhs, .div_trunc, allocator);
    }

    /// Returns the truncated remainder of `lhs / rhs`; caller must `deinit`.
    pub fn mod(lhs: *const ScriptNum, rhs: *const ScriptNum, allocator: std.mem.Allocator) !ScriptNum {
        return smallBinaryOp(lhs, rhs, .mod_trunc, allocator) orelse try bigBinaryOp(lhs, rhs, .mod_trunc, allocator);
    }

    /// OP_LSHIFTNUM: sign-preserving left shift. `shift` must be >= 0 (caller
    /// checks). Result must serialize to at most `max_len` bytes.
    pub fn shiftLeftNum(self: *const ScriptNum, shift: *const ScriptNum, allocator: std.mem.Allocator, max_len: usize) Error!ScriptNum {
        return switch (self.*) {
            .small => |value| blk: {
                const shift_small = switch (shift.*) {
                    .small => |shift_value| shift_value,
                    // A big shift count applied to an i64 value: any non-zero
                    // value overflows, zero stays zero.
                    .big => {
                        if (value == 0) break :blk .{ .small = 0 };
                        return error.Overflow;
                    },
                };
                if (shift_small < 0) return error.InvalidEncoding;

                if (shift_small >= 64) {
                    if (value != 0) return error.Overflow;
                    break :blk .{ .small = 0 };
                }
                const shift_amount: u6 = @intCast(shift_small);
                if (value < 0) {
                    // Overflow iff value < minInt(i64) / 2^shift.
                    if (shift_amount == 63) {
                        if (value < -1) return error.Overflow;
                    } else {
                        const denominator = std.math.shl(i64, 1, shift_amount);
                        if (value < @divTrunc(std.math.minInt(i64), denominator)) return error.Overflow;
                    }
                } else {
                    const limit: i64 = std.math.shr(i64, std.math.maxInt(i64), shift_amount);
                    if (value > limit) return error.Overflow;
                }

                const shifted = std.math.shl(i64, value, shift_amount);
                if (shifted != 0 and encodedLenAbs(shifted) > max_len) return error.Overflow;
                break :blk .{ .small = shifted };
            },
            .big => |value| blk: {
                const shift_small: i64 = switch (shift.*) {
                    .small => |shift_value| shift_value,
                    .big => |shift_value| blk_big: {
                        // Shift counts beyond a sane bound make the result
                        // exceed any finite length cap.
                        if (!shift_value.fits(i64)) return error.Overflow;
                        const as_int = shift_value.toInt(i64) catch return error.Overflow;
                        if (as_int >= (1 << 48)) return error.Overflow;
                        break :blk_big as_int;
                    },
                };
                if (shift_small < 0) return error.InvalidEncoding;
                if (shift_small >= (1 << 48)) return error.Overflow;

                // Pre-check: current serialized size + shift/8 bytes must fit.
                const current_len = (value.bitCountAbs() + 7) / 8 + @intFromBool(!value.isPositive());
                const shift_bytes: usize = @intCast(@divTrunc(shift_small, 8));
                if (current_len + shift_bytes > max_len) return error.Overflow;

                var out = try value.cloneWithDifferentAllocator(allocator);
                errdefer out.deinit();
                try shiftBigLeft(&out, @intCast(shift_small));
                const out_len = scriptNumLenOfBig(&out);
                if (out_len > max_len) return error.Overflow;
                break :blk normalizeManaged(out);
            },
        };
    }

    /// OP_RSHIFTNUM: sign-preserving right shift, truncating toward zero
    /// (-5 >> 1 == -2). `shift` must be >= 0 (caller checks).
    pub fn shiftRightNum(self: *const ScriptNum, shift: *const ScriptNum, allocator: std.mem.Allocator) Error!ScriptNum {
        return switch (self.*) {
            .small => |value| blk: {
                const shift_small = switch (shift.*) {
                    .small => |shift_value| shift_value,
                    .big => break :blk .{ .small = 0 },
                };
                if (shift_small < 0) return error.InvalidEncoding;

                if (shift_small >= 64) break :blk .{ .small = 0 };
                const shift_amount: u6 = @intCast(shift_small);

                if (value >= 0) break :blk .{ .small = value >> shift_amount };
                if (value == std.math.minInt(i64)) break :blk .{ .small = value >> shift_amount };
                // Division semantics (truncate toward zero) for negatives.
                break :blk .{ .small = -((-value) >> shift_amount) };
            },
            .big => |value| blk: {
                const shift_small = switch (shift.*) {
                    .small => |shift_value| shift_value,
                    .big => break :blk .{ .small = 0 },
                };
                if (shift_small < 0) return error.InvalidEncoding;
                if (shift_small >= (1 << 48)) break :blk .{ .small = 0 };

                var out = try value.cloneWithDifferentAllocator(allocator);
                errdefer out.deinit();
                shiftBigRight(&out, @intCast(shift_small));
                break :blk normalizeManaged(out);
            },
        };
    }

    fn decodeInternal(allocator: std.mem.Allocator, bytes: []const u8, require_minimal: bool) Error!ScriptNum {
        if (bytes.len == 0) return .{ .small = 0 };
        if (require_minimal and !isMinimallyEncoded(bytes)) return error.NonMinimalEncoding;

        const last = bytes.len - 1;
        const negative = (bytes[last] & 0x80) != 0;
        const magnitude_zero = blk: {
            for (bytes, 0..) |byte, index| {
                const part: u8 = if (index == last) (byte & 0x7f) else byte;
                if (part != 0) break :blk false;
            }
            break :blk true;
        };
        if (magnitude_zero) return .{ .small = 0 };

        if (bytes.len <= 8) {
            var magnitude: u64 = 0;
            for (bytes, 0..) |byte, index| {
                const part: u8 = if (index == last) (byte & 0x7f) else byte;
                magnitude |= @as(u64, part) << @intCast(index * 8);
            }

            if (!negative) {
                if (std.math.cast(i64, magnitude)) |small| return .{ .small = small };
            } else {
                if (magnitude <= @as(u64, std.math.maxInt(i64))) {
                    return .{ .small = -@as(i64, @intCast(magnitude)) };
                }
            }
        }

        const magnitude_bytes = try allocator.dupe(u8, bytes);
        defer allocator.free(magnitude_bytes);
        magnitude_bytes[last] &= 0x7f;

        var managed = try big.Managed.init(allocator);
        errdefer managed.deinit();
        try managed.ensureCapacity(big.calcTwosCompLimbCount(magnitude_bytes.len * 8));
        var mutable = managed.toMutable();
        mutable.readTwosComplement(magnitude_bytes, magnitude_bytes.len * 8, .little, .unsigned);
        managed.setMetadata(mutable.positive, mutable.len);
        if (negative) managed.negate();
        return normalizeManaged(managed);
    }

    fn magnitudeBytes(self: *const ScriptNum, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.*) {
            .small => |value| encodeMagnitudeSmall(allocator, value),
            .big => |value| encodeMagnitudeBig(allocator, value),
        };
    }

    fn normalizeManaged(managed: big.Managed) !ScriptNum {
        if (managed.eqlZero()) {
            var tmp = managed;
            tmp.deinit();
            return .{ .small = 0 };
        }
        if (managed.fits(i64)) {
            const value = managed.toInt(i64) catch unreachable;
            var tmp = managed;
            tmp.deinit();
            return .{ .small = value };
        }
        return .{ .big = managed };
    }

    fn encodeMagnitudeSmall(allocator: std.mem.Allocator, value: i64) ![]u8 {
        if (value == 0) return allocator.alloc(u8, 0);

        const magnitude_value: u128 = if (value < 0)
            @as(u128, @intCast(-@as(i128, value)))
        else
            @as(u128, @intCast(value));
        return encodeMagnitudeUnsigned(allocator, magnitude_value);
    }

    fn encodeMagnitudeUnsigned(allocator: std.mem.Allocator, magnitude_value: u128) ![]u8 {
        var magnitude = magnitude_value;
        var tmp: [16]u8 = @as([16]u8, @splat(0));
        var len: usize = 0;
        while (magnitude != 0) {
            tmp[len] = @truncate(magnitude & 0xff);
            magnitude >>= 8;
            len += 1;
        }

        const out = try allocator.alloc(u8, len);
        @memcpy(out, tmp[0..len]);
        return out;
    }

    fn encodeMagnitudeBig(allocator: std.mem.Allocator, value: big.Managed) ![]u8 {
        if (value.eqlZero()) return allocator.alloc(u8, 0);

        var abs_value = try value.cloneWithDifferentAllocator(allocator);
        defer abs_value.deinit();
        abs_value.abs();

        const byte_len = @max((abs_value.bitCountAbs() + 7) / 8, 1);
        const out = try allocator.alloc(u8, byte_len);
        @memset(out, 0);
        abs_value.toConst().writeTwosComplement(out, .little);
        return out;
    }

    fn isMinimallyEncoded(bytes: []const u8) bool {
        if (bytes.len == 0) return true;
        if ((bytes[bytes.len - 1] & 0x7f) != 0) return true;
        if (bytes.len == 1) return false;
        return (bytes[bytes.len - 2] & 0x80) != 0;
    }

    const BinaryOp = enum {
        add,
        sub,
        mul,
        div_trunc,
        mod_trunc,
    };

    fn smallBinaryOp(lhs: *const ScriptNum, rhs: *const ScriptNum, op: BinaryOp, allocator: std.mem.Allocator) ?ScriptNum {
        _ = allocator;
        const left = switch (lhs.*) {
            .small => |value| value,
            .big => return null,
        };
        const right = switch (rhs.*) {
            .small => |value| value,
            .big => return null,
        };

        return switch (op) {
            .add => blk: {
                const result = @addWithOverflow(left, right);
                if (result[1] != 0) return null;
                break :blk .{ .small = result[0] };
            },
            .sub => blk: {
                const result = @subWithOverflow(left, right);
                if (result[1] != 0) return null;
                break :blk .{ .small = result[0] };
            },
            .mul => blk: {
                const result = @mulWithOverflow(left, right);
                if (result[1] != 0) return null;
                break :blk .{ .small = result[0] };
            },
            .div_trunc => blk: {
                if (right == 0) return null;
                // minInt / -1 overflows i64; fall back to the big-int path.
                if (left == std.math.minInt(i64) and right == -1) return null;
                break :blk .{ .small = @divTrunc(left, right) };
            },
            .mod_trunc => blk: {
                if (right == 0) return null;
                // minInt % -1 overflows i64; fall back to the big-int path.
                if (left == std.math.minInt(i64) and right == -1) return null;
                break :blk .{ .small = @rem(left, right) };
            },
        };
    }

    fn bigBinaryOp(lhs: *const ScriptNum, rhs: *const ScriptNum, op: BinaryOp, allocator: std.mem.Allocator) !ScriptNum {
        var left = try lhs.toManaged(allocator);
        defer left.deinit();
        var right = try rhs.toManaged(allocator);
        defer right.deinit();

        if (right.eqlZero() and (op == .div_trunc or op == .mod_trunc)) return error.InvalidEncoding;

        var result = try big.Managed.init(allocator);
        errdefer result.deinit();

        switch (op) {
            .add => try result.add(&left, &right),
            .sub => try result.sub(&left, &right),
            .mul => try result.mul(&left, &right),
            .div_trunc => {
                var remainder = try big.Managed.init(allocator);
                defer remainder.deinit();
                try result.divTrunc(&remainder, &left, &right);
            },
            .mod_trunc => {
                var quotient = try big.Managed.init(allocator);
                defer quotient.deinit();
                try quotient.divTrunc(&result, &left, &right);
            },
        }

        return normalizeManaged(result);
    }

    fn toManaged(self: *const ScriptNum, allocator: std.mem.Allocator) !big.Managed {
        return switch (self.*) {
            .small => |value| big.Managed.initSet(allocator, value),
            .big => |value| value.cloneWithDifferentAllocator(allocator),
        };
    }

    fn invertOrder(ord: std.math.Order) std.math.Order {
        return switch (ord) {
            .lt => .gt,
            .eq => .eq,
            .gt => .lt,
        };
    }
};

/// Serialized length (sign-magnitude, minimal) of an i64 in bytes.
fn encodedLenAbs(value: i64) usize {
    const magnitude: u64 = @intCast(if (value < 0) -@as(i128, value) else @as(i128, value));
    if (magnitude == 0) return 0;
    const bits = 64 - @clz(magnitude);
    var len = (bits + 7) / 8;
    // Extra sign byte when the last magnitude byte would set the sign bit.
    if (bits % 8 == 0) len += 1;
    return len;
}

/// Serialized script-number length of a big.int value (magnitude bytes plus
/// a possible sign byte).
fn scriptNumLenOfBig(value: *const big.Managed) usize {
    const abs_bits = value.bitCountAbs();
    if (abs_bits == 0) return 0;
    const len = (abs_bits + 7) / 8;
    // When the magnitude exactly fills the last byte's high bit, the sign
    // needs its own byte.
    if (abs_bits % 8 == 0) return len + 1;
    return len;
}

/// Left-shift a managed big int by `n` bits in place. std.math.big keeps
/// sign-magnitude here (shiftLeft operates on limbs), which matches the
/// node's BN_lshift semantics (sign preserved, magnitude scaled).
fn shiftBigLeft(value: *big.Managed, n: usize) Error!void {
    if (n == 0 or value.eqlZero()) return;
    var shifted = try value.clone();
    defer shifted.deinit();
    try value.shiftLeft(&shifted, n);
}

/// Right-shift a managed big int by `n` bits in place, truncating toward
/// zero (matches BN_rshift on the magnitude with the sign kept: -5 >> 1 = -2).
fn shiftBigRight(value: *big.Managed, n: usize) void {
    if (n == 0 or value.eqlZero()) return;
    const negative = !value.isPositive();
    value.abs();
    var mutable = value.toMutable();
    mutable.shiftRight(mutable.toConst(), n);
    // magnitude shift can only shrink; same limb capacity suffices
    value.setMetadata(mutable.positive, mutable.len);
    if (negative) value.negate();
}

test "script num roundtrip for positive and negative values" {
    const allocator = std.testing.allocator;

    for ([_]i64{
        0,
        1,
        -1,
        16,
        -16,
        17,
        -17,
        127,
        -127,
        128,
        -128,
        255,
        -255,
        256,
        -256,
        32767,
        -32767,
        32768,
        -32768,
        std.math.maxInt(i32),
        std.math.minInt(i32),
    }) |value| {
        const encoded = try ScriptNum.encode(allocator, value);
        defer allocator.free(encoded);

        var decoded = try ScriptNum.decodeOwned(allocator, encoded);
        defer decoded.deinit();
        try std.testing.expect(decoded.eql(&ScriptNum.fromInt(value)));

        var decoded_min = try ScriptNum.decodeMinimalOwned(allocator, encoded);
        defer decoded_min.deinit();
        try std.testing.expect(decoded_min.eql(&ScriptNum.fromInt(value)));
    }
}

test "script num promotes large values beyond i64" {
    const allocator = std.testing.allocator;
    const encoded = &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x01 };

    var decoded = try ScriptNum.decodeOwned(allocator, encoded);
    defer decoded.deinit();

    switch (decoded) {
        .small => return error.TestUnexpectedResult,
        .big => {},
    }

    const roundtrip = try decoded.encodeOwned(allocator);
    defer allocator.free(roundtrip);
    try std.testing.expectEqualSlices(u8, encoded, roundtrip);
}

test "num2bin and bin2num roundtrip" {
    const allocator = std.testing.allocator;
    const encoded = try ScriptNum.num2bin(allocator, 300, 2);
    defer allocator.free(encoded);

    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x2c, 0x01 }, encoded);
    var decoded = try ScriptNum.bin2num(allocator, encoded);
    defer decoded.deinit();
    try std.testing.expect(decoded.eql(&ScriptNum.fromInt(300)));
}

test "num2bin keeps the sign bit in the final byte" {
    const allocator = std.testing.allocator;
    const encoded = try ScriptNum.num2bin(allocator, -1, 2);
    defer allocator.free(encoded);

    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x80 }, encoded);
}

test "decodeMinimal rejects negative zero" {
    try std.testing.expectError(error.NonMinimalEncoding, ScriptNum.decodeMinimalOwned(std.testing.allocator, &[_]u8{0x80}));
}

test "decodeMinimal rejects redundant sign padding" {
    try std.testing.expectError(error.NonMinimalEncoding, ScriptNum.decodeMinimalOwned(std.testing.allocator, &[_]u8{ 0x01, 0x00 }));
    try std.testing.expectError(error.NonMinimalEncoding, ScriptNum.decodeMinimalOwned(std.testing.allocator, &[_]u8{ 0x01, 0x80 }));
}

test "num2bin rejects undersized non-zero encodings" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidEncoding, ScriptNum.num2bin(allocator, 128, 1));
    try std.testing.expectError(error.InvalidEncoding, ScriptNum.num2bin(allocator, -128, 1));
}

test "num2bin and bin2num match representative go-sdk operation semantics" {
    const allocator = std.testing.allocator;

    {
        const encoded = try ScriptNum.num2bin(allocator, 0, 0);
        defer allocator.free(encoded);
        try std.testing.expectEqualSlices(u8, &.{}, encoded);
    }

    {
        const encoded = try ScriptNum.num2bin(allocator, -1, 2);
        defer allocator.free(encoded);
        try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x80 }, encoded);
    }

    {
        const encoded = try ScriptNum.num2bin(allocator, 128, 2);
        defer allocator.free(encoded);
        try std.testing.expectEqualSlices(u8, &.{ 0x80, 0x00 }, encoded);
    }

    {
        var decoded = try ScriptNum.bin2num(allocator, &.{0x80});
        defer decoded.deinit();
        try std.testing.expect(decoded.isZero());
        const reencoded = try decoded.encodeOwned(allocator);
        defer allocator.free(reencoded);
        try std.testing.expectEqualSlices(u8, &.{}, reencoded);
    }

    {
        var decoded = try ScriptNum.bin2num(allocator, &.{ 0x01, 0x00 });
        defer decoded.deinit();
        const reencoded = try decoded.encodeOwned(allocator);
        defer allocator.free(reencoded);
        try std.testing.expectEqualSlices(u8, &.{0x01}, reencoded);
    }

    {
        var decoded = try ScriptNum.bin2num(allocator, &.{ 0x01, 0x80 });
        defer decoded.deinit();
        const reencoded = try decoded.encodeOwned(allocator);
        defer allocator.free(reencoded);
        try std.testing.expectEqualSlices(u8, &.{0x81}, reencoded);
    }
}

test "script num matches representative go-sdk encode/decode vectors" {
    const allocator = std.testing.allocator;

    const Case = struct {
        value: i128,
        encoded: []const u8,
    };

    const cases = [_]Case{
        .{ .value = 0, .encoded = &.{} },
        .{ .value = 1, .encoded = &.{0x01} },
        .{ .value = -1, .encoded = &.{0x81} },
        .{ .value = 127, .encoded = &.{0x7f} },
        .{ .value = -127, .encoded = &.{0xff} },
        .{ .value = 128, .encoded = &.{ 0x80, 0x00 } },
        .{ .value = -128, .encoded = &.{ 0x80, 0x80 } },
        .{ .value = 129, .encoded = &.{ 0x81, 0x00 } },
        .{ .value = -129, .encoded = &.{ 0x81, 0x80 } },
        .{ .value = 32767, .encoded = &.{ 0xff, 0x7f } },
        .{ .value = -32767, .encoded = &.{ 0xff, 0xff } },
        .{ .value = 32768, .encoded = &.{ 0x00, 0x80, 0x00 } },
        .{ .value = -32768, .encoded = &.{ 0x00, 0x80, 0x80 } },
        .{ .value = 2147483647, .encoded = &.{ 0xff, 0xff, 0xff, 0x7f } },
        .{ .value = -2147483647, .encoded = &.{ 0xff, 0xff, 0xff, 0xff } },
        .{ .value = 2147483648, .encoded = &.{ 0x00, 0x00, 0x00, 0x80, 0x00 } },
        .{ .value = -2147483648, .encoded = &.{ 0x00, 0x00, 0x00, 0x80, 0x80 } },
        .{ .value = 4294967296, .encoded = &.{ 0x00, 0x00, 0x00, 0x00, 0x01 } },
        .{ .value = -4294967296, .encoded = &.{ 0x00, 0x00, 0x00, 0x00, 0x81 } },
    };

    inline for (cases) |case| {
        const encoded = try ScriptNum.encode(allocator, case.value);
        defer allocator.free(encoded);
        try std.testing.expectEqualSlices(u8, case.encoded, encoded);

        var decoded = try ScriptNum.decodeOwned(allocator, case.encoded);
        defer decoded.deinit();
        var expected = try ScriptNum.fromValue(allocator, case.value);
        defer expected.deinit();
        try std.testing.expect(decoded.eql(&expected));

        var decoded_min = try ScriptNum.decodeMinimalOwned(allocator, case.encoded);
        defer decoded_min.deinit();
        try std.testing.expect(decoded_min.eql(&expected));
    }
}

test "script num mod matches representative go-sdk negative remainder vectors" {
    const allocator = std.testing.allocator;

    const Case = struct {
        left: i64,
        right: i64,
        expected: i64,
    };

    const cases = [_]Case{
        .{ .left = -71, .right = 13, .expected = -6 },
        .{ .left = -110, .right = -31, .expected = -17 },
        .{ .left = 2147483647, .right = -123, .expected = 79 },
        .{ .left = -2147483647, .right = 123, .expected = -79 },
    };

    inline for (cases) |case| {
        var lhs = ScriptNum.fromInt(case.left);
        defer lhs.deinit();
        var rhs = ScriptNum.fromInt(case.right);
        defer rhs.deinit();
        var out = try lhs.mod(&rhs, allocator);
        defer out.deinit();
        try std.testing.expect(out.eql(&ScriptNum.fromInt(case.expected)));
    }
}

test "script num div and mod of minInt by -1 fall back to big-int path" {
    const allocator = std.testing.allocator;

    var min = ScriptNum.fromInt(std.math.minInt(i64));
    defer min.deinit();
    var minus_one = ScriptNum.fromInt(-1);
    defer minus_one.deinit();

    var quotient = try min.divTrunc(&minus_one, allocator);
    defer quotient.deinit();
    var expected_quotient = try ScriptNum.fromValue(allocator, @as(u64, 1) << 63);
    defer expected_quotient.deinit();
    try std.testing.expect(quotient.eql(&expected_quotient));

    var remainder = try min.mod(&minus_one, allocator);
    defer remainder.deinit();
    try std.testing.expect(remainder.isZero());
}
