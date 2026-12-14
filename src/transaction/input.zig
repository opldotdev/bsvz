const std = @import("std");
const Script = @import("../script/script.zig").Script;
const OutPoint = @import("outpoint.zig").OutPoint;
const Output = @import("output.zig").Output;

pub const Input = struct {
    previous_outpoint: OutPoint,
    unlocking_script: Script,
    sequence: u32,
    source_output: ?Output = null,
    /// Non-owning ancestry link hydrated by higher-level containers such as
    /// BEEF. It is only valid while the owner that hydrated it stays alive
    /// and its storage is not moved.
    source_transaction: ?*const anyopaque = null,

    pub fn empty() Input {
        return .{
            .previous_outpoint = .{
                .txid = .zero(),
                .index = 0,
            },
            .unlocking_script = Script.empty(),
            .sequence = 0,
            .source_output = null,
            .source_transaction = null,
        };
    }

    pub fn clone(self: Input, allocator: std.mem.Allocator) !Input {
        return .{
            .previous_outpoint = self.previous_outpoint,
            .unlocking_script = try self.unlocking_script.clone(allocator),
            .sequence = self.sequence,
            .source_output = if (self.source_output) |source_output|
                try source_output.clone(allocator)
            else
                null,
            .source_transaction = null,
        };
    }

    pub fn shallowClone(self: Input, allocator: std.mem.Allocator) !Input {
        return self.clone(allocator);
    }

    pub fn deinit(self: *Input, allocator: std.mem.Allocator) void {
        self.unlocking_script.deinit(allocator);
        if (self.source_output) |*source_output| source_output.deinit(allocator);
        self.* = Input.empty();
    }
};

test "input clone duplicates owned scripts and detaches source transaction" {
    const allocator = std.testing.allocator;
    var marker: u8 = 0;

    var input = Input.empty();
    defer input.deinit(allocator);
    input.previous_outpoint = .{
        .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
        .index = 7,
    };
    input.unlocking_script = try Script.init(&[_]u8{ 0x51, 0x52 }).clone(allocator);
    input.sequence = 0xffff_fffe;
    input.source_output = .{
        .satoshis = 1234,
        .locking_script = try Script.init(&[_]u8{ 0x76, 0xa9 }).clone(allocator),
    };
    input.source_transaction = @ptrCast(&marker);

    var cloned = try input.clone(allocator);
    defer cloned.deinit(allocator);

    try std.testing.expect(cloned.source_transaction == null);
    try std.testing.expectEqual(input.sequence, cloned.sequence);
    try std.testing.expectEqualDeep(input.previous_outpoint, cloned.previous_outpoint);

    try std.testing.expect(cloned.unlocking_script.owned);
    try std.testing.expectEqualSlices(u8, input.unlocking_script.bytes, cloned.unlocking_script.bytes);
    try std.testing.expect(input.unlocking_script.bytes.ptr != cloned.unlocking_script.bytes.ptr);

    try std.testing.expect(cloned.source_output != null);
    try std.testing.expectEqual(@as(i64, 1234), cloned.source_output.?.satoshis);
    try std.testing.expect(cloned.source_output.?.locking_script.owned);
    try std.testing.expectEqualSlices(
        u8,
        input.source_output.?.locking_script.bytes,
        cloned.source_output.?.locking_script.bytes,
    );
    try std.testing.expect(
        input.source_output.?.locking_script.bytes.ptr != cloned.source_output.?.locking_script.bytes.ptr,
    );
}

test "input shallowClone returns an independent copy without ancestry" {
    const allocator = std.testing.allocator;
    var marker: u8 = 0;

    var input = Input.empty();
    defer input.deinit(allocator);
    input.unlocking_script = try Script.init(&[_]u8{0x6a}).clone(allocator);
    input.sequence = 1;
    input.source_transaction = @ptrCast(&marker);

    var shallow = try input.shallowClone(allocator);
    defer shallow.deinit(allocator);

    try std.testing.expect(shallow.source_transaction == null);
    try std.testing.expectEqual(input.sequence, shallow.sequence);
    try std.testing.expectEqualSlices(u8, input.unlocking_script.bytes, shallow.unlocking_script.bytes);
    try std.testing.expect(input.unlocking_script.bytes.ptr != shallow.unlocking_script.bytes.ptr);
}

test "input deinit releases owned storage and resets to empty" {
    const allocator = std.testing.allocator;

    var input = Input.empty();
    input.unlocking_script = try Script.init(&[_]u8{ 0x51, 0x52, 0x53 }).clone(allocator);
    input.sequence = 42;
    input.source_output = .{
        .satoshis = 9,
        .locking_script = try Script.init(&[_]u8{0x6a}).clone(allocator),
    };

    input.deinit(allocator);

    try std.testing.expect(input.unlocking_script.isEmpty());
    try std.testing.expect(input.source_output == null);
    try std.testing.expect(input.source_transaction == null);
    try std.testing.expectEqual(@as(u32, 0), input.sequence);
    try std.testing.expectEqualDeep(Input.empty(), input);
}

test "input deinit leaves borrowed script bytes untouched" {
    const allocator = std.testing.allocator;
    const borrowed = [_]u8{ 0x51, 0x52 };

    var input = Input.empty();
    input.unlocking_script = Script.init(&borrowed);

    input.deinit(allocator);

    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x51, 0x52 }, &borrowed);
}
