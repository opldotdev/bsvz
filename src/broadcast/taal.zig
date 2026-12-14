//! TAAL broadcast API client.

const std = @import("std");
const transaction = @import("../transaction/lib.zig");
const types = @import("types.zig");
const http_post = @import("http_post.zig");
const helpers = @import("helpers.zig");

/// TAAL broadcaster; `api_key` is sent verbatim in the Authorization header.
pub const TAALBroadcast = struct {
    api_key: []const u8 = "",

    /// Broadcast `tx` to TAAL and map the response to a `BroadcastResult`.
    pub fn broadcast(
        self: TAALBroadcast,
        allocator: std.mem.Allocator,
        io: std.Io,
        tx: *const transaction.Transaction,
    ) !types.BroadcastResult {
        const serialized = try tx.serialize(allocator);
        defer allocator.free(serialized);

        var hdrs: std.ArrayList(std.http.Header) = .empty;
        defer hdrs.deinit(allocator);
        try hdrs.append(allocator, .{ .name = "Content-Type", .value = "application/octet-stream" });
        if (self.api_key.len > 0) {
            try hdrs.append(allocator, .{ .name = "Authorization", .value = self.api_key });
        }

        const post = try http_post.postBodyAlloc(
            allocator,
            io,
            "https://api.taal.com/api/v1/broadcast",
            hdrs.items,
            serialized,
        );
        defer allocator.free(post.body);

        const parsed = std.json.parseFromSlice(std.json.Value, allocator, post.body, .{}) catch {
            const code = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(post.status)});
            errdefer allocator.free(code);
            const desc = try allocator.dupe(u8, "unknown error");
            return .{ .err = .{ .code = code, .description = desc } };
        };
        defer parsed.deinit();

        const obj = switch (parsed.value) {
            .object => |o| o,
            else => {
                const code = try std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(post.status)});
                errdefer allocator.free(code);
                const desc = try allocator.dupe(u8, "unknown error");
                return .{ .err = .{ .code = code, .description = desc } };
            },
        };

        const err_str: []const u8 = blk: {
            const ev = obj.get("error") orelse break :blk "";
            break :blk switch (ev) {
                .string => |s| s,
                else => "",
            };
        };

        const http_status = @intFromEnum(post.status);
        const http_ok = http_status >= 200 and http_status < 300;
        const dup_ok = std.mem.indexOf(u8, err_str, "txn-already-known") != null;
        // A 2xx with an error message is still a failure, except for the
        // idempotent "already known" case.
        if (!http_ok or (err_str.len > 0 and !dup_ok)) {
            const code = try std.fmt.allocPrint(allocator, "{d}", .{http_status});
            errdefer allocator.free(code);
            const desc = try allocator.dupe(u8, if (err_str.len > 0) err_str else post.body);
            return .{ .err = .{ .code = code, .description = desc } };
        }

        const h = try tx.txid(allocator);
        const txid_str = try helpers.txidDisplayHex(allocator, h);
        return .{ .ok = .{ .txid = txid_str } };
    }
};

test "taal json decode path" {
    const allocator = std.testing.allocator;
    const sample =
        \\{"txid":"abc","status":200,"error":""}
    ;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, sample, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    const err_v = obj.get("error").?;
    const es = switch (err_v) {
        .string => |s| s,
        else => "",
    };
    try std.testing.expectEqualStrings("", es);
}
