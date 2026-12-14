//! ARC broadcast API client: submit transactions, query status and poll.

const std = @import("std");
const transaction = @import("../transaction/lib.zig");
const types = @import("types.zig");
const http_post = @import("http_post.zig");
const helpers = @import("helpers.zig");

/// ARC `txStatus` string.
pub const ArcStatus = []const u8;

/// ARC status: the transaction was rejected.
pub const rejected: ArcStatus = "REJECTED";
/// ARC status: queued for processing.
pub const queued: ArcStatus = "QUEUED";
/// ARC status: received by the node.
pub const received: ArcStatus = "RECEIVED";
/// ARC status: stored by the node.
pub const stored: ArcStatus = "STORED";
/// ARC status: announced to the network.
pub const announced_to_network: ArcStatus = "ANNOUNCED_TO_NETWORK";
/// ARC status: requested by the network.
pub const requested_by_network: ArcStatus = "REQUESTED_BY_NETWORK";
/// ARC status: sent to the network.
pub const sent_to_network: ArcStatus = "SENT_TO_NETWORK";
/// ARC status: accepted by the network.
pub const accepted_by_network: ArcStatus = "ACCEPTED_BY_NETWORK";
/// ARC status: seen on the network.
pub const seen_on_network: ArcStatus = "SEEN_ON_NETWORK";
/// ARC status: mined into a block.
pub const mined: ArcStatus = "MINED";
/// ARC status: confirmed on chain.
pub const confirmed: ArcStatus = "CONFIRMED";
/// ARC status: a double spend was attempted (terminal failure).
pub const double_spend_attempted: ArcStatus = "DOUBLE_SPEND_ATTEMPTED";
/// ARC status: seen in an orphan mempool.
pub const seen_in_orphan_mempool: ArcStatus = "SEEN_IN_ORPHAN_MEMPOOL";

fn statusCodeAlloc(allocator: std.mem.Allocator, status: std.http.Status) ![]u8 {
    return std.fmt.allocPrint(allocator, "{d}", .{@intFromEnum(status)});
}

fn broadcastError(allocator: std.mem.Allocator, status: std.http.Status, description: []const u8) !types.BroadcastResult {
    const code = try statusCodeAlloc(allocator, status);
    errdefer allocator.free(code);
    const desc = try allocator.dupe(u8, description);
    return .{ .err = .{ .code = code, .description = desc } };
}

fn parseBroadcastResult(
    allocator: std.mem.Allocator,
    status: std.http.Status,
    body: []const u8,
) !types.BroadcastResult {
    const parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch {
        return broadcastError(allocator, status, body);
    };
    defer parsed.deinit();

    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return broadcastError(allocator, status, body),
    };

    const tx_status_opt = obj.get("txStatus");
    if (tx_status_opt) |ts| {
        const ts_str: []const u8 = switch (ts) {
            .string => |s| s,
            else => "",
        };
        if (std.mem.eql(u8, ts_str, rejected)) {
            const extra = obj.get("extraInfo") orelse std.json.Value{ .string = "" };
            const extra_info: []const u8 = switch (extra) {
                .string => |s| s,
                else => "",
            };
            const desc_text = if (extra_info.len > 0) extra_info else body;
            return broadcastError(allocator, .bad_request, desc_text);
        }
    }

    const status_val = obj.get("status") orelse return broadcastError(allocator, status, body);
    const status_int: i32 = switch (status_val) {
        .integer => |i| std.math.cast(i32, i) orelse -1,
        .float => |f| if (f >= @as(f64, @floatFromInt(std.math.minInt(i32))) and
            f <= @as(f64, @floatFromInt(std.math.maxInt(i32))))
            @intFromFloat(f)
        else
            -1,
        else => -1,
    };

    const http_ok = @intFromEnum(status) >= 200 and @intFromEnum(status) < 300;
    if (status_int == 200 and http_ok) {
        const title_v = obj.get("title") orelse std.json.Value{ .string = "" };
        const title: []const u8 = switch (title_v) {
            .string => |s| s,
            else => "",
        };
        const txid_v = obj.get("txid") orelse std.json.Value{ .string = "" };
        const txid_s: []const u8 = switch (txid_v) {
            .string => |s| s,
            else => "",
        };
        if (txid_s.len == 0) {
            return broadcastError(allocator, .internal_server_error, "empty txid in arc response");
        }
        const txid_owned = try allocator.dupe(u8, txid_s);
        errdefer allocator.free(txid_owned);
        var msg_owned: []u8 = &[_]u8{};
        if (title.len > 0) {
            msg_owned = try allocator.dupe(u8, title);
        }
        return .{ .ok = .{ .txid = txid_owned, .message = msg_owned } };
    }

    const title_v = obj.get("title") orelse std.json.Value{ .string = "" };
    const title: []const u8 = switch (title_v) {
        .string => |s| s,
        else => "",
    };
    // Prefer the transport status when the HTTP response itself failed.
    const code_value: i64 = if (http_ok) status_int else @intFromEnum(status);
    const code = try std.fmt.allocPrint(allocator, "{d}", .{code_value});
    errdefer allocator.free(code);
    const desc_text = if (title.len > 0) title else body;
    const desc = try allocator.dupe(u8, desc_text);
    return .{ .err = .{ .code = code, .description = desc } };
}

/// ARC broadcaster configuration; all optional headers are only sent when set.
pub const Arc = struct {
    api_url: []const u8,
    api_key: []const u8 = "",
    callback_url: ?[]const u8 = null,
    callback_token: ?[]const u8 = null,
    callback_batch: bool = false,
    full_status_updates: bool = false,
    max_timeout: ?i32 = null,
    skip_fee_validation: bool = false,
    skip_script_validation: bool = false,
    skip_tx_validation: bool = false,
    cumulative_fee_validation: bool = false,
    wait_for_status: []const u8 = "",
    wait_for: []const u8 = "",
    verbose: bool = false,
    http_options: http_post.Options = .{},

    fn joinUrl(allocator: std.mem.Allocator, base: []const u8, suffix: []const u8) ![]u8 {
        var b = base;
        while (b.len > 0 and b[b.len - 1] == '/') b = b[0 .. b.len - 1];
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ b, suffix });
    }

    fn arcPayload(self: *const Arc, allocator: std.mem.Allocator, tx: *const transaction.Transaction) ![]u8 {
        _ = self;
        for (tx.inputs) |inp| {
            if (inp.source_output == null) {
                return tx.serialize(allocator);
            }
        }
        return tx.serializeExtended(allocator);
    }

    fn arcPost(
        self: *const Arc,
        allocator: std.mem.Allocator,
        io: std.Io,
        tx: *const transaction.Transaction,
    ) !http_post.PostResult {
        const payload = try self.arcPayload(allocator, tx);
        defer allocator.free(payload);

        const url = try joinUrl(allocator, self.api_url, "tx");
        defer allocator.free(url);

        var hdrs: std.ArrayList(std.http.Header) = .empty;
        defer hdrs.deinit(allocator);
        try hdrs.append(allocator, .{ .name = "Content-Type", .value = "application/octet-stream" });

        var auth_bearer: ?[]u8 = null;
        defer if (auth_bearer) |b| allocator.free(b);
        if (self.api_key.len > 0) {
            auth_bearer = try std.fmt.allocPrint(allocator, "Bearer {s}", .{self.api_key});
            try hdrs.append(allocator, .{ .name = "Authorization", .value = auth_bearer.? });
        }
        if (self.callback_url) |u| {
            try hdrs.append(allocator, .{ .name = "X-CallbackUrl", .value = u });
        }
        if (self.callback_token) |t| {
            try hdrs.append(allocator, .{ .name = "X-CallbackToken", .value = t });
        }
        if (self.callback_batch) {
            try hdrs.append(allocator, .{ .name = "X-CallbackBatch", .value = "true" });
        }
        if (self.full_status_updates) {
            try hdrs.append(allocator, .{ .name = "X-FullStatusUpdates", .value = "true" });
        }
        var max_timeout_s: ?[]u8 = null;
        defer if (max_timeout_s) |x| allocator.free(x);
        if (self.max_timeout) |m| {
            max_timeout_s = try std.fmt.allocPrint(allocator, "{d}", .{m});
            try hdrs.append(allocator, .{ .name = "X-MaxTimeout", .value = max_timeout_s.? });
        }
        if (self.skip_fee_validation) {
            try hdrs.append(allocator, .{ .name = "X-SkipFeeValidation", .value = "true" });
        }
        if (self.skip_script_validation) {
            try hdrs.append(allocator, .{ .name = "X-SkipScriptValidation", .value = "true" });
        }
        if (self.skip_tx_validation) {
            try hdrs.append(allocator, .{ .name = "X-SkipTxValidation", .value = "true" });
        }
        if (self.cumulative_fee_validation) {
            try hdrs.append(allocator, .{ .name = "X-CumulativeFeeValidation", .value = "true" });
        }
        if (self.wait_for_status.len > 0) {
            try hdrs.append(allocator, .{ .name = "X-WaitForStatus", .value = self.wait_for_status });
        }
        if (self.wait_for.len > 0) {
            try hdrs.append(allocator, .{ .name = "X-WaitFor", .value = self.wait_for });
        }

        return try http_post.postBodyAllocWithOptions(allocator, io, url, hdrs.items, payload, self.http_options);
    }

    /// POST /tx — returns parsed JSON tree (caller `deinit`s).
    pub fn arcBroadcast(
        self: *const Arc,
        allocator: std.mem.Allocator,
        io: std.Io,
        tx: *const transaction.Transaction,
    ) !std.json.Parsed(std.json.Value) {
        const post = try self.arcPost(allocator, io, tx);
        defer allocator.free(post.body);

        if (self.verbose) {
            std.debug.print("arc broadcast msg {s}\n", .{post.body});
        }

        return std.json.parseFromSlice(std.json.Value, allocator, post.body, .{});
    }

    /// Broadcast `tx` to ARC and map the response to a `BroadcastResult`.
    /// Transport failures are reported as an `.err` result, not an error.
    pub fn broadcast(
        self: *const Arc,
        allocator: std.mem.Allocator,
        io: std.Io,
        tx: *const transaction.Transaction,
    ) !types.BroadcastResult {
        const post = self.arcPost(allocator, io, tx) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return broadcastError(allocator, .internal_server_error, @errorName(err)),
        };
        defer allocator.free(post.body);

        if (self.verbose) {
            std.debug.print("arc broadcast msg {s}\n", .{post.body});
        }

        return parseBroadcastResult(allocator, post.status, post.body);
    }

    /// GET `{api_url}/tx/{txid}` — returns parsed JSON (caller `deinit`s).
    pub fn status(
        self: *const Arc,
        allocator: std.mem.Allocator,
        io: std.Io,
        txid_hex: []const u8,
    ) !std.json.Parsed(std.json.Value) {
        const url = try joinUrl(allocator, self.api_url, "tx");
        defer allocator.free(url);
        const full = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ url, txid_hex });
        defer allocator.free(full);

        var hdrs: std.ArrayList(std.http.Header) = .empty;
        defer hdrs.deinit(allocator);
        var auth_bearer: ?[]u8 = null;
        defer if (auth_bearer) |b| allocator.free(b);
        if (self.api_key.len > 0) {
            auth_bearer = try std.fmt.allocPrint(allocator, "Bearer {s}", .{self.api_key});
            try hdrs.append(allocator, .{ .name = "Authorization", .value = auth_bearer.? });
        }

        const get = try http_post.getBodyAllocWithOptions(allocator, io, full, hdrs.items, self.http_options);
        defer allocator.free(get.body);

        return std.json.parseFromSlice(std.json.Value, allocator, get.body, .{});
    }

    /// Polling parameters for `waitForStatus` (milliseconds).
    pub const WaitOptions = struct {
        timeout_ms: u32 = 60_000,
        initial_poll_ms: u32 = 250,
        max_poll_ms: u32 = 5_000,
    };

    fn txStatusFromJson(value: std.json.Value) ?[]const u8 {
        return switch (value) {
            .object => |obj| blk: {
                const status_value = obj.get("txStatus") orelse break :blk null;
                break :blk switch (status_value) {
                    .string => |s| s,
                    else => null,
                };
            },
            else => null,
        };
    }

    fn isTerminalFailure(tx_status: []const u8) bool {
        return std.mem.eql(u8, tx_status, rejected) or std.mem.eql(u8, tx_status, double_spend_attempted);
    }

    /// Poll `status` (with exponential backoff) until the ARC `txStatus`
    /// equals `target`, a terminal failure appears, or the timeout expires.
    /// Caller `deinit`s the returned JSON tree.
    pub fn waitForStatus(
        self: *const Arc,
        allocator: std.mem.Allocator,
        io: std.Io,
        txid_hex: []const u8,
        target: []const u8,
        options: WaitOptions,
    ) !std.json.Parsed(std.json.Value) {
        const util = @import("../util.zig");
        const start = util.nowMilli();
        var poll_ms = options.initial_poll_ms;
        while (true) {
            var parsed = try self.status(allocator, io, txid_hex);
            if (txStatusFromJson(parsed.value)) |tx_status| {
                if (std.mem.eql(u8, tx_status, target)) return parsed;
                if (isTerminalFailure(tx_status)) {
                    parsed.deinit();
                    return error.BroadcastRejected;
                }
            }
            parsed.deinit();
            if (util.nowMilli() - start >= options.timeout_ms) return error.Timeout;
            try std.Io.sleep(io, std.Io.Duration.fromMilliseconds(poll_ms), .awake);
            poll_ms = @min(poll_ms * 2, options.max_poll_ms);
        }
    }
};

test "arc extended payload when all inputs have source" {
    const allocator = std.testing.allocator;
    const out = transaction.Output{ .satoshis = 1, .locking_script = .{ .bytes = &[_]u8{0x51} } };
    const tx = transaction.Transaction{
        .version = 1,
        .inputs = &.{.{
            .previous_outpoint = .{
                .txid = .{ .bytes = @as([32]u8, @splat(1)) },
                .index = 0,
            },
            .unlocking_script = .{ .bytes = &[_]u8{} },
            .sequence = 0xffffffff,
            .source_output = out,
        }},
        .outputs = &.{},
        .lock_time = 0,
    };
    const ext = try tx.serializeExtended(allocator);
    defer allocator.free(ext);
    try std.testing.expect(ext.len > 0);
}

test "arc parseBroadcastResult preserves raw non-json body and http status" {
    const allocator = std.testing.allocator;
    var result = try parseBroadcastResult(allocator, .unauthorized, "unauthorized");
    defer result.deinit(allocator);

    switch (result) {
        .ok => return error.TestUnexpectedResult,
        .err => |failure| {
            try std.testing.expectEqualStrings("401", failure.code);
            try std.testing.expectEqualStrings("unauthorized", failure.description);
        },
    }
}

test "arc parseBroadcastResult rejects malformed success payload with explicit error" {
    const allocator = std.testing.allocator;
    const body = "{\"status\":200,\"title\":\"ok\"}";
    var result = try parseBroadcastResult(allocator, .ok, body);
    defer result.deinit(allocator);

    switch (result) {
        .ok => return error.TestUnexpectedResult,
        .err => |failure| {
            try std.testing.expectEqualStrings("500", failure.code);
            try std.testing.expectEqualStrings("empty txid in arc response", failure.description);
        },
    }
}

test "arc parseBroadcastResult survives out-of-range status values" {
    const allocator = std.testing.allocator;

    var huge = try parseBroadcastResult(allocator, .ok, "{\"status\":99999999999999999999}");
    defer huge.deinit(allocator);
    try std.testing.expect(huge == .err);

    var float_huge = try parseBroadcastResult(allocator, .ok, "{\"status\":1e300}");
    defer float_huge.deinit(allocator);
    try std.testing.expect(float_huge == .err);
}

test "arc parseBroadcastResult requires a 2xx http status for success" {
    const allocator = std.testing.allocator;

    var result = try parseBroadcastResult(allocator, .internal_server_error, "{\"status\":200,\"txid\":\"ab\"}");
    defer result.deinit(allocator);
    try std.testing.expect(result == .err);
    try std.testing.expectEqualStrings("500", result.err.code);
}

test "arc status helpers classify tx status" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, "{\"txStatus\":\"SEEN_ON_NETWORK\"}", .{});
    defer parsed.deinit();

    try std.testing.expectEqualStrings("SEEN_ON_NETWORK", Arc.txStatusFromJson(parsed.value).?);
    try std.testing.expect(!Arc.isTerminalFailure("SEEN_ON_NETWORK"));
    try std.testing.expect(Arc.isTerminalFailure(rejected));
    try std.testing.expect(Arc.isTerminalFailure(double_spend_attempted));
    try std.testing.expectEqual(@as(?[]const u8, null), Arc.txStatusFromJson(.{ .bool = true }));
}
