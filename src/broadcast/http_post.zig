//! Minimal HTTP client helpers shared by the broadcast backends.

const std = @import("std");

/// HTTP response with an allocated body owned by the caller.
pub const PostResult = struct {
    status: std.http.Status,
    body: []u8,
};

/// Cap for response bodies (JSON-RPC style broadcast replies are tiny).
pub const max_body_len: usize = 4 * 1024 * 1024;

/// Per-request transport options.
pub const Options = struct {
    /// Bound on connection establishment. std.http does not expose
    /// per-request read/write timeouts in this Zig version.
    connect_timeout: std.Io.Timeout = .none,
    /// Retries on transport errors (the request is resent).
    retries: u8 = 0,
    /// Initial backoff between retries; doubles up to max_backoff_ms.
    retry_backoff_ms: u32 = 100,
    /// Optional caller-owned client, to reuse connections or to configure
    /// TLS (e.g. a custom CA bundle). The caller keeps ownership.
    client: ?*std.http.Client = null,

    /// Upper bound for retry backoff in milliseconds.
    pub const max_backoff_ms: u32 = 5_000;
};

fn readResponseBody(allocator: std.mem.Allocator, resp: *std.http.Client.Response, buf: []u8) ![]u8 {
    switch (resp.head.content_encoding) {
        .identity => return resp.reader(buf).allocRemaining(allocator, std.Io.Limit.limited(max_body_len)),
        .gzip, .deflate => {
            var decompress: std.http.Decompress = undefined;
            const decompress_buffer = try allocator.alloc(u8, std.compress.flate.max_window_len);
            defer allocator.free(decompress_buffer);
            var body_reader = resp.readerDecompressing(buf, &decompress, decompress_buffer);
            return body_reader.allocRemaining(allocator, std.Io.Limit.limited(max_body_len));
        },
        else => return error.UnsupportedContentEncoding,
    }
}

/// Exponential backoff for retry `attempt` (0-based), capped.
pub fn backoffMillis(initial_ms: u32, attempt: u8) u32 {
    const shift: u6 = @intCast(@min(attempt, 6));
    const backoff: u64 = @as(u64, @max(initial_ms, 1)) << shift;
    return @intCast(@min(backoff, Options.max_backoff_ms));
}

fn requestOnce(
    allocator: std.mem.Allocator,
    io: std.Io,
    method: std.http.Method,
    url: []const u8,
    extra_headers: []const std.http.Header,
    payload: ?[]const u8,
    options: Options,
) !PostResult {
    const owns_client = options.client == null;
    var local_client: std.http.Client = .{ .allocator = allocator, .io = io };
    const client = options.client orelse &local_client;
    defer if (owns_client) client.deinit();

    const uri = try std.Uri.parse(url);

    var connection: ?*std.http.Client.Connection = null;
    if (options.connect_timeout != .none) {
        var host_buffer: [std.Io.net.HostName.max_len]u8 = undefined;
        const host = if (@hasDecl(std.Io.net.HostName, "fromUri"))
            try std.Io.net.HostName.fromUri(uri, &host_buffer)
        else blk: {
            const component = uri.host orelse return error.UriMissingHost;
            const raw = component.toRaw(&host_buffer) catch return error.NameTooLong;
            break :blk try std.Io.net.HostName.init(raw);
        };
        const is_https = std.mem.eql(u8, uri.scheme, "https");
        const port = uri.port orelse if (is_https) @as(u16, 443) else 80;
        const protocol: std.http.Client.Protocol = if (is_https) .tls else .plain;
        connection = try client.connectTcpOptions(.{
            .host = host,
            .port = port,
            .protocol = protocol,
            .timeout = options.connect_timeout,
        });
    }

    var req = try client.request(method, uri, .{
        .connection = connection,
        .extra_headers = extra_headers,
        // Do not advertise compression; responses are read as-is (or
        // decompressed defensively if a server compresses anyway).
        .headers = .{ .accept_encoding = .omit },
    });
    defer req.deinit();

    if (payload) |body| {
        try req.sendBodyComplete(@constCast(body));
    } else {
        try req.sendBodiless();
    }

    var redirect_buf: [8192]u8 = undefined;
    var resp = try req.receiveHead(&redirect_buf);

    var transfer_buf: [8192]u8 = undefined;
    const body = try readResponseBody(allocator, &resp, &transfer_buf);

    return .{
        .status = resp.head.status,
        .body = body,
    };
}

fn requestWithRetries(
    allocator: std.mem.Allocator,
    io: std.Io,
    method: std.http.Method,
    url: []const u8,
    extra_headers: []const std.http.Header,
    payload: ?[]const u8,
    options: Options,
) !PostResult {
    var attempt: u8 = 0;
    while (true) : (attempt += 1) {
        return requestOnce(allocator, io, method, url, extra_headers, payload, options) catch |err| {
            if (attempt >= options.retries) return err;
            const delay = backoffMillis(options.retry_backoff_ms, attempt);
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(delay), .awake) catch {};
            continue;
        };
    }
}

/// POST with body; returns allocated response body.
pub fn postBodyAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
    payload: []const u8,
) !PostResult {
    return requestWithRetries(allocator, io, .POST, url, extra_headers, payload, .{});
}

/// Like `postBodyAlloc` with explicit transport options.
pub fn postBodyAllocWithOptions(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
    payload: []const u8,
    options: Options,
) !PostResult {
    return requestWithRetries(allocator, io, .POST, url, extra_headers, payload, options);
}

/// GET; returns allocated response body.
pub fn getBodyAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
) !PostResult {
    return requestWithRetries(allocator, io, .GET, url, extra_headers, null, .{});
}

/// Like `getBodyAlloc` with explicit transport options.
pub fn getBodyAllocWithOptions(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
    options: Options,
) !PostResult {
    return requestWithRetries(allocator, io, .GET, url, extra_headers, null, options);
}

test "retry backoff grows exponentially and is capped" {
    try std.testing.expectEqual(@as(u32, 100), backoffMillis(100, 0));
    try std.testing.expectEqual(@as(u32, 200), backoffMillis(100, 1));
    try std.testing.expectEqual(@as(u32, 400), backoffMillis(100, 2));
    try std.testing.expectEqual(@as(u32, 5_000), backoffMillis(100, 6));
    try std.testing.expectEqual(@as(u32, 5_000), backoffMillis(4_000_000_000, 5));
}
