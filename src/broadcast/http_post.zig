const std = @import("std");

pub const PostResult = struct {
    status: std.http.Status,
    body: []u8,
};

/// Cap for response bodies (JSON-RPC style broadcast replies are tiny).
pub const max_body_len: usize = 4 * 1024 * 1024;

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

/// POST with body; returns allocated response body.
pub fn postBodyAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
    payload: []const u8,
) !PostResult {
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    const uri = try std.Uri.parse(url);
    var req = try client.request(.POST, uri, .{
        .extra_headers = extra_headers,
        // Do not advertise compression; responses are read as-is (or
        // decompressed defensively if a server compresses anyway).
        .headers = .{ .accept_encoding = .omit },
    });
    defer req.deinit();

    try req.sendBodyComplete(@constCast(payload));

    var redirect_buf: [8192]u8 = undefined;
    var resp = try req.receiveHead(&redirect_buf);

    var transfer_buf: [8192]u8 = undefined;
    const body = try readResponseBody(allocator, &resp, &transfer_buf);

    return .{
        .status = resp.head.status,
        .body = body,
    };
}

/// GET; returns allocated response body.
pub fn getBodyAlloc(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    extra_headers: []const std.http.Header,
) !PostResult {
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    const uri = try std.Uri.parse(url);
    var req = try client.request(.GET, uri, .{
        .extra_headers = extra_headers,
        .headers = .{ .accept_encoding = .omit },
    });
    defer req.deinit();

    try req.sendBodiless();

    var redirect_buf: [8192]u8 = undefined;
    var resp = try req.receiveHead(&redirect_buf);

    var transfer_buf: [8192]u8 = undefined;
    const body = try readResponseBody(allocator, &resp, &transfer_buf);

    return .{
        .status = resp.head.status,
        .body = body,
    };
}
