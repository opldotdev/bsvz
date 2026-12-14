//! Transaction broadcasting: shared result types, backends and HTTP helpers.

/// Shared broadcast result types.
pub const types = @import("types.zig");
/// Result of a broadcast attempt: success or failure.
pub const BroadcastResult = types.BroadcastResult;
/// Successful broadcast: txid and optional node message.
pub const BroadcastSuccess = types.BroadcastSuccess;
/// Failed broadcast: error code and description.
pub const BroadcastFailure = types.BroadcastFailure;

/// WhatsOnChain broadcaster.
pub const woc = @import("woc.zig");
/// TAAL broadcaster.
pub const taal = @import("taal.zig");
/// ARC broadcaster with status polling.
pub const arc = @import("arc.zig");

/// Minimal HTTP POST/GET helpers used by the broadcasters.
pub const http_post = @import("http_post.zig");
/// Formatting helpers (txid hex, hex encoding).
pub const helpers = @import("helpers.zig");
