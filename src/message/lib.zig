//! BRC-77 signed and BRC-78 encrypted peer messages (go-sdk `message` package parity).
/// BRC-77 signed messages.
pub const signed = @import("signed.zig");
/// BRC-78 encrypted messages.
pub const encrypted = @import("encrypted.zig");

test {
    _ = @import("vectors.zig");
}
