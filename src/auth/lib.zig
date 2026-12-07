//! BRC-52 identity certificates (go-sdk `auth/certificates` parity).
pub const certificates = @import("certificates.zig");

test {
    _ = @import("vectors.zig");
}
