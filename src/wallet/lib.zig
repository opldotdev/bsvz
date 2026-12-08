//! BRC-100 wallet operations (go-sdk `wallet`, ts-sdk `wallet`).
pub const proto_wallet = @import("proto_wallet.zig");

test {
    _ = @import("vectors.zig");
}
