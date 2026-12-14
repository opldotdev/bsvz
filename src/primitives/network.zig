//! Bitcoin SV network selection and its address/WIF version prefixes.

/// Supported networks; testnet and regtest share the same version bytes.
pub const Network = enum {
    mainnet,
    testnet,
    regtest,

    /// Version byte for P2PKH addresses: 0x00 mainnet, 0x6f testnet/regtest.
    pub fn p2pkhPrefix(self: Network) u8 {
        return switch (self) {
            .mainnet => 0x00,
            .testnet, .regtest => 0x6f,
        };
    }

    /// Version byte for WIF private keys: 0x80 mainnet, 0xef testnet/regtest.
    pub fn wifPrefix(self: Network) u8 {
        return switch (self) {
            .mainnet => 0x80,
            .testnet, .regtest => 0xef,
        };
    }
};

test "network p2pkh prefixes match mainnet and testnet address versions" {
    const std = @import("std");

    try std.testing.expectEqual(@as(u8, 0x00), Network.mainnet.p2pkhPrefix());
    try std.testing.expectEqual(@as(u8, 0x6f), Network.testnet.p2pkhPrefix());
    try std.testing.expectEqual(@as(u8, 0x6f), Network.regtest.p2pkhPrefix());
}

test "network wif prefixes match mainnet and testnet versions" {
    const std = @import("std");

    try std.testing.expectEqual(@as(u8, 0x80), Network.mainnet.wifPrefix());
    try std.testing.expectEqual(@as(u8, 0xef), Network.testnet.wifPrefix());
    try std.testing.expectEqual(@as(u8, 0xef), Network.regtest.wifPrefix());
}

test "network prefixes stay distinct between mainnet and test networks" {
    const std = @import("std");

    try std.testing.expect(Network.mainnet.p2pkhPrefix() != Network.testnet.p2pkhPrefix());
    try std.testing.expect(Network.mainnet.wifPrefix() != Network.testnet.wifPrefix());
    try std.testing.expectEqual(Network.testnet.p2pkhPrefix(), Network.regtest.p2pkhPrefix());
    try std.testing.expectEqual(Network.testnet.wifPrefix(), Network.regtest.wifPrefix());
}
