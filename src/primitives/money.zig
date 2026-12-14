pub const Satoshis = i64;

/// Total supply cap: 21 million BSV expressed in satoshis.
pub const max_money: Satoshis = 21_000_000 * 100_000_000;

/// True when `value` is a representable amount (0 .. max_money).
pub fn isValidAmount(value: Satoshis) bool {
    return value >= 0 and value <= max_money;
}
