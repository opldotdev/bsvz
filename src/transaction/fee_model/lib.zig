//! Fee model surface: error set, sats-per-kilobyte model and fee helper.

/// Errors shared by fee models.
pub const Error = @import("errors.zig").Error;
/// Fee model charging `satoshis` per 1000 bytes of serialized transaction.
pub const SatoshisPerKilobyte = @import("sats_per_kb.zig").SatoshisPerKilobyte;
/// Fee for a byte size at a sats-per-KB rate, rounded up.
pub const calculateFee = @import("sats_per_kb.zig").calculateFee;
