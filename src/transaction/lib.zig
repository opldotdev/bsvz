//! Public surface of the transaction module: transactions, inputs, outputs,
//! BEEF envelopes, sighash/preimage helpers, fee models and spend templates.

/// Outpoint (txid plus index) of a spent output.
pub const OutPoint = @import("outpoint.zig").OutPoint;
/// Transaction input.
pub const Input = @import("input.zig").Input;
/// Transaction output.
pub const Output = @import("output.zig").Output;
/// Legacy transaction with optional merkle path and buffer ownership flags.
pub const Transaction = @import("transaction.zig").Transaction;
/// Mutable builder with fee and P2PKH signing helpers.
pub const Builder = @import("builder.zig").Builder;
/// BEEF (BRC-62) parsing, serialization and validation.
pub const beef = @import("beef.zig");
/// A BEEF envelope: merkle bumps plus a txid-keyed transaction graph.
pub const Beef = beef.Beef;
/// One transaction entry of a `Beef`.
pub const BeefTx = beef.BeefTx;
/// Parsed BEEF plus its subject transaction, when the format carries one.
pub const ParsedBeef = beef.ParsedBeef;
/// Validation buckets returned by `Beef.validateTransactions`.
pub const ValidationResult = beef.ValidationResult;
/// Creates an empty BEEF envelope serialized as v1.
pub const newBeefV1 = beef.newBeefV1;
/// Creates an empty BEEF envelope serialized as v2 (the default).
pub const newBeefV2 = beef.newBeefV2;
/// Parses a hex-encoded BEEF envelope.
pub const newBeefFromHex = beef.newBeefFromHex;
/// Parses a BEEF envelope from raw bytes.
pub const newBeefFromBytes = beef.newBeefFromBytes;
/// Extracts the subject transaction from a BEEF envelope.
pub const newTransactionFromBeef = beef.newTransactionFromBeef;
/// Hex variant of `newTransactionFromBeef`.
pub const newTransactionFromBeefHex = beef.newTransactionFromBeefHex;
/// Returns the source output attached to an input, if any.
pub const sourceOutputForInput = @import("transaction.zig").sourceOutputForInput;
/// Fee totals, effective fee and change distribution helpers.
pub const fees = @import("fees.zig");
/// Parsed BIP143-style signature preimage.
pub const Preimage = @import("preimage.zig").Preimage;
/// Sats-per-kilobyte fee model.
pub const fee_model = @import("fee_model/lib.zig");

/// Signature hash digests and preimage formatting.
pub const sighash = @import("sighash.zig");
/// Preimage parsing and field extractors.
pub const preimage = @import("preimage.zig");

/// Extracts the prevouts hash from a raw preimage.
pub const extractHashPrevouts = preimage.extractHashPrevouts;
/// Extracts the signed outpoint from a raw preimage.
pub const extractOutpoint = preimage.extractOutpoint;
/// Extracts the 36-byte serialized outpoint from a raw preimage.
pub const extractOutpointBytes = preimage.extractOutpointBytes;
/// Extracts the outputs hash from a raw preimage.
pub const extractOutputHash = preimage.extractOutputHash;
/// Extracts the lock time from a raw preimage.
pub const extractLocktime = preimage.extractLocktime;

/// Standard locking/unlocking script templates.
pub const templates = struct {
    /// P2PKH spend signing and unlocking-script helpers.
    pub const p2pkh_spend = @import("templates/p2pkh_spend.zig");
};
