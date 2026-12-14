//! Public script API: modules, core types, byte helpers and locking-script templates.
/// Opcode enum and raw-byte conversions.
pub const opcode = @import("opcode.zig");
/// Script byte helpers (concatenation, substrings, OP_RETURN state separator).
pub const bytes = @import("bytes.zig");
/// Parsed script chunks and push encodings.
pub const chunk = @import("chunk.zig");
/// Script iteration, validation and serialization.
pub const parser = @import("parser.zig");
/// Execution context, flags, VM state and traces.
pub const context = @import("context.zig");
/// Script error set.
pub const errors = @import("errors.zig");
/// Script size limits.
pub const limits = @import("limits.zig");
/// Script execution engine.
pub const engine = @import("engine.zig");
/// High-level execution and verification threads.
pub const thread = @import("thread.zig");
/// Interpreter facade over thread verification.
pub const interpreter = @import("interpreter.zig");
/// Bitcoin ASM string conversion.
pub const bitcoin_asm = @import("asm.zig");
/// Standard locking-script classification.
pub const standard = @import("standard.zig");
/// Mutable script buffer helpers.
pub const builder = @import("builder.zig");

/// Raw script bytes plus an ownership flag.
pub const Script = @import("script.zig").Script;
/// Script used as a locking script (scriptPubKey).
pub const LockingScript = @import("script.zig").LockingScript;
/// Script used as an unlocking script (scriptSig).
pub const UnlockingScript = @import("script.zig").UnlockingScript;
/// Script number with an i64 fast path and big-integer fallback.
pub const ScriptNum = @import("num.zig").ScriptNum;
/// Allocates the concatenation of two byte slices; caller frees.
pub const cat = bytes.cat;
/// Allocates a substring; caller frees.
pub const substr = bytes.substr;
/// Finds the top-level OP_RETURN offset that starts the state suffix.
pub const findStateSeparatorOpReturnOffset = bytes.findStateSeparatorOpReturnOffset;
/// Returns the executable code part before the state separator.
pub const executableCodePart = bytes.executableCodePart;
/// Validates that every chunk in a script parses.
pub const validate = parser.validate;

/// Known locking-script templates.
pub const templates = struct {
    /// Pay-to-public-key-hash template.
    pub const p2pkh = @import("templates/p2pkh.zig");
    /// OP_RETURN data outputs.
    pub const op_return = @import("templates/op_return.zig");
    /// Anyone-can-spend OP_TRUE output.
    pub const op_true = @import("templates/op_true.zig");
    /// PushDrop lock-before template.
    pub const pushdrop = @import("templates/pushdrop.zig");
    /// R-puzzle (BRC-17) template.
    pub const r_puzzle = @import("templates/r_puzzle.zig");
    /// Push TX (BRC-21) constants.
    pub const push_tx = @import("templates/push_tx.zig");
    /// Reference: [ts-templates MultiPushDrop](https://github.com/bsv-blockchain/ts-templates/blob/master/src/MultiPushDrop.ts)
    pub const multi_pushdrop = @import("templates/multi_pushdrop.zig");
    /// Reference: [ts-templates P2MSKH](https://github.com/bsv-blockchain/ts-templates/blob/master/src/P2MSKH.ts)
    pub const p2mskh = @import("templates/p2mskh.zig");
};
