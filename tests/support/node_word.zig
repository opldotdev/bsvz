//! The node's per-input script flag word (bitcoin-sv v1.2.3 `src/script/script_flags.h`)
//! and the one way the tests run an input under it.
const std = @import("std");
const bsvz = @import("bsvz");

const Script = bsvz.script.Script;
const Flags = bsvz.script.engine.ExecutionFlags;

pub const bit = struct {
    pub const P2SH: u32 = 1 << 0;
    pub const STRICTENC: u32 = 1 << 1;
    pub const DERSIG: u32 = 1 << 2;
    pub const LOW_S: u32 = 1 << 3;
    pub const NULLDUMMY: u32 = 1 << 4;
    pub const SIGPUSHONLY: u32 = 1 << 5;
    pub const MINIMALDATA: u32 = 1 << 6;
    pub const DISCOURAGE_UPGRADABLE_NOPS: u32 = 1 << 7;
    pub const CLEANSTACK: u32 = 1 << 8;
    pub const CHECKLOCKTIMEVERIFY: u32 = 1 << 9;
    pub const CHECKSEQUENCEVERIFY: u32 = 1 << 10;
    pub const MINIMALIF: u32 = 1 << 13;
    pub const NULLFAIL: u32 = 1 << 14;
    pub const COMPRESSED_PUBKEYTYPE: u32 = 1 << 15;
    pub const SIGHASH_FORKID: u32 = 1 << 16;
    pub const GENESIS: u32 = 1 << 18;
    pub const UTXO_AFTER_GENESIS: u32 = 1 << 19;
    pub const CHRONICLE: u32 = 1 << 20;
    pub const UTXO_AFTER_CHRONICLE: u32 = 1 << 21;
};

/// The bit a corpus flag token names (`script_tests.cpp` mapFlagNames).
pub fn bitForName(name: []const u8) ?u32 {
    return names.get(name);
}

const names = std.StaticStringMap(u32).initComptime(.{
    .{ "P2SH", bit.P2SH },
    .{ "STRICTENC", bit.STRICTENC },
    .{ "DERSIG", bit.DERSIG },
    .{ "LOW_S", bit.LOW_S },
    .{ "NULLDUMMY", bit.NULLDUMMY },
    .{ "SIGPUSHONLY", bit.SIGPUSHONLY },
    .{ "MINIMALDATA", bit.MINIMALDATA },
    .{ "DISCOURAGE_UPGRADABLE_NOPS", bit.DISCOURAGE_UPGRADABLE_NOPS },
    .{ "CLEANSTACK", bit.CLEANSTACK },
    .{ "CHECKLOCKTIMEVERIFY", bit.CHECKLOCKTIMEVERIFY },
    .{ "CHECKSEQUENCEVERIFY", bit.CHECKSEQUENCEVERIFY },
    .{ "MINIMALIF", bit.MINIMALIF },
    .{ "NULLFAIL", bit.NULLFAIL },
    .{ "COMPRESSED_PUBKEYTYPE", bit.COMPRESSED_PUBKEYTYPE },
    .{ "SIGHASH_FORKID", bit.SIGHASH_FORKID },
    .{ "GENESIS", bit.GENESIS },
    .{ "UTXO_AFTER_GENESIS", bit.UTXO_AFTER_GENESIS },
    .{ "CHRONICLE", bit.CHRONICLE },
    .{ "UTXO_AFTER_CHRONICLE", bit.UTXO_AFTER_CHRONICLE },
});

fn has(word: u32, b: u32) bool {
    return word & b != 0;
}

/// The old field-by-field profile for `word`, with consensus limits for the coin's era.
fn flagsForWord(word: u32) Flags {
    const after_genesis = has(word, bit.UTXO_AFTER_GENESIS);
    var f: Flags = if (after_genesis) .{} else Flags.legacyReference();
    if (after_genesis) {
        f.max_ops = std.math.maxInt(u32);
        f.max_stack_items = std.math.maxInt(usize);
        f.max_script_element_size = std.math.maxInt(usize);
        f.max_script_size = std.math.maxInt(u32);
        f.max_script_number_length = 750_000;
    }
    f.utxo_after_genesis = after_genesis;
    f.utxo_after_chronicle = has(word, bit.UTXO_AFTER_CHRONICLE);
    f.strict_encoding = has(word, bit.STRICTENC) or has(word, bit.SIGHASH_FORKID);
    f.der_signatures = has(word, bit.DERSIG);
    f.low_s = has(word, bit.LOW_S);
    f.null_dummy = has(word, bit.NULLDUMMY);
    f.sig_push_only = has(word, bit.SIGPUSHONLY);
    f.minimal_data = has(word, bit.MINIMALDATA);
    f.discourage_upgradable_nops = has(word, bit.DISCOURAGE_UPGRADABLE_NOPS);
    f.clean_stack = has(word, bit.CLEANSTACK);
    f.verify_check_locktime = has(word, bit.CHECKLOCKTIMEVERIFY);
    f.verify_check_sequence = has(word, bit.CHECKSEQUENCEVERIFY);
    f.minimal_if = has(word, bit.MINIMALIF);
    f.null_fail = has(word, bit.NULLFAIL);
    f.enable_sighash_forkid = has(word, bit.SIGHASH_FORKID);
    f.verify_bip143_sighash = has(word, bit.SIGHASH_FORKID);
    return f;
}

/// Verifies input `input_index` of `tx`, which spends `previous_output`, under the node word `word`.
pub fn verifyInput(
    allocator: std.mem.Allocator,
    tx: *const bsvz.transaction.Transaction,
    input_index: usize,
    previous_output: bsvz.transaction.Output,
    word: u32,
) bsvz.script.thread.VerificationOutcome {
    var ctx = bsvz.script.engine.ExecutionContext.forSpend(allocator, tx, input_index, previous_output.satoshis);
    ctx.previous_locking_script = previous_output.locking_script;
    ctx.flags = flagsForWord(word);
    return bsvz.script.thread.verifyScriptsWithLegacyP2SHOutcome(
        ctx,
        tx.inputs[input_index].unlocking_script,
        previous_output.locking_script,
        has(word, bit.P2SH) and !has(word, bit.UTXO_AFTER_GENESIS),
    );
}
