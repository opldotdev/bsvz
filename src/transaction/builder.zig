//! Mutable transaction builder: inputs/outputs, fee application and P2PKH
//! signing with rollback on failure.

const std = @import("std");
const crypto = @import("../crypto/lib.zig");
const compat_address = @import("../compat/address.zig");
const script = @import("../script/lib.zig");
const txmod = @import("transaction.zig");
const fees = @import("fees.zig");
const Input = @import("input.zig").Input;
const Output = @import("output.zig").Output;
const money = @import("../primitives/money.zig");
const p2pkh_spend = @import("templates/p2pkh_spend.zig");

/// Errors from builder operations: secp256k1/P2PKH errors plus builder-specific
/// failures such as `MissingSourceOutput`, `KeyMismatch` or an invalid index.
pub const Error = crypto.Secp256k1Error || p2pkh_spend.Error || error{
    MissingSourceOutput,
    MissingSigningKey,
    InputIndexOutOfRange,
    OutputIndexOutOfRange,
    UnsupportedLockingScript,
    KeyMismatch,
};

const BuilderSnapshot = struct {
    inputs: std.ArrayList(Input),
    outputs: std.ArrayList(Output),

    fn deinit(self: *BuilderSnapshot, allocator: std.mem.Allocator) void {
        for (self.inputs.items) |*input| input.deinit(allocator);
        self.inputs.deinit(allocator);
        for (self.outputs.items) |*output| output.deinit(allocator);
        self.outputs.deinit(allocator);
        self.* = .{ .inputs = .empty, .outputs = .empty };
    }
};

/// Builds a transaction incrementally; owns every input/output it accepts.
pub const Builder = struct {
    allocator: std.mem.Allocator,
    version: i32 = 1,
    lock_time: u32 = 0,
    inputs: std.ArrayList(Input) = .empty,
    outputs: std.ArrayList(Output) = .empty,

    /// Builder with no inputs or outputs.
    pub fn init(allocator: std.mem.Allocator) Builder {
        return .{
            .allocator = allocator,
        };
    }

    /// Frees every owned input and output.
    pub fn deinit(self: *Builder) void {
        for (self.inputs.items) |*input| input.deinit(self.allocator);
        self.inputs.deinit(self.allocator);
        for (self.outputs.items) |*output| output.deinit(self.allocator);
        self.outputs.deinit(self.allocator);
        self.* = init(self.allocator);
    }

    /// Appends a copy of `input`; the builder owns the copy.
    pub fn addInput(self: *Builder, input: Input) !void {
        var cloned = try cloneInputPreserveAncestry(self.allocator, input);
        errdefer cloned.deinit(self.allocator);
        try self.inputs.append(self.allocator, cloned);
    }

    /// Appends a copy of `input` with `output` as its source output.
    /// Fails with `InvalidAmount` when the amount is out of range.
    pub fn addInputWithOutput(self: *Builder, input: Input, output: Output) !void {
        if (!money.isValidAmount(output.satoshis)) return error.InvalidAmount;
        var cloned = try cloneInputPreserveAncestry(self.allocator, input);
        errdefer cloned.deinit(self.allocator);
        if (cloned.source_output) |*source_output| source_output.deinit(self.allocator);
        cloned.source_output = try output.clone(self.allocator);
        try self.inputs.append(self.allocator, cloned);
    }

    /// Appends an input spending output `vout` of `source_tx`; only the spent
    /// output is retained, not a pointer to the source transaction.
    pub fn addInputFromTx(self: *Builder, source_tx: *const txmod.Transaction, vout: u32) !void {
        const index = std.math.cast(usize, vout) orelse return error.OutputIndexOutOfRange;
        if (index >= source_tx.outputs.len) return error.OutputIndexOutOfRange;
        const source_txid = try source_tx.txid(self.allocator);
        // Only the spent output is kept: the builder owns everything it
        // hands out later, so it must not retain a pointer to `source_tx`.
        var new_input = Input{
            .previous_outpoint = .{
                .txid = .{ .bytes = source_txid.bytes },
                .index = vout,
            },
            .unlocking_script = .empty(),
            .sequence = 0xffff_ffff,
            .source_output = try source_tx.outputs[index].clone(self.allocator),
        };
        errdefer new_input.deinit(self.allocator);
        try self.inputs.append(self.allocator, new_input);
    }

    /// Appends a copy of `output`; the builder owns the copy. Fails with
    /// `InvalidAmount` when the amount is out of range.
    pub fn addOutput(self: *Builder, output: Output) !void {
        if (!money.isValidAmount(output.satoshis)) return error.InvalidAmount;
        var cloned = try output.clone(self.allocator);
        errdefer cloned.deinit(self.allocator);
        try self.outputs.append(self.allocator, cloned);
    }

    /// Appends a P2PKH output paying `satoshis` to `address_text`.
    pub fn payToAddress(self: *Builder, address_text: []const u8, satoshis: i64) !void {
        if (!money.isValidAmount(satoshis)) return error.InvalidAmount;
        const decoded = try compat_address.decodeP2pkh(self.allocator, address_text);
        const locking_script = decoded.lockingScript();
        var output = Output{
            .satoshis = satoshis,
            .locking_script = try script.Script.init(&locking_script).clone(self.allocator),
        };
        errdefer output.deinit(self.allocator);
        try self.outputs.append(self.allocator, output);
    }

    /// Appends a zero-value change output for `address_text`; `applyFee` fills
    /// its amount.
    pub fn addChangeOutputToAddress(self: *Builder, address_text: []const u8) !void {
        const decoded = try compat_address.decodeP2pkh(self.allocator, address_text);
        const locking_script = decoded.lockingScript();
        var output = Output{
            .satoshis = 0,
            .locking_script = try script.Script.init(&locking_script).clone(self.allocator),
            .change = true,
        };
        errdefer output.deinit(self.allocator);
        try self.outputs.append(self.allocator, output);
    }

    /// Computes the fee and rewrites the change outputs in place.
    ///
    /// Unsigned P2PKH inputs first get a placeholder unlocking script so the
    /// size estimate is realistic. Fails with `MissingSourceOutput` or
    /// `UnsupportedLockingScript` when an input cannot be priced.
    pub fn applyFee(self: *Builder, model: anytype, dist: fees.ChangeDistribution) !void {
        var tx = try self.build();
        defer tx.deinit(self.allocator);

        for (@constCast(tx.inputs)) |*input| {
            if (input.unlocking_script.bytes.len != 0) continue;
            const prevout = txmod.sourceOutputForInput(input) orelse return error.MissingSourceOutput;
            if (!script.templates.p2pkh.matches(prevout.locking_script.bytes)) {
                return error.UnsupportedLockingScript;
            }
            input.unlocking_script = try placeholderP2pkhUnlockingScript(self.allocator);
        }

        try fees.fee(&tx, self.allocator, model, dist);
        try self.replaceOutputs(tx.outputs);
    }

    /// Signs every P2PKH input with `private_key`; fails with `KeyMismatch`
    /// when a prevout script belongs to another key.
    pub fn sign(self: *Builder, private_key: crypto.PrivateKey) !void {
        try self.signImpl(private_key, false);
    }

    /// Signs only inputs whose unlocking script is still empty.
    pub fn signUnsigned(self: *Builder, private_key: crypto.PrivateKey) !void {
        try self.signImpl(private_key, true);
    }

    /// Signs each input with the key from `private_keys` matching its P2PKH
    /// hash; fails with `MissingSigningKey` when none matches.
    pub fn signAllP2pkh(self: *Builder, private_keys: []const crypto.PrivateKey) !void {
        try self.signManyImpl(private_keys, false);
    }

    /// `signAllP2pkh` but skips already-signed inputs.
    pub fn signAllUnsignedP2pkh(self: *Builder, private_keys: []const crypto.PrivateKey) !void {
        try self.signManyImpl(private_keys, true);
    }

    /// Signs a single input; fails with `InputIndexOutOfRange` when the index
    /// is invalid.
    pub fn signInputP2pkh(self: *Builder, input_index: usize, private_key: crypto.PrivateKey) !void {
        if (input_index >= self.inputs.items.len) return error.InputIndexOutOfRange;
        try self.signOneInput(input_index, private_key);
    }

    /// Applies the fee, signs and builds the transaction.
    ///
    /// Mutations are rolled back if fee application or signing fails, so the
    /// builder is unchanged on error. The caller owns the returned
    /// transaction.
    pub fn finalizeSigned(
        self: *Builder,
        private_key: crypto.PrivateKey,
        model: anytype,
        dist: fees.ChangeDistribution,
    ) !txmod.Transaction {
        var snapshot = try self.takeSnapshot();
        defer snapshot.deinit(self.allocator);
        errdefer self.restoreSnapshot(&snapshot);

        try self.applyFee(model, dist);
        try self.sign(private_key);
        return self.build();
    }

    /// Multi-key variant of `finalizeSigned`; also rolls back on failure.
    pub fn finalizeSignedAllP2pkh(
        self: *Builder,
        private_keys: []const crypto.PrivateKey,
        model: anytype,
        dist: fees.ChangeDistribution,
    ) !txmod.Transaction {
        var snapshot = try self.takeSnapshot();
        defer snapshot.deinit(self.allocator);
        errdefer self.restoreSnapshot(&snapshot);

        try self.applyFee(model, dist);
        try self.signAllP2pkh(private_keys);
        return self.build();
    }

    /// Deep copy of the mutable state, used to roll back a failed
    /// finalize (fee application and signing mutate the builder).
    fn takeSnapshot(self: *const Builder) !BuilderSnapshot {
        var snapshot = BuilderSnapshot{ .inputs = .empty, .outputs = .empty };
        errdefer snapshot.deinit(self.allocator);

        try snapshot.inputs.ensureTotalCapacity(self.allocator, self.inputs.items.len);
        for (self.inputs.items) |input| {
            var cloned = try cloneInputPreserveAncestry(self.allocator, input);
            errdefer cloned.deinit(self.allocator);
            snapshot.inputs.appendAssumeCapacity(cloned);
        }
        try snapshot.outputs.ensureTotalCapacity(self.allocator, self.outputs.items.len);
        for (self.outputs.items) |output| {
            var cloned = try output.clone(self.allocator);
            errdefer cloned.deinit(self.allocator);
            snapshot.outputs.appendAssumeCapacity(cloned);
        }
        return snapshot;
    }

    fn restoreSnapshot(self: *Builder, snapshot: *BuilderSnapshot) void {
        for (self.inputs.items) |*input| input.deinit(self.allocator);
        self.inputs.deinit(self.allocator);
        for (self.outputs.items) |*output| output.deinit(self.allocator);
        self.outputs.deinit(self.allocator);

        self.inputs = snapshot.inputs;
        self.outputs = snapshot.outputs;
        snapshot.* = .{ .inputs = .empty, .outputs = .empty };
    }

    fn signImpl(self: *Builder, private_key: crypto.PrivateKey, unsigned_only: bool) !void {
        const public_key = try private_key.publicKey();
        const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());

        for (self.inputs.items) |*input| {
            if (unsigned_only and input.unlocking_script.bytes.len != 0) continue;
            const prevout = txmod.sourceOutputForInput(input) orelse return error.MissingSourceOutput;
            if (!script.templates.p2pkh.matches(prevout.locking_script.bytes)) {
                return error.UnsupportedLockingScript;
            }
            const expected = try script.templates.p2pkh.extractPubKeyHash(prevout.locking_script.bytes);
            if (!expected.eql(pubkey_hash)) return error.KeyMismatch;
        }

        for (self.inputs.items, 0..) |input, index| {
            if (unsigned_only and input.unlocking_script.bytes.len != 0) continue;
            try self.signOneInput(index, private_key);
        }
    }

    fn signOneInput(self: *Builder, input_index: usize, private_key: crypto.PrivateKey) !void {
        const input = &self.inputs.items[input_index];
        const public_key = try private_key.publicKey();
        const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
        const prevout = txmod.sourceOutputForInput(input) orelse return error.MissingSourceOutput;
        if (!script.templates.p2pkh.matches(prevout.locking_script.bytes)) {
            return error.UnsupportedLockingScript;
        }
        const expected = try script.templates.p2pkh.extractPubKeyHash(prevout.locking_script.bytes);
        if (!expected.eql(pubkey_hash)) return error.KeyMismatch;

        var tx = self.transactionView();
        const unlocking_script = try p2pkh_spend.signAndBuildUnlockingScript(
            self.allocator,
            &tx,
            input_index,
            prevout.locking_script,
            prevout.satoshis,
            private_key,
            p2pkh_spend.default_scope,
        );
        input.unlocking_script.deinit(self.allocator);
        input.unlocking_script = unlocking_script;
    }

    fn signManyImpl(self: *Builder, private_keys: []const crypto.PrivateKey, unsigned_only: bool) !void {
        for (self.inputs.items, 0..) |input, index| {
            if (unsigned_only and input.unlocking_script.bytes.len != 0) continue;
            const prevout = txmod.sourceOutputForInput(&input) orelse return error.MissingSourceOutput;
            if (!script.templates.p2pkh.matches(prevout.locking_script.bytes)) {
                return error.UnsupportedLockingScript;
            }
            const expected = try script.templates.p2pkh.extractPubKeyHash(prevout.locking_script.bytes);
            const key = try findSigningKey(private_keys, expected);
            try self.signOneInput(index, key);
        }
    }

    /// Builds an independent transaction from the current state; the caller
    /// owns it and must call `deinit`.
    pub fn build(self: *const Builder) !txmod.Transaction {
        const built_inputs = try self.allocator.alloc(Input, self.inputs.items.len);
        errdefer self.allocator.free(built_inputs);
        for (built_inputs) |*input| input.* = Input.empty();
        errdefer for (built_inputs) |*input| input.deinit(self.allocator);
        for (self.inputs.items, 0..) |input, index| {
            built_inputs[index] = try cloneInputPreserveAncestry(self.allocator, input);
        }

        const built_outputs = try self.allocator.alloc(Output, self.outputs.items.len);
        errdefer self.allocator.free(built_outputs);
        for (built_outputs) |*output| output.* = Output.empty();
        errdefer for (built_outputs) |*output| output.deinit(self.allocator);
        for (self.outputs.items, 0..) |output, index| {
            built_outputs[index] = try output.clone(self.allocator);
        }

        return .{
            .version = self.version,
            .inputs = built_inputs,
            .outputs = built_outputs,
            .lock_time = self.lock_time,
            .owns_buffers = true,
        };
    }

    fn transactionView(self: *const Builder) txmod.Transaction {
        return .{
            .version = self.version,
            .inputs = self.inputs.items,
            .outputs = self.outputs.items,
            .lock_time = self.lock_time,
        };
    }

    fn replaceOutputs(self: *Builder, outputs: []const Output) !void {
        for (self.outputs.items) |*output| output.deinit(self.allocator);
        self.outputs.clearRetainingCapacity();
        try self.outputs.ensureTotalCapacity(self.allocator, outputs.len);
        for (outputs) |output| {
            try self.outputs.append(self.allocator, try output.clone(self.allocator));
        }
    }
};

fn cloneInputPreserveAncestry(allocator: std.mem.Allocator, input: Input) !Input {
    return input.clone(allocator);
}

fn placeholderP2pkhUnlockingScript(allocator: std.mem.Allocator) !script.Script {
    const bytes = try allocator.alloc(u8, 108);
    @memset(bytes, 0);
    return .{
        .bytes = bytes,
        .owned = true,
    };
}

fn findSigningKey(private_keys: []const crypto.PrivateKey, expected: crypto.Hash160) !crypto.PrivateKey {
    for (private_keys) |private_key| {
        const public_key = try private_key.publicKey();
        if (crypto.hash.hash160(&public_key.toCompressedSec1()).eql(expected)) return private_key;
    }
    return error.MissingSigningKey;
}

test "builder addInput addOutput builds canonical unsigned transaction" {
    const allocator = std.testing.allocator;
    const expected_hex =
        "010000000111111111111111111111111111111111111111111111111111111111111111110200000000feffffff018403000000000000015100000000";
    var builder = Builder.init(allocator);
    defer builder.deinit();

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x11)) },
            .index = 2,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_fffe,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &[_]u8{0x51} },
        },
    });
    try builder.addOutput(.{
        .satoshis = 900,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
    });

    var tx = try builder.build();
    defer tx.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), tx.inputs.len);
    try std.testing.expectEqual(@as(usize, 1), tx.outputs.len);
    try std.testing.expectEqual(@as(u32, 2), tx.inputs[0].previous_outpoint.index);
    try std.testing.expectEqual(@as(i64, 900), tx.outputs[0].satoshis);

    const serialized = try tx.serialize(allocator);
    defer allocator.free(serialized);
    const encoded = try allocator.alloc(u8, serialized.len * 2);
    defer allocator.free(encoded);
    _ = try @import("../primitives/lib.zig").hex.encodeLower(serialized, encoded);
    try std.testing.expectEqualStrings(expected_hex, encoded);
}

test "builder payToAddress creates standard p2pkh output" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    try builder.payToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 42);

    const expected_locking_script = try @import("../primitives/lib.zig").hex.decode(
        allocator,
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
    );
    defer allocator.free(expected_locking_script);

    try std.testing.expectEqual(@as(usize, 1), builder.outputs.items.len);
    try std.testing.expect(script.templates.p2pkh.matches(builder.outputs.items[0].locking_script.bytes));
    try std.testing.expectEqualSlices(u8, expected_locking_script, builder.outputs.items[0].locking_script.bytes);
    try std.testing.expectEqual(@as(i64, 42), builder.outputs.items[0].satoshis);
}

test "builder sign signs simple p2pkh transaction and built tx survives builder deinit" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;
    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
    const prev_script = script.templates.p2pkh.encode(pubkey_hash);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x22)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &prev_script },
        },
    });
    try builder.payToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 900);
    try builder.sign(private_key);

    var tx = try builder.build();
    builder.deinit();
    defer tx.deinit(allocator);

    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[0]).?,
        .unlocking_script = tx.inputs[0].unlocking_script,
    }));
}

test "builder sign fails when input source output is missing" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;
    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x33)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
    });

    try std.testing.expectError(error.MissingSourceOutput, builder.sign(private_key));
}

test "builder applyFee fills change output and can signUnsigned afterwards" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;
    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
    const prev_script = script.templates.p2pkh.encode(pubkey_hash);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x44)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &prev_script },
        },
    });
    try builder.payToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 900);
    try builder.addChangeOutputToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

    const FixedFeeModel = struct {
        pub fn computeFee(_: @This(), _: *const txmod.Transaction) !u64 {
            return 50;
        }
    };
    try builder.applyFee(FixedFeeModel{}, .equal);

    try std.testing.expectEqual(@as(usize, 2), builder.outputs.items.len);
    try std.testing.expect(!builder.outputs.items[0].change);
    try std.testing.expect(builder.outputs.items[1].change);
    try std.testing.expectEqual(@as(i64, 50), builder.outputs.items[1].satoshis);

    try builder.signUnsigned(private_key);
    var tx = try builder.build();
    defer tx.deinit(allocator);
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[0]).?,
        .unlocking_script = tx.inputs[0].unlocking_script,
    }));
}

test "builder applyFee drops zero change output on exact spend" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;
    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
    const prev_script = script.templates.p2pkh.encode(pubkey_hash);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x55)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &prev_script },
        },
    });
    try builder.payToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 950);
    try builder.addChangeOutputToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

    const FixedFeeModel = struct {
        pub fn computeFee(_: @This(), _: *const txmod.Transaction) !u64 {
            return 50;
        }
    };
    try builder.applyFee(FixedFeeModel{}, .equal);

    try std.testing.expectEqual(@as(usize, 1), builder.outputs.items.len);
    try std.testing.expect(!builder.outputs.items[0].change);
    try builder.sign(private_key);
    var tx = try builder.build();
    defer tx.deinit(allocator);
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[0]).?,
        .unlocking_script = tx.inputs[0].unlocking_script,
    }));
}

test "builder signInputP2pkh signs only the requested input" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_a_bytes = @as([32]u8, @splat(0));
    key_a_bytes[31] = 1;
    const key_a = try crypto.PrivateKey.fromBytes(key_a_bytes);
    const pub_a = try key_a.publicKey();
    const hash_a = crypto.hash.hash160(&pub_a.toCompressedSec1());
    const script_a = script.templates.p2pkh.encode(hash_a);

    var key_b_bytes = @as([32]u8, @splat(0));
    key_b_bytes[31] = 2;
    const key_b = try crypto.PrivateKey.fromBytes(key_b_bytes);
    const pub_b = try key_b.publicKey();
    const hash_b = crypto.hash.hash160(&pub_b.toCompressedSec1());
    const script_b = script.templates.p2pkh.encode(hash_b);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x66)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &script_a },
        },
    });
    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x77)) },
            .index = 1,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 900,
            .locking_script = .{ .bytes = &script_b },
        },
    });

    try builder.signInputP2pkh(1, key_b);
    try std.testing.expectEqual(@as(usize, 0), builder.inputs.items[0].unlocking_script.bytes.len);
    var tx = try builder.build();
    defer tx.deinit(allocator);
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 1,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[1]).?,
        .unlocking_script = tx.inputs[1].unlocking_script,
    }));
}

test "builder finalizeSigned applies fee then signs" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_bytes = @as([32]u8, @splat(0));
    key_bytes[31] = 1;
    const private_key = try crypto.PrivateKey.fromBytes(key_bytes);
    const public_key = try private_key.publicKey();
    const pubkey_hash = crypto.hash.hash160(&public_key.toCompressedSec1());
    const prev_script = script.templates.p2pkh.encode(pubkey_hash);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x88)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &prev_script },
        },
    });
    try builder.payToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", 900);
    try builder.addChangeOutputToAddress("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

    const FixedFeeModel = struct {
        pub fn computeFee(_: @This(), _: *const txmod.Transaction) !u64 {
            return 50;
        }
    };

    var tx = try builder.finalizeSigned(private_key, FixedFeeModel{}, .equal);
    defer tx.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 2), tx.outputs.len);
    try std.testing.expectEqual(@as(u64, 50), try tx.getFee());
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[0]).?,
        .unlocking_script = tx.inputs[0].unlocking_script,
    }));
}

test "builder signAllP2pkh signs mixed-key inputs" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    var key_a_bytes = @as([32]u8, @splat(0));
    key_a_bytes[31] = 1;
    const key_a = try crypto.PrivateKey.fromBytes(key_a_bytes);
    const pub_a = try key_a.publicKey();
    const hash_a = crypto.hash.hash160(&pub_a.toCompressedSec1());
    const script_a = script.templates.p2pkh.encode(hash_a);

    var key_b_bytes = @as([32]u8, @splat(0));
    key_b_bytes[31] = 2;
    const key_b = try crypto.PrivateKey.fromBytes(key_b_bytes);
    const pub_b = try key_b.publicKey();
    const hash_b = crypto.hash.hash160(&pub_b.toCompressedSec1());
    const script_b = script.templates.p2pkh.encode(hash_b);

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x90)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 1000,
            .locking_script = .{ .bytes = &script_a },
        },
    });
    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x91)) },
            .index = 1,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 900,
            .locking_script = .{ .bytes = &script_b },
        },
    });

    try builder.signAllP2pkh(&[_]crypto.PrivateKey{ key_b, key_a });

    var tx = try builder.build();
    defer tx.deinit(allocator);
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 0,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[0]).?,
        .unlocking_script = tx.inputs[0].unlocking_script,
    }));
    try std.testing.expect(try @import("../script/interpreter.zig").verifyPrevout(.{
        .allocator = allocator,
        .tx = &tx,
        .input_index = 1,
        .previous_output = txmod.sourceOutputForInput(&tx.inputs[1]).?,
        .unlocking_script = tx.inputs[1].unlocking_script,
    }));
}

test "builder rejects out-of-range output amounts" {
    var builder = Builder.init(std.testing.allocator);
    defer builder.deinit();

    try std.testing.expectError(error.InvalidAmount, builder.addOutput(.{
        .satoshis = -1,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
    }));
    try std.testing.expectError(error.InvalidAmount, builder.addOutput(.{
        .satoshis = money.max_money + 1,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
    }));
}

test "finalizeSigned rolls back the builder when signing fails" {
    const allocator = std.testing.allocator;
    var builder = Builder.init(allocator);
    defer builder.deinit();

    const good_key = try crypto.PrivateKey.fromBytes(@as([32]u8, @splat(0x11)));
    const good_pub = try good_key.publicKey();
    const wrong_key = try crypto.PrivateKey.fromBytes(@as([32]u8, @splat(0x22)));

    try builder.addInput(.{
        .previous_outpoint = .{
            .txid = .{ .bytes = @as([32]u8, @splat(0x33)) },
            .index = 0,
        },
        .unlocking_script = .empty(),
        .sequence = 0xffff_ffff,
        .source_output = .{
            .satoshis = 10_000,
            .locking_script = .{
                .bytes = &script.templates.p2pkh.encode(crypto.hash.hash160(&good_pub.toCompressedSec1())),
            },
        },
    });
    try builder.addOutput(.{
        .satoshis = 1_000,
        .locking_script = .{ .bytes = &[_]u8{0x51} },
    });
    try builder.addChangeOutputToAddress("1AdZmoAQUw4XCsCihukoHMvNWXcsd8jDN6");

    const ZeroFeeModel = struct {
        pub fn computeFee(_: @This(), _: *txmod.Transaction) !u64 {
            return 0;
        }
    };
    try std.testing.expectError(
        error.KeyMismatch,
        builder.finalizeSigned(wrong_key, ZeroFeeModel{}, .equal),
    );

    // applyFee and sign had mutated the builder; both are rolled back.
    try std.testing.expectEqual(@as(usize, 0), builder.inputs.items[0].unlocking_script.bytes.len);
    try std.testing.expectEqual(@as(i64, 0), builder.outputs.items[1].satoshis);
}
