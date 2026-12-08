# SPV and Broadcast

## SPV verification

For transaction graphs already hydrated with source transactions:

```zig
const ok = try bsvz.spv.verify(
    allocator,
    &tx,
    bsvz.spv.GullibleChainTracker{},
    null,
    // The block the unmined transactions are checked for: for the next block,
    // the tip's height + 1 and the tip's median time past.
    .{ .height = tip_height + 1, .median_time_past = tip_median_time_past },
);
```

Every unmined transaction must pass the node's transaction rules for that block (`bsvz.transaction.rules`: structure, amounts, finality, coinbase and confiscation maturity) and then its scripts. Each of its inputs must carry its source transaction, whose txid is the one the input's outpoint names. `GullibleChainTracker` accepts every Merkle root. Replace it with your own chain tracker when you want header-backed root validation. `bsvz.spv.verifyScripts(allocator, &tx)` checks the scripts alone.

## BEEF verification

```zig
var beef = try bsvz.transaction.newBeefFromHex(allocator, beef_hex);
defer beef.deinit();

const ok = try bsvz.spv.verifyBeef(
    allocator,
    &beef,
    root_txid,
    bsvz.spv.GullibleChainTracker{},
    null,
    .{ .height = tip_height + 1, .median_time_past = tip_median_time_past },
);
```

## MerklePath

Relevant `bsvz.spv.MerklePath` helpers include:

- `parse(...)`
- `bytes(...)`
- `computeRoot(...)`
- `combine(...)`
- `verify(...)`
- `findLeafByOffset(...)`
- `addLeaf(...)`

## Broadcast clients

Available clients:

- `bsvz.broadcast.woc.WhatsOnChain`
- `bsvz.broadcast.taal.Taal`
- `bsvz.broadcast.arc.Arc`

ARC is generic. GorillaPool is just an ARC base URL:

```zig
const broadcaster = bsvz.broadcast.arc.Arc{
    .api_url = "https://arc.gorillapool.io",
};

var result = try broadcaster.broadcast(allocator, &tx);
defer result.deinit(allocator);
```

You can also query ARC status with:

- `bsvz.broadcast.arc.Arc.status(...)`

Runnable example:

- [../../examples/gorillapool_arc_demo.zig](../../examples/gorillapool_arc_demo.zig)
