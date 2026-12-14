# Changelog

All notable changes to this project are documented here.

## 0.3.0 - 2026-12-14

### Added

- C ABI smoke test compiled against `include/bsvz.h` and linked with
  `libbsvz_c`; the header is installed by `zig build`.
- Fuzz targets for transaction and extended-format parsing, BUMP, BEEF,
  preimage, script execution and BRC-77/78 decoding (`zig build fuzz --fuzz=N`).
- `examples` build step: every example is compiled so it cannot rot.
- `primitives.money.max_money` / `isValidAmount`, `DRBG.deinit`,
  `AtomicBeefOptions` and random change distribution for fees.
- `MerklePath.computeRoot` is bounded by a memoized lookup budget, and BEEF
  atomic-prefix nesting is capped.

### Changed

- Script op counting matches the node: every opcode above `OP_16` counts
  (executed or not), `CHECKMULTISIG` adds its key count, and the budget is
  per script. `shouldExecute` is O(1).
- `util.randomBytes` reports CSPRNG failures instead of returning
  uninitialized bytes; `SymmetricKey.newFromRandom` and other entry points
  propagate the error. Windows uses `ProcessPrng`, so the library
  cross-compiles for Windows and macOS.
- `PrivateKey.fromBytes` rejects zero and scalars above the curve order;
  `PublicKey.fromSec1` rejects the SEC1 identity encoding.
- `newTransactionFromBeef` supports BEEF v2. `atomicBeefFromTransaction` is
  strict by default (`allow_partial` is now opt-in).
- C ABI functions gained output capacity parameters (breaking for C callers).
- `build.zig.zon` ships `include/`, `docs/`, `benchmarks/` and `assets/`.

### Fixed

- Memory safety: `CHECKMULTISIG` freed uninitialized stack slots; integer
  overflow in parser bounds checks (transaction, output, preimage, script,
  sighash); double free in `newTransactionFromBeef`; `Beef.clone` deinit of
  uninitialized BUMPs; exponential `getOffsetLeaf` recursion and BUMP panics;
  BRC-77 out-of-bounds slices on truncated signatures; `SIGHASH_SINGLE`
  out-of-range indexing under `FORKID|CHRONICLE`; `minInt / -1` in
  `OP_DIV`/`OP_MOD`.
- Crypto: unhandled `getrandom` errors; `u256` overflow in key-share field
  addition; key-share memory leaks and duplicate share retries; non
  constant-time ECIES MAC comparison; `no_key` Electrum payloads longer than
  69 bytes; zeroization of DRBG, WIF, BIP32 and ECIES key material.
- Script: pushes after a post-Genesis early `OP_RETURN`; nested `OP_RETURN`
  treated as the state separator; `CHECKSIG` inside an unlocking script
  signing the wrong scriptCode; unbounded `CHECKMULTISIG` allocation.
- Transaction / SPV / broadcast: builder ancestry use-after-free; satoshi
  range validation; SPV trust of unproven transactions without inputs; ARC
  status panics and HTTP status handling; Taal error bodies; response
  decompression and error-path leaks.
- Documentation: broken examples, over-claimed BRC rows (19/36/75 marked
  partial), stale module list and trace field names.
