# Changelog

All notable changes to this project are documented here.

## Unreleased

### Changed

- One canonical key type: `crypto.PrivateKey` / `crypto.PublicKey` are now the
  same types as `primitives.ec.PrivateKey` / `primitives.ec.PublicKey`
  (re-exported), instead of two parallel implementations. `compat.ecies` takes
  the canonical types, and `ec.PrivateKey` gained the `signDigest256` alias.
  Callers that used the old low-level `crypto.PublicKey.bytes` field should use
  `toCompressedSec1()`.
- `Input.source_transaction` was removed. Ancestry is resolved explicitly with
  `beef.Ancestry` (passed to `atomicBeefFromTransactionWithOptions` or
  `spv.verifyWithAncestry`), so hydrated pointers can never dangle after a map
  mutation. `sourceOutputForInput` now returns the input's `source_output`.

## 0.3.1 - 2026-12-14

### Fixed

- `standard.isP2PK` / `isMultiSigOut` propagate allocation errors instead of
  silently classifying a script as non-standard.
- `bip32.parseAlloc` rejects a root key with a parent fingerprint or child
  number.
- `OP_NUM2BIN` reports `ElementTooBig` (node `PUSH_SIZE`) for an oversized
  target, and `OP_TUCK` uses the shared stack-depth accounting.
- Key-share integrity tags propagate public key errors; Schnorr proof
  verification returns false instead of an error for `z = 0`.
- `finalizeSigned` / `finalizeSignedAllP2pkh` roll the builder back when fee
  application or signing fails.
- Varint parsing is canonical for BEEF, BUMP and preimage as well.
- `nowSecs` / `nowMilli` never read an uninitialized `timespec`.
- Benchmark `go.mod` uses a relative sibling checkout instead of the
  author's absolute path.
- Documented that `DerSignature.fromDer` only bounds-copies (strict DER is a
  script policy applied later).

### Changed

- CI runs the test suite in ReleaseSafe too, and the Go corpus job is now a
  required check (pinned to go-sdk `9af7ce7`).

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
