# Low-Level Notes

## Module reference

For the authoritative module index, use the root [README](../../README.md#module-layout).

## Core low-level surfaces

- `bsvz.primitives`
  - hex, varint, base58, chainhash, BIP32, BIP39, AES, DRBG, Shamir shares
- `bsvz.crypto`
  - hash helpers, secp256k1, DER signatures, compact signatures, ECIES
- `bsvz.script`
  - parser, builder, ASM, type detection, engine, policy flags
- `bsvz.transaction`
  - raw format, extended format, sighash, builder, BEEF
- `bsvz.spv`
  - MerklePath, header shape, SPV verification
- `bsvz.broadcast`
  - WhatsOnChain, TAAL, ARC HTTP clients

## Testing and corpus coverage

Run:

```bash
zig build test
```

The test run prints two summaries. The script corpus (go-sdk v1.7.11, read from `../go-sdk`) runs every executable row once, and each must give the node's verdict and error class; only comment rows are not run. The node vectors run every case in `tests/data/node_cases.json` under each of its node words, and each must give the verdict and error class bitcoin-sv recorded in `tests/data/node_vectors.json`; the root README says how to regenerate them.
