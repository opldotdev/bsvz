# Contributing

## Building and testing

Requirements: Zig `0.16.0` or newer (CI verifies 0.16.0 and 0.17.0).

```bash
zig build                 # libraries (bsvz, bsvz_c) + benchmark binary
zig build test            # unit + integration tests + C ABI smoke test
zig build test -Doptimize=ReleaseFast
zig build examples        # compile every example
zig build bench           # script engine benchmarks
```

## Go script corpus

The script interpreter is validated against the Go SDK corpus. It is optional
locally, but CI runs it as a required check:

```bash
# sibling checkout of bsv-blockchain/go-sdk, pinned to 9af7ce7
git clone https://github.com/bsv-blockchain/go-sdk ../go-sdk
git -C ../go-sdk checkout 9af7ce7

BSVZ_REQUIRE_EXTERNAL_CORPORA=1 zig build test
```

Without the corpus those suites skip with `error.SkipZigTest`; with
`BSVZ_REQUIRE_EXTERNAL_CORPORA=1` a missing corpus is an error.

## Fuzzing

```bash
zig build fuzz --fuzz=2000
```

The fuzz artifact is built with the LLVM backend: the self-hosted x86_64
backend does not emit the sancov instrumentation the fuzzer needs
(`corrupted coverage file ... pcs_len was zero`). New fuzz targets live in
`tests/fuzz.zig`.

## Code style

- Format Zig sources with `zig fmt` from **Zig 0.16.0**. The 0.17 formatter
  rewrites `@intFromEnum`/`@enumFromInt` into builtins that do not exist in
  0.16, so do not run it on this repository.
- Keep public APIs documented with `///` and modules with `//!`.
- Memory ownership is explicit: functions that allocate take an allocator and
  document who frees the result.
- Add a regression test for every bug fix.

## Commits

Small, focused commits with a `type: summary` subject (`fix:`, `feat:`,
`refactor:`, `test:`, `ci:`, `docs:`, `build:`, `release:`). Mention the user
visible effect in the body when it is not obvious.
