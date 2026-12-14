# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them privately
via GitHub's "Report a vulnerability" (Security advisories) on
https://github.com/samooth/bsvz or by email to the maintainer listed in the
repository profile.

Include: affected version/commit, a description of the impact, and a minimal
reproduction (input bytes or a failing test) when possible.

We aim to acknowledge reports within a few days, agree on a disclosure
timeline, and credit reporters in the advisory unless they prefer otherwise.

## Supported versions

Fixes land on `main`; tagged releases from the latest minor series get
security fixes.

## Scope

This library handles untrusted network data (transactions, BEEF/BUMP proofs,
scripts) and key material, so the following are in scope:

- memory safety and panics reachable from untrusted input,
- consensus divergences in script execution or sighash,
- incorrect cryptography (signatures, ECDH, ECIES, key derivation),
- secret leakage (non-constant-time comparisons, missing zeroization).

Everything is best-effort software; it has not been independently audited.
Do not rely on it as the only protection for high-value keys.
