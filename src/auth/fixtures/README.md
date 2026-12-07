# Certificate test vectors

`certificate_vectors.json` is produced by Go so the bytes match **github.com/bsv-blockchain/go-sdk** `auth/certificates` exactly.

Regenerate:

```bash
cd tests/support/certificate_vectors
go run . > ../../../src/auth/fixtures/certificate_vectors.json
```

- **issued**: certificates from `IssueCertificateForSubject` (encrypted fields, keyring for the subject). Field keys and IVs are random in go-sdk, so each run differs; each row records the field keys the subject decrypts from its keyring. Zig asserts the serialization, the signature, the field decryption, re-encryption with the recorded IV, and the keyring.
- **signed**: certificates with the fields given, signed by `Certificate.Sign` (plaintext fields, no fields, a non-null revocation outpoint, a value longer than 252 bytes). Zig asserts the serialization and the signature.
