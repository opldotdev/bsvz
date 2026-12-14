/* C ABI smoke test: exercises the documented contract of include/bsvz.h.
 * Built and run by `zig build test` on native targets. */
#include "bsvz.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    char out[300];
    size_t out_len = 0;
    int rc;

    /* A short buffer must be reported, never overflowed. */
    rc = bsvz_mnemonic_generate(128, out, 8, &out_len);
    assert(rc == -3);

    /* Invalid entropy sizes are input errors. */
    rc = bsvz_mnemonic_generate(-1, out, sizeof(out), &out_len);
    assert(rc == -1);
    rc = bsvz_mnemonic_generate(999, out, sizeof(out), &out_len);
    assert(rc == -1);

    /* NULL output buffer. */
    rc = bsvz_mnemonic_generate(128, NULL, 0, &out_len);
    assert(rc == -1);

    rc = bsvz_mnemonic_generate(128, out, sizeof(out), &out_len);
    assert(rc == 0 && out_len > 0);

    /* Seed derivation: exactly 64 bytes. */
    unsigned char seed[64];
    rc = bsvz_mnemonic_to_seed(out, out_len, "", 0, seed, sizeof(seed));
    assert(rc == 0);
    rc = bsvz_mnemonic_to_seed(out, out_len, "", 0, seed, sizeof(seed) - 1);
    assert(rc == -3);

    /* HD key serialization and capacity handling. */
    char xprv[120];
    size_t xprv_len = 0;
    rc = bsvz_hd_from_seed(seed, sizeof(seed), xprv, sizeof(xprv), &xprv_len);
    assert(rc == 0 && xprv_len > 0);
    rc = bsvz_hd_from_seed(seed, sizeof(seed), xprv, 4, &xprv_len);
    assert(rc == -3);

    /* WIF roundtrip. */
    unsigned char priv[32] = {0};
    priv[31] = 1;
    char wif[80];
    size_t wif_len = 0;
    rc = bsvz_privkey_to_wif(priv, wif, sizeof(wif), &wif_len);
    assert(rc == 0 && wif_len > 0);

    unsigned char back[32];
    rc = bsvz_wif_to_privkey(wif, wif_len, back, sizeof(back));
    assert(rc == 0 && memcmp(priv, back, sizeof(priv)) == 0);
    rc = bsvz_wif_to_privkey(wif, wif_len, back, sizeof(back) - 1);
    assert(rc == -3);

    /* Private key -> public key -> address. */
    unsigned char pubkey[33];
    rc = bsvz_privkey_to_pubkey(priv, pubkey, sizeof(pubkey));
    assert(rc == 0);

    char addr[64];
    size_t addr_len = 0;
    rc = bsvz_pubkey_to_address(pubkey, sizeof(pubkey), addr, sizeof(addr), &addr_len);
    assert(rc == 0 && addr_len > 0);

    /* BRC-77 anyone sign/verify roundtrip. */
    unsigned char sig[300];
    size_t sig_len = 0;
    rc = bsvz_brc77_sign_anyone(priv, "hello", 5, sig, sizeof(sig), &sig_len);
    assert(rc == 0 && sig_len > 0);
    rc = bsvz_brc77_verify_anyone("hello", 5, sig, sig_len);
    assert(rc == 0);
    rc = bsvz_brc77_verify_anyone("hellx", 5, sig, sig_len);
    assert(rc != 0);

    printf("C ABI smoke test passed\n");
    return 0;
}
