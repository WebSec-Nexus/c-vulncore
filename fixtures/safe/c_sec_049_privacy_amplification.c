// Test Fixture: Safe against C-SEC-049 (Cryptographic QRNG Seed, Leak_IR Deduction & Zeroized Sifted Key)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Safe QRNG quantum entropy source used for Toeplitz hash seed
void generate_toeplitz_seed_safe(uint8_t *toeplitz_seed, size_t seed_len) {
    // Safe: Using cryptographically secure quantum random number generator
    qrng_get_random_bytes(toeplitz_seed, seed_len);
}

// 2. Safe Leftover Hash Lemma bound deduction including Leak_IR and security parameter
int privacy_amplification_compress_safe(size_t in_bits, size_t leak_ir, double h_qber, size_t security_param) {
    // Safe: Deducting both Shannon entropy loss and reconciliation leakage
    size_t out_bits = (size_t)((double)in_bits * (1.0 - h_qber) - (double)leak_ir - 2.0 * (double)security_param);
    return (int)out_bits;
}

// 3. Safe explicit zeroization of raw sifted key memory buffer
int execute_privacy_amplification_safe(uint8_t *sifted_key, size_t key_len, const uint8_t *seed, uint8_t *final_key) {
    toeplitz_extract_key(sifted_key, key_len, seed, final_key);

    // Safe: Explicitly wipe sensitive raw key material before returning
    memset_s(sifted_key, key_len, 0, key_len);
    return 0;
}
