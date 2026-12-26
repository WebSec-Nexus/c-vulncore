// Test Fixture: Vulnerable to C-SEC-049 (Privacy Amplification Toeplitz Matrix Defect & Unpurged Entropy)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Weak PRNG used for Toeplitz hash matrix seed
void generate_toeplitz_seed(uint8_t *toeplitz_seed, size_t seed_len) {
    // Vulnerable: Using weak rand() to generate Toeplitz matrix seed
    for (size_t i = 0; i < seed_len; i++) {
        toeplitz_seed[i] = (uint8_t)(rand() % 256);
    }
}

// 2. Output key length calculated without deducting reconciliation leakage (Leak_IR)
int privacy_amplification_compress(size_t in_bits) {
    // Vulnerable: Output length set equal to input length without subtracting leak_ir!
    size_t out_bits = in_bits;
    return (int)out_bits;
}

// 3. Raw sifted key buffer not wiped after privacy amplification completes
int execute_privacy_amplification(uint8_t *sifted_key, size_t key_len, const uint8_t *seed, uint8_t *final_key) {
    // Perform extraction into final_key
    toeplitz_extract_key(sifted_key, key_len, seed, final_key);

    // Vulnerable: Returning without zeroizing/wiping sifted_key buffer!
    return 0;
}
