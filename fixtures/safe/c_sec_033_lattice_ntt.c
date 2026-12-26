// Test Fixture: Safe against C-SEC-033 (Constant-Time Lattice Modular Reduction)
#include <stdio.h>
#include <stdint.h>

// 1. Safe Branchless Barrett Modular Reduction
int16_t safe_barrett_reduce_q3329(int32_t a) {
    const int32_t v = ((1U << 26) + 3329 / 2) / 3329;
    int32_t t = (int32_t)(((int64_t)v * a + (1 << 25)) >> 26);
    t *= 3329;
    return (int16_t)(a - t);
}

// 2. Safe Branchless Centered Reduction (range [ -1664, 1664 ])
int16_t safe_centered_reduce_q3329(int16_t r) {
    int16_t diff = 1664 - r;
    int16_t mask = diff >> 15;
    return r - (mask & 3329);
}

// 3. Masked Secret Key Polynomial Multiplication
void poly_mul_secret_masked(int16_t *r, const int16_t *sk, const int16_t *u, const int16_t *mask) {
    for (int i = 0; i < 256; i++) {
        int16_t blinded_sk = sk[i] ^ mask[i];
        r[i] = blinded_sk * u[i];
    }
}
