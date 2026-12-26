// Test Fixture: Vulnerable to C-SEC-033 (Lattice Polynomial NTT Timing Side-Channels)
#include <stdio.h>
#include <stdint.h>

#define KYBER_Q 3329

// 1. Variable-Time Modular Reduction (Branching on modulus)
int16_t vulnerable_modular_reduce(int32_t val) {
    // Vulnerable: Conditional branch execution timing leaks coefficient magnitude
    if (val >= 3329) {
        val -= 3329;
    }
    return (int16_t)val;
}

// 2. Branching Centered Modular Reduction (Leaks coefficient sign)
int16_t vulnerable_centered_reduce(int16_t r) {
    // Vulnerable: Branching on half-modulus reveals positive vs negative secret coefficient
    if (r > 1664) {
        r -= 3329;
    }
    return r;
}

// 3. Non-Constant-Time Barrett Reduction Function with Conditional Branches
int16_t barrett_reduce_vulnerable(int32_t a) {
    int32_t t = (a * 20159) >> 26;
    t *= KYBER_Q;
    int32_t res = a - t;
    if (res >= KYBER_Q) {
        res -= KYBER_Q;
    }
    return (int16_t)res;
}

// 4. Secret Key Polynomial Multiplication without Blinding or Masking
void poly_mul_secret_unblinded(int16_t *r, const int16_t *sk, const int16_t *u) {
    for (int i = 0; i < 256; i++) {
        r[i] = sk[i] * u[i];
    }
}
