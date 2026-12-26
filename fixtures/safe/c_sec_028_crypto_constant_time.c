// Safe Cryptographic Verification - C-SEC-028
// Constant-Time Secret Flow & Timing Leak Resilient Implementations

#include <stddef.h>
#include <stdint.h>

// Mock OpenSSL & libsodium constant-time comparison primitives
int CRYPTO_memcmp(const void *a, const void *b, size_t len);
int sodium_memcmp(const void *a, const void *b, size_t len);

// 1. Safe: Using OpenSSL CRYPTO_memcmp to compare cryptographic MAC tags
int verify_hmac_tag_safe(const uint8_t *computed_mac, const uint8_t *expected_tag, size_t len) {
    if (CRYPTO_memcmp(computed_mac, expected_tag, len) == 0) {
        return 1;
    }
    return 0;
}

// 2. Safe: Constant-time bitwise accumulator without early exit
int verify_secret_token_safe(const uint8_t *user_token, const uint8_t *secret_key, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (user_token[i] ^ secret_key[i]);
    }
    return diff == 0;
}

// 3. Safe: Branchless selection in cryptographic arithmetic
uint32_t crypto_pow_mod_safe(uint32_t base, uint32_t secret_exp, uint32_t mod) {
    uint32_t result = 1;
    for (int i = 0; i < 32; i++) {
        uint32_t bit = (secret_exp >> i) & 1;
        uint32_t mask = -bit;
        uint32_t next_val = (result * base) % mod;
        result = (mask & next_val) | (~mask & result); // Branchless selection
        base = (base * base) % mod;
    }
    return result;
}
