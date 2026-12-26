// Vulnerable Cryptographic Verification - C-SEC-028
// Non-Constant-Time Secret Flow & Timing Side-Channel Leaks

#include <string.h>
#include <stdint.h>

// 1. Vulnerable: Using standard memcmp to verify cryptographic authentication tag (timing oracle)
int verify_hmac_tag(const uint8_t *computed_mac, const uint8_t *expected_tag, size_t len) {
    if (memcmp(computed_mac, expected_tag, len) == 0) {
        return 1;
    }
    return 0;
}

// 2. Vulnerable: Early-exit loop comparing secret password buffer byte-by-byte
int verify_secret_token(const uint8_t *user_token, const uint8_t *secret_key, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (user_token[i] != secret_key[i]) {
            return 0; // Leaks matching prefix length via execution latency
        }
    }
    return 1;
}

// 3. Vulnerable: Secret-dependent branching in modular exponentiation / scalar mult
uint32_t crypto_pow_mod(uint32_t base, uint32_t secret_exp, uint32_t mod) {
    uint32_t result = 1;
    for (int i = 0; i < 32; i++) {
        if ((secret_exp >> i) & 1) { // Secret-dependent branch leaks exponent bits
            result = (result * base) % mod;
        }
        base = (base * base) % mod;
    }
    return result;
}
