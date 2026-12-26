// Fixture: C-SEC-025 (Safe) - Constant-Time Cache-Resistant Table Lookup
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
};

// Safe: Constant-time S-box lookup scans all cache lines symmetrically
static uint8_t constant_time_sbox_lookup(uint8_t index) {
    uint8_t result = 0;
    for (size_t i = 0; i < 256; i++) {
        uint8_t mask = -(uint8_t)(i == index);
        result |= (sbox[i] & mask);
    }
    return result;
}

void aes_sub_bytes_safe(const uint8_t *secret_key, size_t key_len, uint8_t *out) {
    for (size_t i = 0; i < key_len; i++) {
        out[i] = constant_time_sbox_lookup(secret_key[i]);
    }
}

int main(void) {
    uint8_t key[16] = "supersecretkey!";
    uint8_t out[16];
    aes_sub_bytes_safe(key, 16, out);
    return 0;
}
