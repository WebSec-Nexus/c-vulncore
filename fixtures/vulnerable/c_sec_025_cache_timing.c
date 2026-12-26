// Fixture: C-SEC-025 (Vulnerable) - Secret-Dependent Cache Line Timing Leak
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
};

void aes_sub_bytes_vulnerable(const uint8_t *secret_key, size_t key_len, uint8_t *out) {
    // Vulnerable: secret key byte directly indexes lookup table sbox.
    // Cache line hit/miss latency discloses secret key byte values to local cache attackers.
    for (size_t i = 0; i < key_len; i++) {
        uint8_t k = secret_key[i];
        out[i] = sbox[k];
    }
}

int main(void) {
    uint8_t key[16] = "supersecretkey!";
    uint8_t out[16];
    aes_sub_bytes_vulnerable(key, 16, out);
    return 0;
}
