// Test Fixture: Safe against C-SEC-056 (Stateful Hash-Based Signature OTS Key Reuse, Counter Exhaustion & Parameter Mismatch)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define LMS_ERR_KEY_EXHAUSTED -1
#define LMS_SUCCESS 0

struct lms_private_key {
    uint32_t q;
    uint32_t h;
    uint32_t w;
    uint8_t seed[32];
};

extern int lms_sign(struct lms_private_key *key, const uint8_t *msg, size_t len, uint32_t ots_index);

// Safe: Verifies Merkle tree capacity (q < 1 << h) before index reservation and signing
int safe_lms_guarded_sign(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    if (!key || !msg) return -1;

    // Strict tree capacity bound check
    if (key->q >= (1ULL << key->h)) {
        return LMS_ERR_KEY_EXHAUSTED;
    }

    uint32_t reserved_q = key->q++;
    return lms_sign(key, msg, len, reserved_q);
}

// Safe: Configures standard RFC 8554 parameters
void safe_lms_valid_parameters(struct lms_private_key *key) {
    // Standard RFC 8554 parameters: h=10, w=4
    key->h = 10;
    key->w = 4;
}
