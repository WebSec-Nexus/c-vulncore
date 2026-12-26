// Test Fixture: Vulnerable to C-SEC-056 (Stateful Hash-Based Signature OTS Key Reuse, Counter Exhaustion & Parameter Mismatch)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>

struct lms_private_key {
    uint32_t q;
    uint32_t h;
    uint32_t w;
    uint8_t seed[32];
};

struct xmss_key {
    uint32_t index;
    uint32_t tree_height;
    uint32_t winternitz;
    uint8_t seed[32];
};

extern int lms_sign(struct lms_private_key *key, const uint8_t *msg, size_t len, uint32_t ots_index);
extern int xmss_sign(struct xmss_key *key, const uint8_t *msg, size_t len, uint32_t leaf_index);

// 1. Static literal 0 OTS index passed to LMS signing routine (Catastrophic OTS Key Reuse)
int vulnerable_lms_static_index(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    // Reusing index 0 for all signatures
    return lms_sign(key, msg, len, 0);
}

// 2. Signature counter increment without Merkle tree exhaustion check (q >= 1 << h)
int vulnerable_lms_counter_exhaustion(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    // Advances index q without checking if key->q < (1ULL << key->h)
    uint32_t cur_q = key->q++;
    return lms_sign(key, msg, len, cur_q);
}

// 3. Setting invalid Winternitz parameter w and invalid Merkle tree height h
void vulnerable_lms_invalid_parameters(struct lms_private_key *key) {
    // RFC 8554 requires w in {1, 2, 4, 8}; w=3 is strictly invalid
    key->w = 3;
    // RFC 8554 requires h in {5, 10, 15, 20, 25}; h=7 is strictly invalid
    key->h = 7;
}
