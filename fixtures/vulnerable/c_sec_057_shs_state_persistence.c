// Test Fixture: Vulnerable to C-SEC-057 (Stateful Signature State Persistence Non-Atomic Flush Race Hazard)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

struct lms_private_key {
    uint32_t q;
    uint32_t h;
    char state_path[256];
    uint8_t seed[32];
};

extern int lms_sign(struct lms_private_key *key, const uint8_t *msg, size_t len, uint32_t ots_index);

// 1. Volatile index advance without non-volatile persistence (Lost on power failure / reboot)
int vulnerable_lms_volatile_only_sign(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    uint32_t reserved_q = key->q++;
    // No save_state, nvram_write, or disk flush executed!
    return lms_sign(key, msg, len, reserved_q);
}

// 2. Non-atomic file write without fsync() or atomic rename()
int vulnerable_lms_non_atomic_file_write(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    uint32_t next_q = key->q + 1;

    // Truncates state file directly; if power fails here, state is lost/zeroed!
    FILE *fp = fopen(key->state_path, "wb");
    if (!fp) return -1;
    fwrite(&next_q, sizeof(uint32_t), 1, fp);
    fclose(fp); // No fsync() and no atomic rename!

    key->q = next_q;
    return lms_sign(key, msg, len, next_q - 1);
}

// 3. Multi-threaded signing mutating shared state without mutex or atomic operations
int vulnerable_lms_concurrent_race(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    // Shared key->q modified concurrently across threads with zero synchronization!
    uint32_t q = key->q;
    key->q = q + 1;
    return lms_sign(key, msg, len, q);
}
