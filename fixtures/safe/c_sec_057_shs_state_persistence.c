// Test Fixture: Safe against C-SEC-057 (Stateful Signature State Persistence Non-Atomic Flush Race Hazard)
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <pthread.h>

struct lms_private_key {
    uint32_t q;
    uint32_t h;
    pthread_mutex_t lock;
    char state_path[256];
    uint8_t seed[32];
};

extern int lms_sign(struct lms_private_key *key, const uint8_t *msg, size_t len, uint32_t ots_index);

static int commit_state_atomic(const char *path, uint32_t q) {
    char tmp[280];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *fp = fopen(tmp, "wb");
    if (!fp) return -1;
    if (fwrite(&q, sizeof(uint32_t), 1, fp) != 1) {
        fclose(fp);
        unlink(tmp);
        return -1;
    }
    fflush(fp);
    int fd = fileno(fp);
    if (fd >= 0) fsync(fd);
    fclose(fp);
    return rename(tmp, path);
}

// Safe: Mutex concurrency guard, tree exhaustion check, write-ahead persistent flush with fsync & atomic rename
int safe_lms_atomic_persistent_sign(struct lms_private_key *key, const uint8_t *msg, size_t len) {
    if (!key || !msg) return -1;

    pthread_mutex_lock(&key->lock);

    if (key->q >= (1ULL << key->h)) {
        pthread_mutex_unlock(&key->lock);
        return -1;
    }

    uint32_t reserved_q = key->q;
    uint32_t next_q = reserved_q + 1;

    // Write-ahead persistence committed BEFORE releasing signature
    if (commit_state_atomic(key->state_path, next_q) != 0) {
        pthread_mutex_unlock(&key->lock);
        return -1;
    }

    key->q = next_q;
    pthread_mutex_unlock(&key->lock);

    return lms_sign(key, msg, len, reserved_q);
}
