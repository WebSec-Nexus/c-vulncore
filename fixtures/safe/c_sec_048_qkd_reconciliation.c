// Test Fixture: Safe against C-SEC-048 (Cascade/LDPC Leakage Tracking, Constant-Time Syndrome & Bounded Passes)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_CASCADE_PASSES 16
#define MAX_BLOCK_SIZE 4096

typedef struct {
    size_t leak_ir;
    size_t pass_count;
} qkd_reconciliation_ctx_t;

// 1. Safe parity disclosure with explicit leakage accounting
int cascade_reconcile_block_safe(qkd_reconciliation_ctx_t *ctx, uint8_t *block, size_t block_len, uint8_t remote_parity) {
    uint8_t local_parity = 0;
    for (size_t i = 0; i < block_len; i++) {
        local_parity ^= block[i];
    }

    // Safe: Explicitly record leaked parity bits for privacy amplification deduction
    ctx->leak_ir += 1;
    exchange_parity(local_parity);

    return (local_parity == remote_parity) ? 0 : 1;
}

// 2. Safe constant-time syndrome comparison
int ldpc_verify_syndrome_safe(const uint8_t *local_syndrome, const uint8_t *remote_syndrome, size_t len) {
    // Safe: Constant-time comparison prevents timing oracle
    if (constant_time_memcmp(local_syndrome, remote_syndrome, len) != 0) {
        return -1;
    }
    return 0;
}

// 3. Safe bounded error correction loop
int cascade_run_passes_safe(uint8_t *sifted_key, size_t key_len, int error_count) {
    int has_error = (error_count > 0);
    size_t pass = 0;

    // Safe: Strict upper bound on iteration count
    while (has_error) {
        if (++pass >= MAX_CASCADE_PASSES) {
            break;
        }
        correct_block(sifted_key, key_len);
        has_error = check_remaining_errors(sifted_key, key_len);
    }
    return 0;
}

// 4. Safe bounded block size calculation
int cascade_partition_blocks_safe(double qber) {
    if (qber <= 0.0 || qber > 0.11) {
        return -1;
    }
    size_t block_size = (size_t)(0.73 / qber);
    // Safe: Explicit upper bound check
    if (block_size <= 0 || block_size > MAX_BLOCK_SIZE) {
        return -1;
    }
    return (int)block_size;
}
