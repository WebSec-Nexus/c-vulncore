// Test Fixture: Vulnerable to C-SEC-048 (QKD Information Reconciliation Leakage & Syndrome Defect)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Untracked parity disclosure over public classical channel
int cascade_reconcile_block(uint8_t *block, size_t block_len, uint8_t remote_parity) {
    uint8_t local_parity = 0;
    for (size_t i = 0; i < block_len; i++) {
        local_parity ^= block[i];
    }

    // Vulnerable: Publicly exchanging block parity over classical channel without tracking leak_ir!
    exchange_parity(local_parity);

    return (local_parity == remote_parity) ? 0 : 1;
}

// 2. Non-constant-time syndrome comparison creating timing oracles
int ldpc_verify_syndrome(const uint8_t *local_syndrome, const uint8_t *remote_syndrome, size_t len) {
    // Vulnerable: Standard memcmp creates observable timing side-channel
    if (memcmp(local_syndrome, remote_syndrome, len) != 0) {
        return -1; // Syndrome mismatch
    }
    return 0;
}

// 3. Unbounded error correction while-loop
int cascade_run_passes(uint8_t *sifted_key, size_t key_len, int error_count) {
    int has_error = (error_count > 0);

    // Vulnerable: Iterating on error condition without maximum iteration bound
    while (has_error) {
        correct_block(sifted_key, key_len);
        has_error = check_remaining_errors(sifted_key, key_len);
    }
    return 0;
}

// 4. Unchecked dynamic block size calculation
int cascade_partition_blocks(double qber) {
    // Vulnerable: Dynamic block size computed without upper and lower bound assertion
    size_t block_size = (size_t)(0.73 / qber);
    return (int)block_size;
}
