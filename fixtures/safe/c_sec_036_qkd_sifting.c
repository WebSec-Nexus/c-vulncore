// Test Fixture: Safe against C-SEC-036 (QKD Strict QBER Abort, Purged Bits & Authenticated Sifting)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define MAX_QBER_THRESHOLD 0.11f

// 1. Safe BB84 Reconciliation with Strict QBER Abort and Zeroization
int bb84_reconcile_session_safe(uint8_t *sifted_key, size_t key_len, size_t error_count, size_t sample_len) {
    double qber = (double)error_count / (double)sample_len;

    // Safe: Strict information-theoretic threshold abort gate with zeroization
    if (qber > MAX_QBER_THRESHOLD || qber < 0.0) {
        memset_s(sifted_key, key_len, 0, key_len);
        return -1; // QKD_ABORT_EAVESDROPPER_DETECTED
    }

    cascade_reconciliation(sifted_key, key_len);
    privacy_amplification(sifted_key, key_len);
    return 0;
}

// 2. Safe Public Test Bits with Explicit Purging Before Privacy Amplification
int qkd_process_test_bits_safe(uint8_t *sifted_key, size_t key_len) {
    uint8_t test_bits[64];
    sample_test_bits(sifted_key, test_bits, 64);
    disclose_test_bits(test_bits, 64);

    // Safe: Explicitly purge disclosed test bits before privacy amplification
    purge_disclosed_test_bits(sifted_key, key_len, 64);
    privacy_amplification(sifted_key, key_len);
    return 0;
}

// 3. Safe Decoy-State Single-Photon Yield with Mathematical Bounds Check
double decoy_state_calculate_yield_safe(double gain_mu, double gain_nu, double mu, double nu) {
    double calc_y1 = (gain_mu - gain_nu) / (mu - nu);
    // Safe: Statistical lower and upper bound assertion
    if (calc_y1 < 0.0 || calc_y1 > 1.0) {
        return -1.0; // Statistical anomaly abort
    }
    return calc_y1;
}

// 4. Safe Authenticated Classical Sifting Channel
int qkd_announce_bases_safe(const uint8_t *basis_choices, size_t count) {
    // Safe: Authenticated with Wegman-Carter MAC
    send_sifting_bases_hmac_auth(basis_choices, count);
    return 0;
}
