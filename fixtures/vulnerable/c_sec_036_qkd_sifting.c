// Test Fixture: Vulnerable to C-SEC-036 (QKD Sifting Protocol & QBER Threshold Bypass)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. QBER computed without strict abort gate prior to reconciliation (Soft warning only)
int bb84_reconcile_session(uint8_t *sifted_key, size_t key_len, size_t error_count, size_t sample_len) {
    // Vulnerable: QBER calculated from sample
    double qber = (double)error_count / (double)sample_len;

    // Vulnerable: Soft warning only without aborting or zeroizing sifted_key!
    if (qber > 0.11) {
        printf("WARNING: High QBER observed: %f\n", qber);
    }

    // Vulnerable: Proceeding directly to cascade error correction and key generation
    cascade_reconciliation(sifted_key, key_len);
    privacy_amplification(sifted_key, key_len);
    return 0;
}

// 2. Publicly Disclosed Test Bits not purged before privacy amplification
int qkd_process_test_bits(uint8_t *sifted_key, size_t key_len) {
    uint8_t test_bits[64];
    // Vulnerable: Disclosing test sample bits over classical channel
    sample_test_bits(sifted_key, test_bits, 64);
    disclose_test_bits(test_bits, 64);

    // Vulnerable: Privacy amplification called without purging test bits!
    privacy_amplification(sifted_key, key_len);
    return 0;
}

// 3. Decoy-State QKD Single-Photon Yield calculation without bounds check
double decoy_state_calculate_yield(double gain_mu, double gain_nu, double mu, double nu) {
    // Vulnerable: Y1 calculated without non-negativity and probability bounds verification
    double calc_y1 = (gain_mu - gain_nu) / (mu - nu);
    return calc_y1;
}

// 4. Unauthenticated Classical Sifting Channel
int qkd_announce_bases(const uint8_t *basis_choices, size_t count) {
    // Vulnerable: Announcing basis choices without MAC/HMAC authentication
    send_sifting_bases(basis_choices, count);
    return 0;
}
