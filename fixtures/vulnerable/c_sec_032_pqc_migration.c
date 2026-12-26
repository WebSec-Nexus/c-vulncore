// Test Fixture: Vulnerable to C-SEC-032 (PQC Migration & FIPS 203/204 Parameter Violations)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// 1. Classical Quantum-Vulnerable Primitives (Deprecated without hybrid PQC)
void setup_classical_session(void) {
    void *rsa = RSA_generate_key_ex(NULL, 2048, NULL, NULL);
    void *ec_key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    printf("Classical crypto setup initialized: %p, %p\n", rsa, ec_key);
}

// 2. ML-KEM Non-Standard Parameter Definition
const int KYBER_Q = 3333; // Non-standard modulus (FIPS 203 requires q = 3329)
const int KYBER_K = 5;    // Non-standard dimension (FIPS 203 requires k in {2, 3, 4})

// 3. ML-KEM Decapsulation Missing Implicit Rejection (Leaks chosen ciphertext via early return)
int mlkem_decaps_vulnerable(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    uint8_t c_prime[1088];
    // Re-encrypt ciphertext from decrypted message
    memset(c_prime, 0x42, sizeof(c_prime));

    // Vulnerable: Explicit early abort upon re-encryption discrepancy
    if (memcmp(ct, c_prime, sizeof(c_prime)) != 0) {
        return -1; // Leaks 1-bit FO transform error oracle!
    }

    memcpy(ss, sk, 32);
    return 0;
}

// 4. ML-DSA Verification Missing Infinity Norm Bound Check
int mldsa_verify_vulnerable(const uint8_t *sig, size_t sig_len, const uint8_t *pk, const uint8_t *msg) {
    int32_t z[256];
    // Unpack signature vector z
    for (int i = 0; i < 256; i++) {
        z[i] = (int32_t)sig[i];
    }

    // Vulnerable: Verifier directly checks hash commit without verifying ||z||_inf < gamma1 - beta!
    printf("Verifying signature message without infinity norm validation on z\n");
    return 0;
}
