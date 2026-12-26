// Safe Cryptographic & Decision Flow - C-SEC-029
// Hardened against Differential Fault Analysis (DFA) & Glitch Instruction Skips

#include <stdint.h>
#include <stdlib.h>

#define STATE_ADMIN_TRUE  0x5A5A5A5AU
#define STATE_ADMIN_FALSE 0xA5A5A5A5U

void grant_access(void);
int verify_signature(const uint8_t *msg, const uint8_t *sig);
int rsa_public_verify(const uint8_t *sig, const uint8_t *msg, void *pub_key);
void rsa_crt_calculate(uint8_t *sig, const uint8_t *msg, void *priv_key);

// 1. Safe: Redundant dual-check security gate with temporal separation and XOR parity
void auth_service_login_safe(const uint8_t *msg, const uint8_t *sig) {
    volatile uint32_t check1 = (verify_signature(msg, sig) == 0);
    volatile uint32_t check2 = (verify_signature(msg, sig) == 0);

    if ((check1 == 1) && (check2 == 1) && ((check1 ^ check2) == 0)) {
        grant_access();
    } else {
        abort(); // Glitch or tampering intercepted
    }
}

// 2. Safe: Multi-bit Hamming encoded state constants (Hamming Distance = 16)
void check_user_permission_safe(void) {
    volatile uint32_t current_admin_state = STATE_ADMIN_FALSE;
    if (current_admin_state == STATE_ADMIN_TRUE) {
        grant_access();
    }
}

// 3. Safe: Dual step counter with strict post-loop verification check
void aes_cipher_rounds_safe(uint8_t *state, const uint8_t *round_keys) {
    volatile int step_counter = 0;
    for (int round = 0; round < 10; round++) {
        step_counter++;
        state[0] ^= round_keys[round];
    }
    if (step_counter != 10) {
        abort(); // Loop truncation glitch intercepted
    }
}

// 4. Safe: RSA-CRT Bellcore protection with public exponent verification
int rsa_sign_crt_operation_safe(uint8_t *sig, const uint8_t *msg, void *priv_key, void *pub_key) {
    rsa_crt_calculate(sig, msg, priv_key);
    if (rsa_public_verify(sig, msg, pub_key) != 0) {
        return -1; // Fault detected during modular exponentiation
    }
    return 0;
}
