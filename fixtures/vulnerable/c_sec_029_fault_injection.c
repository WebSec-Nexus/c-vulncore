// Vulnerable Cryptographic & Decision Flow - C-SEC-029
// Susceptible to Differential Fault Analysis (DFA) & Glitch Instruction Skips

#include <stdint.h>
#include <stdbool.h>

void grant_access(void);
int verify_signature(const uint8_t *msg, const uint8_t *sig);
void rsa_crt_calculate(uint8_t *sig, const uint8_t *msg, void *priv_key);

// 1. Vulnerable: Single-check critical authorization gate (clock/voltage jump skip)
void auth_service_login(const uint8_t *msg, const uint8_t *sig) {
    if (verify_signature(msg, sig) == 0) {
        grant_access(); // Glitch skips conditional jump to gain root execution
    }
}

// 2. Vulnerable: Single-bit boolean security flag (laser/EM bit-flip susceptible)
void check_user_permission(void) {
    bool is_admin = false; // Hamming distance = 1 from true
    if (is_admin) {
        grant_access();
    }
}

// 3. Vulnerable: Cryptographic round loop without post-loop iteration verification
void aes_cipher_rounds(uint8_t *state, const uint8_t *round_keys) {
    for (int round = 0; round < 10; round++) {
        // Round transformations (SubBytes, ShiftRows, MixColumns, AddRoundKey)
        state[0] ^= round_keys[round];
    }
    // Premature loop exit via glitch allows DFA key recovery on round 9
}

// 4. Vulnerable: RSA-CRT signature returned without public verification (Bellcore attack)
int rsa_sign_crt_operation(uint8_t *sig, const uint8_t *msg, void *priv_key) {
    rsa_crt_calculate(sig, msg, priv_key);
    return 0; // Fault during CRT exponentiation factors modulus
}
