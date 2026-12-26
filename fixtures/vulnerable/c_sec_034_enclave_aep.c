// Test Fixture: Vulnerable to C-SEC-034 (Enclave AEP Controlled-Channel Leakage)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// Simulated Enclave S-box Table spanning multiple 4KB pages
static const uint32_t sbox[1024];

// 1. Secret-Dependent Branching inside Enclave (Induces page faults observable by AEP handler)
void enclave_process_private_key(const uint8_t *secret_key, size_t key_len) {
    uint32_t accumulator = 0;
    for (size_t i = 0; i < key_len; i++) {
        // Vulnerable: Branch condition directly depends on secret key byte
        if ((secret_key[i] >> 3) & 1) {
            accumulator += 42;
        } else {
            accumulator -= 17;
        }
    }
    printf("Processed accumulator: %u\n", accumulator);
}

// 2. Secret-Indexed Array Lookup (Multi-page access telemetry leak)
uint32_t enclave_lookup_secret(const uint8_t *priv_token, size_t token_len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < token_len; i++) {
        // Vulnerable: Table index is directly derived from private token
        sum ^= sbox[priv_token[i]];
    }
    return sum;
}

// 3. Unmasked Enclave AEP / Exception Handler
void setup_enclave_handlers(void) {
    // Vulnerable: Registers AEP handler without fault address scrubbing
    sgx_register_exception_handler(0, NULL);
}
