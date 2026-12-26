// Test Fixture: Safe against C-SEC-034 (Oblivious Memory Access & Scrubbed AEP Handler)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static const uint32_t sbox[1024];

// Safe branchless oblivious lookup across multi-page boundaries
static inline uint32_t enclave_oblivious_lookup(const uint32_t *table, size_t size, size_t secret_idx) {
    uint32_t result = 0;
    for (size_t i = 0; i < size; i++) {
        uint32_t mask = (uint32_t)(-(int)(i == secret_idx));
        result |= (table[i] & mask);
    }
    return result;
}

// 1. Safe Enclave Key Processing with Constant-Time Oblivious Select
void enclave_process_private_key_safe(const uint8_t *secret_key, size_t key_len) {
    uint32_t accumulator = 0;
    for (size_t i = 0; i < key_len; i++) {
        uint32_t bit = (secret_key[i] >> 3) & 1;
        uint32_t mask = (uint32_t)(-(int)bit);
        // Safe: Constant-time bitwise multiplexer without control-flow branch
        accumulator += (42 & mask) | ((-17) & ~mask);
    }
    printf("Safe accumulator: %u\n", accumulator);
}

// 2. Safe Oblivious Table Lookup (Zero page fault telemetry leakage)
uint32_t enclave_lookup_secret_safe(const uint8_t *priv_token, size_t token_len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < token_len; i++) {
        sum ^= enclave_oblivious_lookup(sbox, 1024, priv_token[i]);
    }
    return sum;
}

// 3. Safe AEP Handler with Verified Scrubbing
void setup_enclave_handlers_safe(void) {
    // Safe: Verified exception vector and scrubbed fault address register
    sgx_register_exception_handler(0, NULL);
    scrub_fault_addr();
}
