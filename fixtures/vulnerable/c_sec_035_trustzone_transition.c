// Test Fixture: Vulnerable to C-SEC-035 (TrustZone World Transition & Register Remnants)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static uint8_t secure_key_store[64];

// 1. Unvalidated Normal World SMC Pointer & Unscrubbed Register Leakage
int smc_crypto_handler(void *req_buf, size_t len) {
    if (len > sizeof(secure_key_store)) return -1;

    // Vulnerable: Directly copies from Normal World pointer without validating it resides in Non-Secure RAM
    memcpy(secure_key_store, req_buf, len);

    // Vulnerable: Exits Secure World / SMC handler without scrubbing general-purpose registers
    return 0;
}

// 2. World State Desynchronization during World Switch
void smc_dispatch_world_switch_transition(int call_id) {
    printf("Dispatching world switch: %d\n", call_id);
    // Vulnerable: Missing world_state_lock serialization
}
