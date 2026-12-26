// Test Fixture: Vulnerable to C-SEC-037 (Photonic Entropy Source Predictability & Health Test Omission)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// 1. Raw Photonic Entropy Driver without SP 800-90B Health Tests and Unconditioned Output
int qrng_harvest_entropy_raw(uint8_t *output_buffer, size_t num_bytes) {
    uint32_t raw_adc_samples[256];

    // Vulnerable: Read raw optical phase noise without continuous health test (RCT/APT)
    sample_photonic_adc(raw_adc_samples, 256);

    // Vulnerable: Direct transfer to random output buffer without debiasing or hashing
    memcpy(output_buffer, raw_adc_samples, num_bytes);
    return 0;
}

// 2. SPAD Arrival Timestamps without Afterpulse Blanking Window
int spad_read_arrival_times(uint64_t *timestamps, size_t count) {
    for (size_t i = 0; i < count; i++) {
        // Vulnerable: Read raw SPAD arrival time without afterpulse blanking window
        timestamps[i] = spad_read_arrival_ns();
    }
    return 0;
}
