// Test Fixture: Safe against C-SEC-037 (SP 800-90B Health Tests, Toeplitz Extractor & Dead-Time Window)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define SPAD_DEAD_TIME_NS 50

// 1. Safe Optical QRNG Driver with SP 800-90B Health Tests and Toeplitz Extraction
int qrng_harvest_entropy_safe(uint8_t *output_buffer, size_t num_bytes) {
    uint32_t raw_adc_samples[256];
    sample_photonic_adc(raw_adc_samples, 256);

    // Safe: NIST SP 800-90B continuous health testing (RCT and APT)
    if (!sp80090b_continuous_health_check(raw_adc_samples, 256)) {
        return -1; // Entropy failure abort
    }

    // Safe: Information-theoretically secure Toeplitz matrix universal hashing extractor
    toeplitz_hash_extractor(raw_adc_samples, sizeof(raw_adc_samples), output_buffer, num_bytes);
    return 0;
}

// 2. Safe SPAD Detector with Afterpulse Blanking Window Filtering
int spad_read_arrival_times_safe(uint64_t *timestamps, size_t count) {
    uint64_t last_time = 0;
    size_t valid = 0;

    while (valid < count) {
        uint64_t curr = spad_read_arrival_ns();
        // Safe: Enforce afterpulse blanking window / dead-time holdoff
        if ((curr - last_time) >= SPAD_DEAD_TIME_NS) {
            timestamps[valid++] = curr;
            last_time = curr;
        }
    }
    return 0;
}
