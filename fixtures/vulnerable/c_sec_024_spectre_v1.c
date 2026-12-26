// Fixture: C-SEC-024 (Vulnerable) - Speculative Bounds Check Bypass (Spectre-v1)
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

unsigned int array1_size = 16;
uint8_t array1[160] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
uint8_t array2[256 * 512];

uint8_t victim_function_vulnerable(size_t x) {
    if (x < array1_size) {
        // Vulnerable: Branch predictor misprediction allows speculative out-of-bounds read
        // from array1[x]. The dependent load from array2 transmits leaked secret into cache lines.
        // Missing speculation barrier (_mm_lfence() or array_index_nospec()).
        uint8_t val = array1[x];
        return array2[val * 512];
    }
    return 0;
}

int main(void) {
    victim_function_vulnerable(5);
    return 0;
}
