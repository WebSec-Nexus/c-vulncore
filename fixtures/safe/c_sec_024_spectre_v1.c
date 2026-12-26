// Fixture: C-SEC-024 (Safe) - Speculation Barrier Mitigated Bounds Check
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <immintrin.h>

unsigned int array1_size = 16;
uint8_t array1[160] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
uint8_t array2[256 * 512];

uint8_t victim_function_safe(size_t x) {
    if (x < array1_size) {
        // Safe: Speculation fence serializes instruction stream and suppresses bounds bypass
        _mm_lfence();
        uint8_t val = array1[x];
        return array2[val * 512];
    }
    return 0;
}

int main(void) {
    victim_function_safe(5);
    return 0;
}
