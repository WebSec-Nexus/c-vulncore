// Fixture: C-SEC-019 (Vulnerable) - Formal Array Bounds Violation
#include <stdio.h>

void trigger_bounds_overflow(int index) {
    int table[16];

    // Vulnerable: Off-by-one upper bound (<= 16 allows table[16])
    if (index >= 0 && index <= 16) {
        table[index] = 42;
    }

    // Vulnerable: Loop off-by-one indexing
    int buffer[10];
    for (int i = 0; i <= 10; i++) {
        buffer[i] = i * 2;
    }
}

int main(void) {
    trigger_bounds_overflow(16);
    return 0;
}
