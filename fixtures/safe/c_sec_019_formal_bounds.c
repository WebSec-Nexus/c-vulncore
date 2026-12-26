// Fixture: C-SEC-019 (Safe) - Formal Array Bounds Guarded
#include <stdio.h>

void safe_bounds_access(int index) {
    int table[16];

    // Safe: Strict upper bound index < 16
    if (index >= 0 && index < 16) {
        table[index] = 42;
    }

    // Safe: Strictly bounded loop invariant i < 10
    int buffer[10];
    for (int i = 0; i < 10; i++) {
        buffer[i] = i * 2;
    }
}

int main(void) {
    safe_bounds_access(5);
    return 0;
}
