// Fixture: C-SEC-022 (Safe) - CHERI Capability Bounds & Provenance Monotonically Preserved
#include <stdio.h>
#include <stdlib.h>
#include <cheri/cheri.h>

void safe_cheri_operations(void) {
    char buffer[64];

    // Safe: Initialize capability from valid memory buffer
    char * __capability cap = (char * __capability)buffer;
    cap = cheri_bounds_set(cap, 64);

    // Safe: Monotonic narrowing of capability bounds for sub-object safety
    char * __capability sub_cap = cheri_bounds_set(cap, 32);

    // Safe: In-bounds offset manipulation (offset 16 < length 32)
    char * __capability bounded_ptr = cheri_offset_set(sub_cap, 16);

    // Safe: Dereference valid capability with intact hardware tag
    *bounded_ptr = 'K';
}

int main(void) {
    safe_cheri_operations();
    return 0;
}
