// Fixture: C-SEC-022 (Vulnerable) - CHERI Capability Bounds & Provenance Violations
#include <stdio.h>
#include <stdlib.h>
#include <cheri/cheri.h>

void vulnerable_cheri_operations(void) {
    char buffer[64];

    // Initialize capability with 64-byte bounds
    char * __capability cap = (char * __capability)buffer;
    cap = cheri_bounds_set(cap, 64);

    // Vulnerable 1: Monotonicity violation - Attempting to expand capability bounds beyond 64 bytes
    char * __capability expanded = cheri_bounds_set(cap, 128);

    // Vulnerable 2: Provenance tag stripping - Casting capability to integer and back
    // Integer registers do not carry CHERI hardware tag bit; dereference triggers SIGPROT
    uintptr_t raw_addr = (uintptr_t)cap;
    char * __capability stripped = (char * __capability)raw_addr;
    *stripped = 'X';

    // Vulnerable 3: Permission escalation / violation - Store through read-only capability
    char * __capability ro_cap = cheri_perms_and(cap, CHERI_PERM_LOAD);
    *ro_cap = 'Z';

    // Vulnerable 4: Out-of-bounds offset assignment
    char * __capability oob_cap = cheri_offset_set(cap, 200);
}

int main(void) {
    vulnerable_cheri_operations();
    return 0;
}
