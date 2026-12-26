// Test Fixture: Vulnerable to C-SEC-051 (Hypervisor GPA Aliasing & Confidential Page Size Desync)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

// 1. Insecure hardcoded shared bit masking without CPU phys_bits check
uint64_t set_gpa_shared(uint64_t gpa) {
    // Vulnerable: Hardcoded bit 51 manipulation without dynamic physical bits query
    uint64_t shared_gpa = gpa | (1ULL << 51);
    return shared_gpa;
}

// 2. Unhandled page size mismatch in pvalidate
int validate_guest_memory_page(void *vaddr) {
    // Vulnerable: Return code unchecked for PVALIDATE_FAIL_SIZEMISMATCH
    // Vulnerable: Double validation state unchecked for PVALIDATE_ALREADY_VALIDATED
    int rc = pvalidate((unsigned long)vaddr, 0, 1);
    if (rc != 0) {
        return -1;
    }
    return 0;
}

// 3. Multi-mapping GPA aliasing in range acceptance
int accept_guest_memory_range(uint64_t start_gpa, size_t num_pages) {
    // Vulnerable: Direct range acceptance without verifying GPA collisions or existing mappings
    int ret = tdx_accept_memory(start_gpa, num_pages);
    return ret;
}
