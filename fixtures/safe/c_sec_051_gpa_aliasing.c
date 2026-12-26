// Test Fixture: Safe against C-SEC-051 (Dynamic Phys-Bits Masking, Size-Mismatch Split & Alias Checks)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#define PVALIDATE_FAIL_SIZEMISMATCH 6
#define PVALIDATE_ALREADY_VALIDATED 1

// 1. Safe dynamic shared mask derived from host CPU physical address bits
uint64_t set_gpa_shared_safe(uint64_t gpa) {
    uint32_t phys_bits = get_cpu_phys_bits();
    uint64_t shared_mask = 1ULL << (phys_bits - 1);
    uint64_t shared_gpa = gpa | shared_mask;
    return shared_gpa;
}

// 2. Safe page validation handling size mismatch and already validated states
int validate_guest_memory_page_safe(void *vaddr) {
    int rc = pvalidate((unsigned long)vaddr, 0, 1);
    if (rc == PVALIDATE_FAIL_SIZEMISMATCH) {
        split_page_entry(vaddr);
        return 0;
    }
    if (rc == PVALIDATE_ALREADY_VALIDATED) {
        return 0;
    }
    if (rc != 0) {
        return -1;
    }
    return 0;
}

// 3. Safe range acceptance with GPA overlap validation
int accept_guest_memory_range_safe(uint64_t start_gpa, size_t num_pages) {
    if (check_gpa_overlap(start_gpa, num_pages)) {
        return -1; // Collision detected
    }
    int ret = tdx_accept_memory(start_gpa, num_pages);
    return ret;
}
