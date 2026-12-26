// Test Fixture: Safe against C-SEC-050 (Page Fault Invariant, Bounds Check, RMP Validation & Register Scrubbing)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

struct pt_regs {
    uint64_t cr2;
    uint64_t rax;
    uint64_t rdx;
};

// 1. Safe page fault handler with bounds verification and register scrubbing
void vc_handle_page_fault(struct pt_regs *regs) {
    uint64_t fault_addr = regs->cr2;

    // Safe: Assert fault GPA is inside valid private boundary
    if (!is_private_gpa(fault_addr)) {
        terminate_guest(1);
    }

    // Safe: Assert RMP page state validation
    if (!rmp_check(fault_addr)) {
        terminate_guest(2);
    }

    service_page(fault_addr);

    // Safe: Scrub scratch registers before returning control
    zeroize_registers(regs);
    vmmcall();
}

// 2. Safe dynamic page conversion with flush barriers and pvalidate
int convert_guest_page_status(void *vaddr, int make_shared) {
    if (make_shared) {
        // Safe: Invalidate cache and execute pvalidate(0) before decryption
        clflush(vaddr);
        pvalidate(vaddr, 0, 0);
        set_memory_decrypted((unsigned long)vaddr, 1);
    } else {
        // Safe: Convert to encrypted and execute pvalidate(1)
        set_memory_encrypted((unsigned long)vaddr, 1);
        clflush(vaddr);
        pvalidate(vaddr, 0, 1);
    }
    return 0;
}

// 3. Safe remapping with RMP check
void *remap_hypervisor_page(uint64_t pfn) {
    // Safe: Verify RMP entry validity before remapping
    if (!rmp_check(pfn << 12)) {
        return NULL;
    }
    void *mapped = snp_remap_pfn(pfn, 1);
    return mapped;
}
