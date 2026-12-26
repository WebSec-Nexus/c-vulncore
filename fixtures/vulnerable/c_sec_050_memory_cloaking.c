// Test Fixture: Vulnerable to C-SEC-050 (Confidential Enclave Memory Cloaking & Page Fault Invariants)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

struct pt_regs {
    uint64_t cr2;
    uint64_t rax;
    uint64_t rdx;
};

// 1. Enclave page fault handler lacks GPA bounds check and RMP validation check
void vc_handle_page_fault(struct pt_regs *regs) {
    // Vulnerable: Servicing page fault directly on CR2 without validating private GPA or RMP state
    uint64_t fault_addr = regs->cr2;
    service_page(fault_addr);

    // Vulnerable: VM exit to untrusted hypervisor without scrubbing scratch registers
    vmmcall();
}

// 2. Dynamic page encryption conversion without atomic flush and pvalidate
int convert_guest_page_status(void *vaddr, int make_shared) {
    if (make_shared) {
        // Vulnerable: Calling set_memory_decrypted without prior clflush/mfence and pvalidate(0)
        set_memory_decrypted((unsigned long)vaddr, 1);
    } else {
        // Vulnerable: Calling set_memory_encrypted without post-conversion pvalidate(1)
        set_memory_encrypted((unsigned long)vaddr, 1);
    }
    return 0;
}

// 3. Hypervisor memory cloaking remapping without RMP verification
void *remap_hypervisor_page(uint64_t pfn) {
    // Vulnerable: Remapping confidential guest physical memory without rmp_check()
    void *mapped = snp_remap_pfn(pfn, 1);
    return mapped;
}
