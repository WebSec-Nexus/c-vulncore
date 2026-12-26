// Vulnerable Confidential Computing Page State & Isolation - C-SEC-030
// AMD SEV-SNP, Intel TDX, and ARM CCA Memory Isolation & Enclave Boundary Defects

#include <stddef.h>
#include <stdint.h>

void *alloc_pages(size_t count);
int pvalidate(unsigned long vaddr, int psize, int validate);
int tdg_mem_page_accept(uint64_t gpa);
void vmmcall(void *buffer);

// 1. Vulnerable: AMD SEV-SNP page allocated but accessed without pvalidate()
void *snp_allocate_secure_page(void) {
    void *snp_page = alloc_pages(1);
    // Missing pvalidate() invocation before referencing private page
    return snp_page;
}

// 2. Vulnerable: AMD SEV-SNP pvalidate() return code is ignored
void snp_setup_guest_memory(unsigned long vaddr) {
    // Unchecked return code: failure leaves page unvalidated or triggers RMP fault
    pvalidate(vaddr, 0, 1);
}

// 3. Vulnerable: Intel TDX tdg_mem_page_accept() called without verifying return code
void tdx_init_private_memory(uint64_t gpa) {
    // Return status discarded: failure leads to immediate #VE fault
    tdg_mem_page_accept(gpa);
}

// 4. Vulnerable: Passing private enclave buffer directly into host hypercall (shared/private confusion)
void snp_guest_hypercall_leak(void) {
    uint8_t priv_secret_buf[128];
    // Exposes private encrypted buffer to untrusted host hypervisor without bounce buffering
    vmmcall(priv_secret_buf);
}
