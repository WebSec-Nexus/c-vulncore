// Safe Confidential Computing Page State & Isolation - C-SEC-030
// AMD SEV-SNP, Intel TDX, and ARM CCA Memory Isolation & Enclave Boundary Safe Patterns

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void *alloc_pages(size_t count);
int pvalidate(unsigned long vaddr, int psize, int validate);
int tdg_mem_page_accept(uint64_t gpa);
void *swiotlb_alloc_shared_buffer(size_t size);
void vmmcall(void *buffer);

// 1. Safe: AMD SEV-SNP page validated with verified return code
void *snp_allocate_secure_page_safe(void) {
    void *snp_page = alloc_pages(1);
    if (!snp_page) return NULL;

    int rc = pvalidate((unsigned long)snp_page, 0, 1);
    if (rc != 0) {
        abort(); // Terminate guest immediately on RMP page validation failure
    }
    return snp_page;
}

// 2. Safe: Intel TDX memory page acceptance with status verification
void tdx_init_private_memory_safe(uint64_t gpa) {
    int rc = tdg_mem_page_accept(gpa);
    if (rc != 0) {
        abort(); // Handle page accept error safely
    }
}

// 3. Safe: Shared DMA bounce buffer used for hypercall boundary
void snp_guest_hypercall_safe(void) {
    uint8_t priv_secret_buf[128];
    memset(priv_secret_buf, 0x42, sizeof(priv_secret_buf));

    // Allocate shared decrypted bounce buffer for host hypervisor communication
    void *shared_bounce = swiotlb_alloc_shared_buffer(sizeof(priv_secret_buf));
    if (!shared_bounce) return;

    memcpy(shared_bounce, priv_secret_buf, sizeof(priv_secret_buf));
    vmmcall(shared_bounce);
}
