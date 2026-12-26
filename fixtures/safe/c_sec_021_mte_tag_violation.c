// Fixture: C-SEC-021 (Safe) - ARMv8.5-A Memory Tagging Properly Synchronized
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <arm_mte.h>

void safe_mte_operations(void) {
    // Safe: Aligned to 16-byte MTE granule
    char *raw_buf = (char *)aligned_alloc(16, 64);
    if (!raw_buf) return;

    // Generate random address tag
    char *tagged_ptr = (char *)__arm_mte_create_random_tag(raw_buf, 0);

    // Safe: Commit allocation tag to memory granule before accessing
    __arm_mte_set_tag(tagged_ptr);

    // Safe: Access with matching address and allocation tags
    *tagged_ptr = 'A';

    free(raw_buf);
}

int main(void) {
    // Safe: Explicitly configure MTE in synchronous abort mode
    prctl(PR_SET_TAGGED_ADDR_CTRL, PR_TAGGED_ADDR_ENABLE | PR_MTE_TCF_SYNC, 0, 0, 0);
    safe_mte_operations();
    return 0;
}
