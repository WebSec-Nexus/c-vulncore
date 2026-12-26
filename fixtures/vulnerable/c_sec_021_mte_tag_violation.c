// Fixture: C-SEC-021 (Vulnerable) - ARMv8.5-A Memory Tagging (MTE) Tag Desynchronization
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <arm_mte.h>

void vulnerable_mte_operations(void) {
    // Vulnerable: Allocate unaligned memory with standard malloc instead of 16-byte granule alignment
    char *raw_buf = (char *)malloc(64);
    if (!raw_buf) return;

    // Generate address tag in pointer
    char *tagged_ptr = (char *)__arm_mte_create_random_tag(raw_buf, 0);

    // Vulnerable: Dereference tagged pointer BEFORE committing allocation tag via __arm_mte_set_tag()
    // Physical memory still has tag 0, while pointer has non-zero tag -> Triggers SEGV_MTESERR
    *tagged_ptr = 'X';

    // Vulnerable: Strip tag bits using mask and dereference on MTE page
    char *stripped = (char *)((uintptr_t)tagged_ptr & 0x00FFFFFFFFFFFFFFULL);
    *stripped = 'Y';

    free(raw_buf);
}

int main(void) {
    // Vulnerable: main() executes MTE operations without enabling PR_SET_TAGGED_ADDR_CTRL via prctl()
    vulnerable_mte_operations();
    return 0;
}
