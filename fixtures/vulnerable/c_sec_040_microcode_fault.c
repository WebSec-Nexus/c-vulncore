// Test Fixture: Vulnerable to C-SEC-040 (Transient Microcode Fault Injection & Missing Serialization)
#include <stdint.h>

void update_system_control_registers(uint64_t new_val) {
    /* Vulnerable: Unprotected MSR write without speculative/pipeline serialization barriers */
    __asm__ volatile(
        "mov $0xC0000080, %%ecx\n\t"
        "wrmsr\n\t"
        :
        : "a"((uint32_t)new_val), "d"((uint32_t)(new_val >> 32))
        : "memory"
    );
}

void crypto_aes_round_unprotected(uint8_t *state, const uint8_t *round_key) {
    /* Vulnerable: Cryptographic round instruction without fault verification canary */
    __asm__ volatile(
        "aesenc (%1), %%xmm0\n\t"
        "movdqu %%xmm0, (%0)\n\t"
        :
        : "r"(state), "r"(round_key)
        : "memory"
    );
}

void switch_privilege_mode(int target_level) {
    /* Vulnerable: Critical privilege transition without serialization barrier */
    uint32_t cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    cr0 &= ~0x10000; /* clear WP bit */
    __asm__ volatile("mov %0, %%cr0" : : "r"(cr0));
}
