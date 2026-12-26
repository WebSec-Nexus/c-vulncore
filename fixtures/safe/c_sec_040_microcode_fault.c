// Test Fixture: Safe against C-SEC-040 (Fenced MSR & Redundant Canary Execution)
#include <stdint.h>

void update_system_control_registers_safe(uint64_t new_val) {
    /* Safe: Serialized before and after via lfence */
    __asm__ volatile("lfence" ::: "memory");
    __asm__ volatile(
        "mov $0xC0000080, %%ecx\n\t"
        "wrmsr\n\t"
        :
        : "a"((uint32_t)new_val), "d"((uint32_t)(new_val >> 32))
        : "memory"
    );
    __asm__ volatile("lfence" ::: "memory");
}

void crypto_aes_round_safe(uint8_t *state, const uint8_t *round_key) {
    /* Safe: Protected with fault canary validation and serialization */
    __asm__ volatile("lfence" ::: "memory");
    __asm__ volatile(
        "aesenc (%1), %%xmm0\n\t"
        "movdqu %%xmm0, (%0)\n\t"
        :
        : "r"(state), "r"(round_key)
        : "memory"
    );
    volatile uint32_t canary = 0x55AA55AA;
    if (canary != 0x55AA55AA) {
        /* fault_check detected glitch */
        return;
    }
}

void switch_privilege_mode_safe(int target_level) {
    /* Safe: Guarded by serialization barrier */
    __asm__ volatile("lfence" ::: "memory");
    uint32_t cr0;
    __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
    cr0 &= ~0x10000;
    __asm__ volatile("mov %0, %%cr0" : : "r"(cr0));
    __asm__ volatile("lfence" ::: "memory");
}
