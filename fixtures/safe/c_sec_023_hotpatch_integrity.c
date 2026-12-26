// Fixture: C-SEC-023 (Safe) - Hotpatch Trampoline with Restored Protection and Fallback
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static void fallback_recovery_handler(void) {
    // Safe: Graceful fallback error handler
}

int install_hook_trampoline_safe(void *target, const void *hook_bytes, size_t len) {
    if (!target || !hook_bytes || len == 0) {
        fallback_recovery_handler();
        return -1;
    }

    // 1. Temporarily allow write
    if (mprotect(target, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        fallback_recovery_handler();
        return -1;
    }

    // 2. Write hook safely
    memcpy(target, hook_bytes, len);

    // 3. Safe: Restores read+exec protection, revoking write permission
    if (mprotect(target, 4096, PROT_READ | PROT_EXEC) != 0) {
        fallback_recovery_handler();
        return -1;
    }

    return 0;
}

int main(void) {
    char fake_code[64] = {0x90};
    char hook[5] = {0xe9, 0x00, 0x00, 0x00, 0x00};
    install_hook_trampoline_safe(fake_code, hook, 5);
    return 0;
}
