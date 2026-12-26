// Fixture: C-SEC-023 (Vulnerable) - Hotpatch Trampoline & Binary Rewriting Invariant Violation
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

void install_hook_trampoline_unsafe(void *target, const void *hook_bytes, size_t len) {
    // Vulnerable: mprotect enables W+X (write and execute) but NEVER restores protection
    // Leaves binary code page permanently writable, creating code injection vulnerability
    mprotect(target, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);

    // Unsafe direct copy without bounds or alignment validation
    memcpy(target, hook_bytes, len);

    // Missing second mprotect to restore PROT_READ | PROT_EXEC
    // Missing fallback recovery handler if hook condition fails
}

int main(void) {
    char fake_code[64] = {0x90};
    char hook[5] = {0xe9, 0x00, 0x00, 0x00, 0x00};
    install_hook_trampoline_unsafe(fake_code, hook, 5);
    return 0;
}
