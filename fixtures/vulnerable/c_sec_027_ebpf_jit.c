// Vulnerable eBPF JIT & Privilege Boundary Program - C-SEC-027
// 1. Invokes restricted helper bpf_probe_read_kernel in unprivileged context
// 2. Contains unblinded executable immediate constant 0x90909090 (JIT spray hazard)

#include <linux/bpf.h>

int bpf_unprivileged_worker(void *ctx) {
    long target_addr = 0xffff888000000000;
    char buffer[64];

    // Vulnerable: Restricted kernel helper called without CAP_BPF / CAP_SYS_ADMIN verification
    bpf_probe_read_kernel(buffer, sizeof(buffer), (const void *)target_addr);

    // Vulnerable: Unblinded immediate constant (0x90909090 NOP sled pattern) susceptible to JIT spraying
    unsigned int pattern = 0x90909090;

    return (int)pattern;
}
