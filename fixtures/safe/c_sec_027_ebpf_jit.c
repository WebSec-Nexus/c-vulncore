// Safe eBPF JIT & Privilege Boundary Program - C-SEC-027
// 1. Privileged execution gated by capable(CAP_BPF) and capable(CAP_SYS_ADMIN)
// 2. Safe constants with constant blinding protection

#include <linux/bpf.h>

int bpf_privileged_worker(void *ctx) {
    // Safe: Privileged capability check verified
    if (!capable(CAP_BPF) && !capable(CAP_SYS_ADMIN)) {
        return -1;
    }

    char buffer[64];
    long target_addr = 0;

    // Safe helper invocation under verified privilege
    bpf_probe_read_kernel(buffer, sizeof(buffer), (const void *)target_addr);

    // Safe integer literal without unblinded shellcode pattern
    unsigned int pattern = 42;

    return (int)pattern;
}
