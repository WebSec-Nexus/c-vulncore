// Vulnerable eBPF Program - C-SEC-026
// Violates Linux Kernel eBPF Verifier Invariants:
// 1. Packet dereference without bounds check against data_end
// 2. Stack buffer allocation exceeding 512 bytes

#include <linux/bpf.h>

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    unsigned short h_proto;
};

int xdp_packet_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Vulnerable: 1024-byte buffer exceeds 512-byte eBPF stack limit
    char temp_buffer[1024];

    // Vulnerable: Direct packet dereference without checking data + sizeof(struct ethhdr) <= data_end
    struct ethhdr *eth = (struct ethhdr *)data;
    if (eth->h_proto == 0x0800) {
        return 1;
    }

    return 2;
}
