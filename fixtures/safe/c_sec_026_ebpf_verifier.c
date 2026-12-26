// Safe eBPF Program - C-SEC-026
// Conforms to Linux Kernel eBPF Verifier Invariants:
// 1. Packet access protected by strict data_end bounds check
// 2. Stack buffer within 512 bytes

#include <linux/bpf.h>

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    unsigned short h_proto;
};

int xdp_packet_filter_safe(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // Safe: Stack buffer limited to 128 bytes (< 512 bytes limit)
    char temp_buffer[128];

    // Safe: Explicit bounds check verified before any packet dereference
    if ((void *)(data + sizeof(struct ethhdr)) > data_end) {
        return 0; // XDP_DROP
    }

    struct ethhdr *eth = (struct ethhdr *)data;
    if (eth->h_proto == 0x0800) {
        return 1;
    }

    return 2;
}
