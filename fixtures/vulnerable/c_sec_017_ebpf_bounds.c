// Synthetic test fixture: C-SEC-017 Vulnerable
// eBPF packet access without bounds check, stack overflow, unchecked map lookup

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    unsigned short h_proto;
};

SEC("xdp")
int xdp_vulnerable_packet_access(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    // VULNERABLE: accessing eth->h_proto without verifying eth + 1 <= data_end
    if (eth->h_proto == 0x0800) {
        return 1;
    }
    return 0;
}

SEC("xdp")
int xdp_vulnerable_stack_limit(struct xdp_md *ctx) {
    // VULNERABLE: 1024 bytes exceeds the 512-byte eBPF stack limit
    char large_buf[1024];
    large_buf[0] = 'A';
    return 0;
}
