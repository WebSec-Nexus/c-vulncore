// Synthetic test fixture: C-SEC-017 Safe
// eBPF packet access guarded by data_end check and stack usage under 512 bytes

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    unsigned short h_proto;
};

SEC("xdp")
int xdp_safe_packet_access(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;

    // SAFE: explicit bounds check against data_end
    if ((void *)(eth + 1) > data_end) {
        return 0;
    }

    if (eth->h_proto == 0x0800) {
        return 1;
    }
    return 0;
}

SEC("xdp")
int xdp_safe_stack_usage(struct xdp_md *ctx) {
    // SAFE: 64 bytes is well within the 512-byte eBPF stack limit
    char small_buf[64];
    small_buf[0] = 'B';
    return 0;
}
