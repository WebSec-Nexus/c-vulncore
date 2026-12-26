// Synthetic test fixture: C-SEC-018 Safe
// Socket buffer safe tailroom check and zero-after-free

struct sk_buff {
    unsigned char *data;
    unsigned int len;
};

void test_safe_skb_put(struct sk_buff *skb, int len) {
    // SAFE: tailroom validated prior to skb_put
    if (skb_tailroom(skb) < len) {
        return;
    }
    skb_put(skb, len);
}

void test_safe_skb_free(struct sk_buff *skb) {
    kfree_skb(skb);
    // SAFE: pointer reset and no subsequent access
    skb = NULL;
}
