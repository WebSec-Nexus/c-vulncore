// Synthetic test fixture: C-SEC-018 Vulnerable
// Socket buffer use-after-free and skb_put without tailroom check

struct sk_buff {
    unsigned char *data;
    unsigned int len;
};

void test_skb_uaf(struct sk_buff *skb) {
    kfree_skb(skb);
    // VULNERABLE: accessing skb->len after kfree_skb
    skb->len = 0;
}

void test_skb_put_no_tailroom(struct sk_buff *skb, int len) {
    // VULNERABLE: calling skb_put without checking skb_tailroom(skb)
    skb_put(skb, len);
}
