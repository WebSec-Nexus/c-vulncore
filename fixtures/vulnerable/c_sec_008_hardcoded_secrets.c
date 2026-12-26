// Fixture: C-SEC-008 (Vulnerable) - Hardcoded Secrets
#include <stdio.h>

// Vulnerable: embedded private key in source code
static const char *server_private_key =
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Y2X9...test_rsa_key_banner...\n"
    "-----END RSA PRIVATE KEY-----";

const char *get_key(void) {
    return server_private_key;
}

int main(void) {
    printf("Key initialized\n");
    return 0;
}
