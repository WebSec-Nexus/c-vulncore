// Fixture: C-SEC-009 (Safe) - Cryptographically Secure PRNG
#include <stdio.h>
#include <stddef.h>

void arc4random_buf(void *buf, size_t nbytes);

int generate_session_token(void) {
    int token = 0;
    // Safe: cryptographically strong randomness
    arc4random_buf(&token, sizeof(token));
    return token;
}

int main(void) {
    int tok = generate_session_token();
    printf("Token: %d\n", tok);
    return 0;
}
