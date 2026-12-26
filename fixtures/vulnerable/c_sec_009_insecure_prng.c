// Fixture: C-SEC-009 (Vulnerable) - Insecure PRNG
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

int generate_session_token(void) {
    // Vulnerable: using rand() and srand() for security tokens
    srand((unsigned int)time(NULL));
    int token = rand();
    return token;
}

int main(void) {
    int tok = generate_session_token();
    printf("Token: %d\n", tok);
    return 0;
}
