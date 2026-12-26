// Fixture: C-SEC-008 (Safe) - Secrets Retrieved from Environment
#include <stdio.h>
#include <stdlib.h>

const char *get_key(void) {
    // Safe: secret read dynamically from environment variable
    return getenv("SERVER_PRIVATE_KEY");
}

int main(void) {
    const char *k = get_key();
    if (k) {
        printf("Key loaded from environment\n");
    }
    return 0;
}
