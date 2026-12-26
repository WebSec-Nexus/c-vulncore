// Fixture: C-SEC-003 (Vulnerable) - Double Free
#include <stdio.h>
#include <stdlib.h>

void cleanup_buffer(char *buf) {
    if (!buf) return;
    free(buf);
    // Vulnerable: calling free a second time on same pointer
    free(buf);
}

int main(void) {
    char *ptr = (char *)malloc(128);
    cleanup_buffer(ptr);
    return 0;
}
