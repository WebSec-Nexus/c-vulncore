// Fixture: C-SEC-003 (Safe) - Double Free Prevented
#include <stdio.h>
#include <stdlib.h>

void cleanup_buffer(char **buf_ptr) {
    if (!buf_ptr || !*buf_ptr) return;
    free(*buf_ptr);
    // Safe: set pointer to NULL after free
    *buf_ptr = NULL;
}

int main(void) {
    char *ptr = (char *)malloc(128);
    cleanup_buffer(&ptr);
    if (ptr != NULL) {
        free(ptr);
    }
    return 0;
}
