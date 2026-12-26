// Fixture: C-SEC-010 (Safe) - Null Pointer Checked
#include <stdio.h>
#include <stdlib.h>

void write_header(void) {
    char *buf = (char *)malloc(128);
    // Safe: verified non-NULL before dereference
    if (!buf) {
        return;
    }
    *buf = 'A';
    free(buf);
}

int main(void) {
    write_header();
    return 0;
}
