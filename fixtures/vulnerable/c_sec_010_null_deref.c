// Fixture: C-SEC-010 (Vulnerable) - Null Pointer Dereference
#include <stdio.h>
#include <stdlib.h>

void write_header(void) {
    char *buf = (char *)malloc(128);
    // Vulnerable: immediate dereference without checking if malloc returned NULL
    *buf = 'A';
    free(buf);
}

int main(void) {
    write_header();
    return 0;
}
