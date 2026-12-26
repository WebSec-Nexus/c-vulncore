// Fixture: C-SEC-001 (Vulnerable) - Buffer Overflow
#include <stdio.h>
#include <string.h>

void process_data(const char *input) {
    char dest[32];
    char buf[64];
    // Vulnerable: unbounded string copy and sprintf into fixed buffers
    strcpy(dest, input);
    sprintf(buf, "%s", input);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process_data(argv[1]);
    }
    return 0;
}
