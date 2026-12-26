// Fixture: C-SEC-001 (Safe) - Buffer Overflow Guarded
#include <stdio.h>
#include <string.h>

void process_data(const char *input) {
    char dest[32];
    char buf[64];
    // Safe: bounded copy and format truncation
    strncpy(dest, input, sizeof(dest) - 1);
    dest[sizeof(dest) - 1] = '\0';
    snprintf(buf, sizeof(buf), "%s", input);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        process_data(argv[1]);
    }
    return 0;
}
