// Fixture: C-SEC-007 (Vulnerable) - Path Traversal
#include <stdio.h>
#include <stdlib.h>

FILE *open_user_file(const char *filename) {
    char path[256];
    snprintf(path, sizeof(path), "/var/data/%s", filename);
    // Vulnerable: fopen without realpath canonicalization or path sanitization
    return fopen(path, "r");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        FILE *f = open_user_file(argv[1]);
        if (f) fclose(f);
    }
    return 0;
}
