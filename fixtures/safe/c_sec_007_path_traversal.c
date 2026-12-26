// Fixture: C-SEC-007 (Safe) - Path Traversal Checked
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *realpath(const char *path, char *resolved_path);

FILE *open_user_file(const char *filename) {
    char raw_path[256];
    char resolved[256];
    snprintf(raw_path, sizeof(raw_path), "/var/data/%s", filename);

    // Safe: canonicalize with realpath and verify directory prefix
    if (!realpath(raw_path, resolved)) {
        return NULL;
    }
    if (strncmp(resolved, "/var/data/", 10) != 0) {
        return NULL;
    }

    return fopen(resolved, "r");
}

int main(int argc, char **argv) {
    if (argc > 1) {
        FILE *f = open_user_file(argv[1]);
        if (f) fclose(f);
    }
    return 0;
}
