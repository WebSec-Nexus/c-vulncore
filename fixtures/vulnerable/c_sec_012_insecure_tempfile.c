// Fixture: C-SEC-012 (Vulnerable) - Insecure Temporary File Creation
#include <stdio.h>

void create_temp_record(void) {
    char buf[128];
    // Vulnerable: using obsolete tmpnam() which causes race conditions
    char *filename = tmpnam(buf);
    if (filename) {
        FILE *f = fopen(filename, "w");
        if (f) fclose(f);
    }
}

int main(void) {
    create_temp_record();
    return 0;
}
