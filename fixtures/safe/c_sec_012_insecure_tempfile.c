// Fixture: C-SEC-012 (Safe) - Insecure Temporary File Prevented
#include <stdio.h>

int mkstemp(char *template_name);

void create_temp_record(void) {
    char template_name[] = "/tmp/record_XXXXXX";
    // Safe: atomic file creation with mkstemp
    int fd = mkstemp(template_name);
    if (fd >= 0) {
        // use file descriptor securely
    }
}

int main(void) {
    create_temp_record();
    return 0;
}
