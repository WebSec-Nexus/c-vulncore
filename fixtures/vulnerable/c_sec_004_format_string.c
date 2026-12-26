// Fixture: C-SEC-004 (Vulnerable) - Format String Vulnerability
#include <stdio.h>

#define LOG_INFO 6
void syslog(int priority, const char *format, ...);

void log_user_event(const char *user_msg) {
    // Vulnerable: passing non-literal string as format parameter
    printf(user_msg);
    syslog(LOG_INFO, user_msg);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        log_user_event(argv[1]);
    }
    return 0;
}
