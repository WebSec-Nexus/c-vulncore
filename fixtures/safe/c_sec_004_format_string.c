// Fixture: C-SEC-004 (Safe) - Format String Hardened
#include <stdio.h>

#define LOG_INFO 6
void syslog(int priority, const char *format, ...);

void log_user_event(const char *user_msg) {
    // Safe: literal format string "%s" prevents format string exploits
    printf("%s", user_msg);
    syslog(LOG_INFO, "%s", user_msg);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        log_user_event(argv[1]);
    }
    return 0;
}
