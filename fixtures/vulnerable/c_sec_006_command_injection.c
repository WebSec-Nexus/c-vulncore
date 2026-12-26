// Fixture: C-SEC-006 (Vulnerable) - Command Injection
#include <stdio.h>
#include <stdlib.h>

void execute_ping(const char *host) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    // Vulnerable: passing concatenated shell command to system()
    system(cmd);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        execute_ping(argv[1]);
    }
    return 0;
}
