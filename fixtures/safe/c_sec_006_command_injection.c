// Fixture: C-SEC-006 (Safe) - Command Injection Prevented
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <process.h>
#define execve _execve
#else
#include <unistd.h>
#endif

void execute_ping(const char *host) {
    char *const argv[] = { "ping", "-c", "1", (char *)host, NULL };
    // Safe: execve executes binary directly without shell interpreter invocation
    execve("/bin/ping", argv, NULL);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        execute_ping(argv[1]);
    }
    return 0;
}
