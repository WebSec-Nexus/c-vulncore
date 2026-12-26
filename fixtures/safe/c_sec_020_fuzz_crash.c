// Fixture: C-SEC-020 (Safe) - Differential Fuzzing Sanitizer Guarded & Memory Safe
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void safe_process_packet(const char *input, int length) {
    char local_buffer[32];

    // Safe: Strictly bounded check (length < 32 guarantees space for trailing '\0')
    if (length >= 0 && length < (int)sizeof(local_buffer)) {
        memcpy(local_buffer, input, length);
        local_buffer[length] = '\0';
    }
}

int main(void) {
    const char *payload = "safe_payload";
    safe_process_packet(payload, (int)strlen(payload));
    return 0;
}
