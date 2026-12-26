// Fixture: C-SEC-020 (Vulnerable) - Differential Fuzzing Sanitizer Crash & Runtime Memory Divergence
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_packet_data(const char *input, int length) {
    char local_buffer[32];

    // Vulnerable: Length check has off-by-one comparison (length <= 32 allows local_buffer[32] out-of-bounds write)
    // Triggers ASan stack-buffer-overflow under boundary corpus inputs
    if (length <= 32) {
        memcpy(local_buffer, input, length);
        local_buffer[length] = '\0';
    }
}

int main(void) {
    const char *payload = "12345678901234567890123456789012";
    process_packet_data(payload, 32);
    return 0;
}
