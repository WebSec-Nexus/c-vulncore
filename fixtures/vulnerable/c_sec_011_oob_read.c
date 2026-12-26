// Fixture: C-SEC-011 (Vulnerable) - Out-of-Bounds Memory Read (Heartbleed class)
#include <stdio.h>
#include <string.h>

void handle_heartbeat_payload(const char *payload, size_t payload_len) {
    char response[1024];
    // Vulnerable: trusts payload_len parameter blindly in memcpy without verifying <= sizeof(payload)
    memcpy(response, payload, payload_len);
}

int main(void) {
    char sample[] = "ping";
    handle_heartbeat_payload(sample, 4);
    return 0;
}
