// Fixture: C-SEC-011 (Safe) - Out-of-Bounds Memory Read Prevented
#include <stdio.h>
#include <string.h>

#define MAX_PAYLOAD_SIZE 512

void handle_heartbeat_payload(const char *payload, size_t payload_len) {
    char response[1024];
    // Safe: verified payload length within bounds before memory copy
    if (payload_len > MAX_PAYLOAD_SIZE) {
        return;
    }
    memcpy(response, payload, payload_len);
}

int main(void) {
    char sample[] = "ping";
    handle_heartbeat_payload(sample, 4);
    return 0;
}
