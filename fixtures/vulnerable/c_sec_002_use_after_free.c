// Fixture: C-SEC-002 (Vulnerable) - Use-After-Free
#include <stdio.h>
#include <stdlib.h>

struct Session {
    int id;
    int state;
};

int handle_session(void) {
    struct Session *s = (struct Session *)malloc(sizeof(struct Session));
    if (!s) return -1;
    s->id = 42;
    s->state = 1;

    free(s);

    // Vulnerable: dereferencing freed pointer member
    int current_id = s->id;
    return current_id;
}

int main(void) {
    return handle_session();
}
