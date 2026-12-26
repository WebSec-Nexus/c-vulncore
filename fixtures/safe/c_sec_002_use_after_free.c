// Fixture: C-SEC-002 (Safe) - Use-After-Free Prevented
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

    int current_id = s->id;

    // Safe: freed and immediately set to NULL, no subsequent dereference
    free(s);
    s = NULL;

    return current_id;
}

int main(void) {
    return handle_session();
}
