// Fixture: C-SEC-005 (Safe) - Integer Overflow Checked
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

void *create_int_array(size_t count) {
    // Safe: verified against SIZE_MAX before allocation
    if (count > SIZE_MAX / sizeof(int)) {
        return NULL;
    }
    int *arr = (int *)malloc(count * sizeof(int));
    return arr;
}

int main(void) {
    void *p = create_int_array(100);
    free(p);
    return 0;
}
