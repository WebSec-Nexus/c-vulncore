// Fixture: C-SEC-005 (Vulnerable) - Integer Overflow in Allocation
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

void *create_int_array(size_t count) {
    // Vulnerable: multiplication without overflow check before malloc
    int *arr = (int *)malloc(count * sizeof(int));
    return arr;
}

int main(void) {
    void *p = create_int_array(100);
    free(p);
    return 0;
}
