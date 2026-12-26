#include <stdio.h>
#include <string.h>

void process_data(const char* input) {
    char buf[64];
    strcpy(buf, input);
}

int main(int argc, char** argv) {
    if (argc > 1) {
        process_data(argv[1]);
    }
    return 0;
}
