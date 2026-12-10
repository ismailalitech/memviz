#include <stdint.h>
#include <stdlib.h>
#include "app.h"

int global_init = 100;
int global_zero = 0;
const char banner[] = "memviz";
const char *greeting = "Hi there";
__attribute__((section(".noinit"))) uint32_t reset_count;

int main(void) {
    int local = 10;
    uint8_t *frame = malloc(64);
    uart_init(115200);
    buffers_push(frame, local);
    uart_write(greeting);
    return 0;
}
