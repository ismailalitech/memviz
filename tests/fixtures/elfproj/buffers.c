#include <stdint.h>
#include "app.h"

uint8_t rx_buffer[256];
uint8_t tx_buffer[128];
static int head = 1;

void buffers_push(uint8_t *frame, int n) {
    static int pushes;
    rx_buffer[head] = frame ? frame[0] : (uint8_t)n;
    tx_buffer[0] = (uint8_t)pushes++;
    head = (head + 1) & 0xFF;
}
