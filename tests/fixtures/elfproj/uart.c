#include <stdint.h>
#include "app.h"

static uint32_t baud_rate = 9600;
volatile uint32_t uart_errors;
static const uint32_t divisors[4] = { 1, 2, 4, 8 };

void uart_init(uint32_t baud) {
    baud_rate = baud / divisors[1];
}

void uart_write(const char *s) {
    while (*s) {
        if (*s++ == 0x7F) uart_errors++;
    }
}
