#include <stdint.h>
void uart_init(uint32_t baud);
void uart_write(const char *s);
void buffers_push(uint8_t *frame, int n);
