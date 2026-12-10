/* Every case of the SPEC verification table, written so that the objects
   survive -O2/-Os where the table expects them in memory. */
#include <stdint.h>
#include <stdlib.h>

int global_init = 100;
static int static_init = 200;
int global_uninit;
int global_zero = 0;
uint8_t rx_buffer[256];
const int global_const = 500;
const char message[] = "Hello";
const char *ptr1 = "Embedded";
const char *const ptr2 = "ARM";
int *ptr3;
volatile uint32_t tick_count;
__attribute__((section(".noinit"))) uint32_t boot_magic;

extern void sink(const void *p);

int add(int a, int b) {
    return a + b;
}

int counter(void) {
    static int calls;
    static int seed = 30;
    static const int local_static_const = 40;
    calls++;
    seed = seed * 3 + calls;
    static_init += seed;
    return seed;
}

void example(void) {
    int local = 10;
    char buf[] = "Hello";
    const char *p = "Hello";
    sink(buf);
    sink(p);
    sink(&local);
}

int main(void) {
    int *dyn = malloc(40);
    sink(dyn);
    example();
    return add(counter(), 2);
}
