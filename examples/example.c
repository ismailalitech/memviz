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

int add(int a, int b) {
    return a + b;
}

void example(void) {
    int local = 10;
    static int calls;
    static int seed = 30;
    char buf[] = "Hello";
    const char *p = "Hello";
}

int main(void) {
    int *dyn = malloc(40);
    example();
}
