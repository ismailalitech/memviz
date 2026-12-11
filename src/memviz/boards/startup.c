/* memviz verify firmware startup (all boards): vector table, .data copy,
   .bss clear, a bump malloc inside the linker-script heap, and the few
   runtime helpers a freestanding build may need. Everything is weak so the
   user's code can override it. */
#include <stddef.h>
#include <stdint.h>

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack;
extern uint8_t _heap_start, _heap_end;
int main(void);

__attribute__((noreturn)) void Reset_Handler(void) {
    uint32_t *src = &_sidata, *dst = &_sdata;
    while (dst < &_edata) *dst++ = *src++;
    for (dst = &_sbss; dst < &_ebss; ) *dst++ = 0;
    main();
    for (;;) { __asm volatile ("nop"); }
}

__attribute__((noreturn)) void Default_Handler(void) { for (;;) { } }

__attribute__((section(".isr_vector"), used))
const void *const memviz_vectors[16] = {
    &_estack, (void *)Reset_Handler, (void *)Default_Handler, (void *)Default_Handler,
    (void *)Default_Handler, (void *)Default_Handler, (void *)Default_Handler, 0, 0, 0, 0,
    (void *)Default_Handler, (void *)Default_Handler, 0, (void *)Default_Handler, (void *)Default_Handler,
};

static uint8_t *heap_next;
__attribute__((weak)) void *malloc(size_t n) {
    if (!heap_next) heap_next = &_heap_start;
    n = (n + 7u) & ~7u;
    if (heap_next + n > &_heap_end) return 0;
    void *p = heap_next;
    heap_next += n;
    return p;
}
__attribute__((weak)) void *calloc(size_t a, size_t b) {
    uint8_t *p = malloc(a * b);
    if (p) for (size_t i = 0; i < a * b; i++) p[i] = 0;
    return p;
}
__attribute__((weak)) void *pvPortMalloc(size_t n) { return malloc(n); }
__attribute__((weak)) void free(void *p) { (void)p; }
__attribute__((weak)) void sink(const void *p) { __asm volatile ("" : : "r"(p) : "memory"); }

__attribute__((weak)) void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d;
}
__attribute__((weak)) void *memset(void *d, int c, size_t n) {
    uint8_t *a = d; while (n--) *a++ = (uint8_t)c; return d;
}
__attribute__((weak)) void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
__attribute__((weak)) void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
__attribute__((weak)) void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
__attribute__((weak)) void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
__attribute__((weak)) void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
__attribute__((weak)) void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
__attribute__((weak)) void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }

/* Cortex-M0 has no divide instruction */
static uint32_t udiv(uint32_t n, uint32_t d, uint32_t *rem) {
    uint32_t q = 0, r = 0;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; q |= 1u << i; }
    }
    *rem = r;
    return q;
}
__attribute__((weak)) uint32_t __aeabi_uidiv(uint32_t n, uint32_t d) { uint32_t r; return udiv(n, d, &r); }
__attribute__((weak)) int32_t __aeabi_idiv(int32_t n, int32_t d) {
    uint32_t r, q = udiv(n < 0 ? -(uint32_t)n : (uint32_t)n, d < 0 ? -(uint32_t)d : (uint32_t)d, &r);
    return ((n < 0) != (d < 0)) ? -(int32_t)q : (int32_t)q;
}
__attribute__((weak)) uint64_t __aeabi_uidivmod(uint32_t n, uint32_t d) {
    uint32_t r, q = udiv(n, d, &r); return ((uint64_t)r << 32) | q;
}
__attribute__((weak)) uint64_t __aeabi_idivmod(int32_t n, int32_t d) {
    int32_t q = __aeabi_idiv(n, d); int32_t r = n - q * d;
    return ((uint64_t)(uint32_t)r << 32) | (uint32_t)q;
}
