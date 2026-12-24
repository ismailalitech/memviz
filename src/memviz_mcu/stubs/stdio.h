/* memviz stub: declarations only, used when the compiler has no C library headers. */
#ifndef MEMVIZ_STUB_STDIO_H
#define MEMVIZ_STUB_STDIO_H
#include <stddef.h>
#include <stdarg.h>
int printf(const char *fmt, ...);
int sprintf(char *s, const char *fmt, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
int puts(const char *s);
int putchar(int c);
#endif
