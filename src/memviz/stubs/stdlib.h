/* memviz stub: declarations only, used when the compiler has no C library headers. */
#ifndef MEMVIZ_STUB_STDLIB_H
#define MEMVIZ_STUB_STDLIB_H
#include <stddef.h>
void *malloc(size_t size);
void *calloc(size_t n, size_t size);
void *realloc(void *p, size_t size);
void free(void *p);
int abs(int x);
int atoi(const char *s);
void exit(int status);
void abort(void);
#endif
