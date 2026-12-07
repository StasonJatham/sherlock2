#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static _Atomic unsigned long counts[4];
static void *count_malloc(size_t size) {
    atomic_fetch_add_explicit(&counts[0], 1, memory_order_relaxed);
    return malloc(size);
}
static void *count_calloc(size_t count, size_t size) {
    atomic_fetch_add_explicit(&counts[1], 1, memory_order_relaxed);
    return calloc(count, size);
}
static void *count_realloc(void *ptr, size_t size) {
    atomic_fetch_add_explicit(&counts[2], 1, memory_order_relaxed);
    return realloc(ptr, size);
}
static ssize_t count_write(int fd, const void *input, size_t size) {
    atomic_fetch_add_explicit(&counts[3], 1, memory_order_relaxed);
    return write(fd, input, size);
}
#define INTERPOSE(function, original) \
    __attribute__((used, section("__DATA,__interpose"))) \
    static const void *interpose_##original[] = { (const void *)&function, (const void *)&original };
INTERPOSE(count_malloc, malloc)
INTERPOSE(count_calloc, calloc)
INTERPOSE(count_realloc, realloc)
INTERPOSE(count_write, write)
__attribute__((destructor)) static void report(void) {
    dprintf(STDERR_FILENO, "malloc=%lu calloc=%lu realloc=%lu write=%lu\n",
            atomic_load(counts), atomic_load(counts+1), atomic_load(counts+2), atomic_load(counts+3));
}
