#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>
#include "dos_runtime.h"

#define MEDIA_HEAP_BYTES (12U * 1024U * 1024U)
#define HEAP_ALIGNMENT 16U

struct allocation_header { size_t size; };
static unsigned char media_heap[MEDIA_HEAP_BYTES];
static size_t media_heap_position;
uintptr_t __stack_chk_guard = 0x9E3779B97F4A7C15ULL;
void *stderr;

static size_t align_up(size_t value)
{
    return (value + (HEAP_ALIGNMENT - 1U)) & ~(size_t)(HEAP_ALIGNMENT - 1U);
}

void *malloc(size_t size)
{
    size_t aligned;
    struct allocation_header *header;
    if (size == 0) size = 1;
    aligned = align_up(size);
    if (aligned < size || media_heap_position > MEDIA_HEAP_BYTES - sizeof(*header) ||
        aligned > MEDIA_HEAP_BYTES - media_heap_position - sizeof(*header)) return 0;
    header = (struct allocation_header *)(media_heap + media_heap_position);
    header->size = size;
    media_heap_position += sizeof(*header);
    media_heap_position = align_up(media_heap_position);
    if (aligned > MEDIA_HEAP_BYTES - media_heap_position) return 0;
    void *result = media_heap + media_heap_position;
    media_heap_position += aligned;
    return result;
}

void free(void *pointer) { (void)pointer; }

void *calloc(size_t count, size_t size)
{
    if (size != 0 && count > (size_t)-1 / size) return 0;
    size_t total = count * size;
    unsigned char *result = (unsigned char *)malloc(total);
    if (result == 0) return 0;
    for (size_t index = 0; index < total; index++) result[index] = 0;
    return result;
}

void *realloc(void *pointer, size_t size)
{
    if (pointer == 0) return malloc(size);
    if (size == 0) return 0;
    struct allocation_header *header = (struct allocation_header *)
        ((unsigned char *)pointer - align_up(sizeof(struct allocation_header)));
    void *replacement = malloc(size);
    if (replacement == 0) return 0;
    size_t copy = header->size < size ? header->size : size;
    unsigned char *destination = (unsigned char *)replacement;
    unsigned char *source = (unsigned char *)pointer;
    for (size_t index = 0; index < copy; index++) destination[index] = source[index];
    return replacement;
}

void *memcpy(void *destination, const void *source, size_t count)
{
    unsigned char *to = (unsigned char *)destination;
    const unsigned char *from = (const unsigned char *)source;
    while (count-- != 0) *to++ = *from++;
    return destination;
}

void *memmove(void *destination, const void *source, size_t count)
{
    unsigned char *to = (unsigned char *)destination;
    const unsigned char *from = (const unsigned char *)source;
    if (to < from) while (count-- != 0) *to++ = *from++;
    else if (to > from) { to += count; from += count; while (count-- != 0) *--to = *--from; }
    return destination;
}

void *memset(void *destination, int value, size_t count)
{
    unsigned char *to = (unsigned char *)destination;
    while (count-- != 0) *to++ = (unsigned char)value;
    return destination;
}

int memcmp(const void *left, const void *right, size_t count)
{
    const unsigned char *a = (const unsigned char *)left;
    const unsigned char *b = (const unsigned char *)right;
    while (count-- != 0) { if (*a != *b) return *a < *b ? -1 : 1; a++; b++; }
    return 0;
}

size_t strlen(const char *value)
{
    size_t length = 0;
    if (value == 0) return 0;
    while (value[length] != 0) length++;
    return length;
}

void * __memcpy_chk(void *destination, const void *source, size_t count, size_t capacity)
{
    if (count > capacity) dos_call1(DOS_SYS_EXIT_GROUP, 127);
    return memcpy(destination, source, count);
}

void * __memmove_chk(void *destination, const void *source, size_t count, size_t capacity)
{
    if (count > capacity) dos_call1(DOS_SYS_EXIT_GROUP, 127);
    return memmove(destination, source, count);
}

void * __memset_chk(void *destination, int value, size_t count, size_t capacity)
{
    if (count > capacity) dos_call1(DOS_SYS_EXIT_GROUP, 127);
    return memset(destination, value, count);
}

int __snprintf_chk(char *destination, size_t capacity, int flags, size_t object_size,
    const char *format, ...)
{
    (void)flags; (void)object_size; (void)format;
    if (destination != 0 && capacity != 0) destination[0] = 0;
    return 0;
}

int __fprintf_chk(void *stream, int flags, const char *format, ...)
{
    (void)stream; (void)flags; (void)format;
    return 0;
}

void __stack_chk_fail(void) { dos_call1(DOS_SYS_EXIT_GROUP, 127); for (;;) { } }
void __assert_fail(const char *assertion, const char *file, unsigned int line, const char *function)
{
    (void)assertion; (void)file; (void)line; (void)function;
    dos_call1(DOS_SYS_EXIT_GROUP, 126); for (;;) { }
}
void exit(int status) { dos_call1(DOS_SYS_EXIT_GROUP, (unsigned long)(unsigned int)status); for (;;) { } }
void abort(void) { exit(125); }

/* Single-threaded provider shims. libwebp is configured without worker threads. */
int pthread_mutex_lock(void *mutex) { (void)mutex; return 0; }
int pthread_mutex_unlock(void *mutex) { (void)mutex; return 0; }
int pthread_mutex_init(void *mutex, const void *attributes) { (void)mutex; (void)attributes; return 0; }
int pthread_mutex_destroy(void *mutex) { (void)mutex; return 0; }
int pthread_cond_init(void *condition, const void *attributes) { (void)condition; (void)attributes; return 0; }
int pthread_cond_destroy(void *condition) { (void)condition; return 0; }
int pthread_cond_wait(void *condition, void *mutex) { (void)condition; (void)mutex; return 0; }
int pthread_cond_signal(void *condition) { (void)condition; return 0; }
int pthread_cond_broadcast(void *condition) { (void)condition; return 0; }
int pthread_create(void *thread, const void *attributes, void *(*entry)(void *), void *argument)
{ (void)thread; (void)attributes; (void)entry; (void)argument; return 11; }
int pthread_join(unsigned long thread, void **value) { (void)thread; (void)value; return 0; }

static void byte_swap(unsigned char *left, unsigned char *right, size_t size)
{
    while (size-- != 0) { unsigned char value = *left; *left++ = *right; *right++ = value; }
}

void qsort(void *base, size_t count, size_t size,
    int (*compare)(const void *, const void *))
{
    unsigned char *bytes = (unsigned char *)base;
    if (base == 0 || compare == 0 || size == 0) return;
    for (size_t i = 1; i < count; i++)
        for (size_t j = i; j > 0 && compare(bytes + (j - 1) * size, bytes + j * size) > 0; j--)
            byte_swap(bytes + (j - 1) * size, bytes + j * size, size);
}

/* Decoder-library compatibility surface. File APIs are deliberately inert because
 * the provider accepts only prevalidated in-memory buffers. */
static int defender_errno;
int *__errno_location(void) { return &defender_errno; }
void *stderr = (void *)2;
int fputc(int character, void *stream) { (void)stream; return character; }
void *fopen(const char *path, const char *mode) { (void)path; (void)mode; defender_errno = 38; return 0; }
int fclose(void *stream) { (void)stream; return 0; }
size_t fread(void *buffer, size_t size, size_t count, void *stream)
{ (void)buffer; (void)size; (void)count; (void)stream; return 0; }
size_t fwrite(const void *buffer, size_t size, size_t count, void *stream)
{ (void)buffer; (void)stream; return size * count == 0 ? 0 : count; }
int fflush(void *stream) { (void)stream; return 0; }
int ferror(void *stream) { (void)stream; return 0; }
int remove(const char *path) { (void)path; defender_errno = 38; return -1; }
char *strerror(int error) { (void)error; return (char *)"unsupported"; }
char *getenv(const char *name) { (void)name; return 0; }
char *strncpy(char *destination, const char *source, size_t count)
{
    size_t index = 0;
    while (index < count && source[index] != 0) { destination[index] = source[index]; index++; }
    while (index < count) destination[index++] = 0;
    return destination;
}
int __isoc99_sscanf(const char *text, const char *format, ...)
{ (void)text; (void)format; return 0; }
void *gmtime(const void *timer) { (void)timer; return 0; }

static double defender_abs(double value) { return value < 0.0 ? -value : value; }
double floor(double value)
{
    long long integer = (long long)value;
    if ((double)integer > value) integer--;
    return (double)integer;
}
double modf(double value, double *integer_part)
{
    double whole = value < 0.0 ? -floor(-value) : floor(value);
    if (integer_part != 0) *integer_part = whole;
    return value - whole;
}
double frexp(double value, int *exponent)
{
    int exp = 0;
    double magnitude = defender_abs(value);
    if (magnitude == 0.0) { if (exponent != 0) *exponent = 0; return value; }
    while (magnitude >= 1.0) { magnitude *= 0.5; exp++; }
    while (magnitude < 0.5) { magnitude *= 2.0; exp--; }
    if (exponent != 0) *exponent = exp;
    return value < 0.0 ? -magnitude : magnitude;
}

/* x87 implementation avoids importing a host libm into the DefenderOS provider. */
double pow(double base, double exponent)
{
    double result;
    if (base <= 0.0) return base == 0.0 && exponent > 0.0 ? 0.0 : 1.0;
    __asm__ volatile(
        "fldl %[exp]\n\t"
        "fldl %[base]\n\t"
        "fyl2x\n\t"
        "fld %%st(0)\n\t"
        "frndint\n\t"
        "fsub %%st(0), %%st(1)\n\t"
        "fxch %%st(1)\n\t"
        "f2xm1\n\t"
        "fld1\n\t"
        "faddp\n\t"
        "fscale\n\t"
        "fstp %%st(1)\n\t"
        "fstpl %[out]\n\t"
        : [out] "=m" (result)
        : [base] "m" (base), [exp] "m" (exponent)
        : "st"
    );
    return result;
}

double strtod(const char *text, char **end)
{
    const char *cursor = text;
    double value = 0.0, fraction = 0.1;
    int negative = 0;
    if (cursor == 0) { if (end != 0) *end = (char *)text; return 0.0; }
    if (*cursor == '-') { negative = 1; cursor++; } else if (*cursor == '+') cursor++;
    while (*cursor >= '0' && *cursor <= '9') { value = value * 10.0 + (double)(*cursor++ - '0'); }
    if (*cursor == '.') { cursor++; while (*cursor >= '0' && *cursor <= '9') { value += (double)(*cursor++ - '0') * fraction; fraction *= 0.1; } }
    if (end != 0) *end = (char *)cursor;
    return negative ? -value : value;
}
