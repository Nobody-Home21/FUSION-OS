#include "dos_runtime.h"

long dos_call0(unsigned long number) { return dos_syscall6(number, 0, 0, 0, 0, 0, 0); }
long dos_call1(unsigned long number, unsigned long a1) { return dos_syscall6(number, a1, 0, 0, 0, 0, 0); }
long dos_call2(unsigned long number, unsigned long a1, unsigned long a2) { return dos_syscall6(number, a1, a2, 0, 0, 0, 0); }
long dos_call3(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3) { return dos_syscall6(number, a1, a2, a3, 0, 0, 0); }
long dos_call4(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4) { return dos_syscall6(number, a1, a2, a3, a4, 0, 0); }
long dos_call5(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5) { return dos_syscall6(number, a1, a2, a3, a4, a5, 0); }
long dos_call6(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5, unsigned long a6) { return dos_syscall6(number, a1, a2, a3, a4, a5, a6); }

size_t dos_strlen(const char *value)
{
    size_t length = 0;
    if (value == 0) return 0;
    while (value[length] != 0) length++;
    return length;
}

int dos_strcmp(const char *left, const char *right)
{
    size_t index = 0;
    if (left == 0 || right == 0) return left == right ? 0 : left == 0 ? -1 : 1;
    while (left[index] != 0 && right[index] != 0 && left[index] == right[index]) index++;
    return (unsigned char)left[index] - (unsigned char)right[index];
}

int dos_starts_with(const char *value, const char *prefix)
{
    size_t index = 0;
    if (value == 0 || prefix == 0) return 0;
    while (prefix[index] != 0)
    {
        if (value[index] != prefix[index]) return 0;
        index++;
    }
    return 1;
}

int dos_copy_n(char *destination, size_t capacity, const char *source, size_t length)
{
    size_t index;
    if (destination == 0 || source == 0 || capacity == 0 || length >= capacity) return 0;
    for (index = 0; index < length; index++) destination[index] = source[index];
    destination[length] = 0;
    return 1;
}

int dos_copy(char *destination, size_t capacity, const char *source)
{
    return dos_copy_n(destination, capacity, source, dos_strlen(source));
}

void dos_write_all(int descriptor, const void *buffer, size_t length)
{
    const uint8_t *current = (const uint8_t *)buffer;
    while (length != 0)
    {
        long written = dos_call3(DOS_SYS_WRITE, (unsigned long)descriptor,
            (unsigned long)current, (unsigned long)length);
        if (written <= 0) return;
        current += (size_t)written;
        length -= (size_t)written;
    }
}

void dos_print(const char *text) { dos_write_all(1, text, dos_strlen(text)); }
void dos_print_error(const char *text) { dos_write_all(2, text, dos_strlen(text)); }

void dos_print_u64(uint64_t value)
{
    char digits[21];
    size_t count = 0;
    do { digits[count++] = (char)('0' + (value % 10)); value /= 10; } while (value != 0);
    while (count != 0) dos_write_all(1, &digits[--count], 1);
}

void dos_print_ipv4(uint32_t address)
{
    dos_print_u64((address >> 24) & 255U); dos_print(".");
    dos_print_u64((address >> 16) & 255U); dos_print(".");
    dos_print_u64((address >> 8) & 255U); dos_print(".");
    dos_print_u64(address & 255U);
}

void dos_print_hex_byte(uint8_t value)
{
    static const char hex[] = "0123456789abcdef";
    char out[2];
    out[0] = hex[(value >> 4) & 15]; out[1] = hex[value & 15];
    dos_write_all(1, out, 2);
}

uint16_t dos_htons(uint16_t value) { return (uint16_t)((value << 8) | (value >> 8)); }
uint32_t dos_htonl(uint32_t value)
{
    return ((value & 0x000000FFU) << 24) | ((value & 0x0000FF00U) << 8) |
        ((value & 0x00FF0000U) >> 8) | ((value & 0xFF000000U) >> 24);
}

int dos_parse_u16(const char *text, uint16_t *value)
{
    uint32_t result = 0;
    size_t index = 0;
    if (text == 0 || value == 0 || text[0] == 0) return 0;
    while (text[index] != 0)
    {
        if (text[index] < '0' || text[index] > '9') return 0;
        result = result * 10U + (uint32_t)(text[index] - '0');
        if (result > 65535U) return 0;
        index++;
    }
    *value = (uint16_t)result;
    return 1;
}
