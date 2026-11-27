#ifndef DEFENDEROS_NATIVE_RUNTIME_H
#define DEFENDEROS_NATIVE_RUNTIME_H

#include <stddef.h>
#include <stdint.h>
#include "defenderos_compat.h"

long dos_call0(unsigned long number);
long dos_call1(unsigned long number, unsigned long a1);
long dos_call2(unsigned long number, unsigned long a1, unsigned long a2);
long dos_call3(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3);
long dos_call4(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4);
long dos_call5(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5);
long dos_call6(unsigned long number, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5, unsigned long a6);

size_t dos_strlen(const char *value);
int dos_strcmp(const char *left, const char *right);
int dos_starts_with(const char *value, const char *prefix);
int dos_copy(char *destination, size_t capacity, const char *source);
int dos_copy_n(char *destination, size_t capacity, const char *source, size_t length);
void dos_write_all(int descriptor, const void *buffer, size_t length);
void dos_print(const char *text);
void dos_print_error(const char *text);
void dos_print_u64(uint64_t value);
void dos_print_ipv4(uint32_t address);
void dos_print_hex_byte(uint8_t value);
uint16_t dos_htons(uint16_t value);
uint32_t dos_htonl(uint32_t value);
int dos_parse_u16(const char *text, uint16_t *value);

#endif
