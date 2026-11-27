/*
 * DefenderOS freestanding MSVC/NativeAOT compatibility shim.
 *
 * This file intentionally does not include the CRT and is compiled with
 * /GS- /Zl. It only supplies ABI symbols that RyuJIT/MSVC-generated x64
 * objects may reference during the final kernel link.
 */

typedef unsigned __int64 size_t;
typedef unsigned __int64 uintptr_t;

/*
 * RyuJIT can emit stack-cookie references even for a freestanding NativeAOT
 * image. The loader has no CRT startup to initialize these, so provide a
 * non-default, non-zero build-time cookie and its complement.
 */
uintptr_t __security_cookie = 0x00002B992DDFA232ULL;
uintptr_t __security_cookie_complement = ~0x00002B992DDFA232ULL;

/*
 * MSVC-generated objects reference _fltused whenever a reachable method uses
 * scalar floating-point instructions. The kernel avoids floating-point state
 * during early boot, but exporting the ABI marker keeps the freestanding link
 * closed if compiler-generated conversion code introduces such a reference.
 */
int _fltused = 0;

void* __cdecl memcpy(void* destination, const void* source, size_t count)
{
    unsigned char* dst = (unsigned char*)destination;
    const unsigned char* src = (const unsigned char*)source;

    while (count != 0)
    {
        *dst++ = *src++;
        --count;
    }

    return destination;
}

/* Proactive freestanding implementations for adjacent compiler intrinsics. */
void* __cdecl memset(void* destination, int value, size_t count)
{
    unsigned char* dst = (unsigned char*)destination;
    unsigned char byteValue = (unsigned char)value;

    while (count != 0)
    {
        *dst++ = byteValue;
        --count;
    }

    return destination;
}

void* __cdecl memmove(void* destination, const void* source, size_t count)
{
    unsigned char* dst = (unsigned char*)destination;
    const unsigned char* src = (const unsigned char*)source;

    if (dst == src || count == 0) return destination;

    if (dst < src)
    {
        while (count != 0)
        {
            *dst++ = *src++;
            --count;
        }
    }
    else
    {
        dst += count;
        src += count;
        while (count != 0)
        {
            *--dst = *--src;
            --count;
        }
    }

    return destination;
}

int __cdecl memcmp(const void* left, const void* right, size_t count)
{
    const unsigned char* a = (const unsigned char*)left;
    const unsigned char* b = (const unsigned char*)right;

    while (count != 0)
    {
        if (*a != *b)
            return *a < *b ? -1 : 1;
        ++a;
        ++b;
        --count;
    }

    return 0;
}

void __cdecl __security_check_cookie(uintptr_t cookie)
{
    if (cookie != __security_cookie)
    {
        for (;;) { }
    }
}

__declspec(noreturn) void __cdecl __report_gsfailure(uintptr_t cookie)
{
    (void)cookie;
    for (;;) { }
}
