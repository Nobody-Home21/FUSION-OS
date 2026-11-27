// First-party FUSION OS x64 Win32 file/heap ABI fixture (no CRT or Windows SDK).
// Only a successful run inside the FUSION OS guest certifies runtime behavior.
#define WI __declspec(dllimport)
typedef unsigned long DWORD;
typedef unsigned long long U64;
typedef long long I64;
typedef void *HANDLE;
typedef struct {
    DWORD attributes;
    U64 created;
    U64 accessed;
    U64 modified;
    DWORD sizeHigh;
    DWORD sizeLow;
} FileAttributeData;
WI void __stdcall ExitProcess(DWORD);
WI HANDLE __stdcall CreateFileW(const unsigned short *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
WI int __stdcall WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
WI int __stdcall ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
WI int __stdcall CloseHandle(HANDLE);
WI int __stdcall FlushFileBuffers(HANDLE);
WI DWORD __stdcall GetLastError(void);
WI int __stdcall GetFileSizeEx(HANDLE, I64 *);
WI int __stdcall SetFilePointerEx(HANDLE, I64, I64 *, DWORD);
WI int __stdcall GetFileAttributesExW(const unsigned short *, DWORD, FileAttributeData *);
WI HANDLE __stdcall GetProcessHeap(void);
WI HANDLE __stdcall HeapAlloc(HANDLE, DWORD, U64);
WI U64 __stdcall HeapSize(HANDLE, DWORD, HANDLE);
WI int __stdcall HeapFree(HANDLE, DWORD, HANDLE);
WI U64 __stdcall RtlSizeHeap(HANDLE, DWORD, HANDLE);
WI HANDLE __stdcall CoTaskMemAlloc(U64);
WI HANDLE __stdcall CoTaskMemRealloc(HANDLE, U64);
WI void __stdcall CoTaskMemFree(HANDLE);

void mainCRTStartup(void)
{
    static const unsigned short path[] = {
        'C',':','\\','F','U','S','I','O','N','W','I','N','.','D','A','T',0
    };
    static const unsigned char payload[] = "Fusion native file ABI\n";
    unsigned char echoed[sizeof(payload)] = {0};
    DWORD written = 0, read = 0;
    I64 size = -1, position = -1;
    FileAttributeData file = {0};
    HANDLE h = CreateFileW(path, 0xC0000000UL, 1UL, 0, 2UL, 0x80UL, 0);
    if (h == (HANDLE)-1 || !h) ExitProcess(1);
    if (!WriteFile(h, payload, (DWORD)sizeof(payload), &written, 0) || written != sizeof(payload)) ExitProcess(2);
    if (!GetFileSizeEx(h, &size) || size != sizeof(payload)) ExitProcess(3);
    // A storage device with no durable flush must fail explicitly with
    // ERROR_NOT_SUPPORTED; reporting success without a barrier is not safe.
    if (!FlushFileBuffers(h) && GetLastError() != 50) ExitProcess(13);
    if (!SetFilePointerEx(h, 0, &position, 0) || position != 0) ExitProcess(4);
    if (!ReadFile(h, echoed, (DWORD)sizeof(echoed), &read, 0) || read != sizeof(payload)) ExitProcess(5);
    for (unsigned i = 0; i < sizeof(payload); i++) if (echoed[i] != payload[i]) ExitProcess(6);
    if (!CloseHandle(h)) ExitProcess(7);
    if (!GetFileAttributesExW(path, 0, &file) || file.sizeLow != sizeof(payload)) ExitProcess(8);
    HANDLE heap = GetProcessHeap();
    HANDLE block = HeapAlloc(heap, 0, 19);
    if (!block || HeapSize(heap, 0, block) < 19 || RtlSizeHeap(heap, 0, block) < 19) ExitProcess(9);
    if (!HeapFree(heap, 0, block)) ExitProcess(10);
    block = CoTaskMemAlloc(24);
    if (!block) ExitProcess(11);
    block = CoTaskMemRealloc(block, 48);
    if (!block) ExitProcess(12);
    CoTaskMemFree(block);
    ExitProcess(0);
}
