// First-party x64 PE + Win32 bootstrap smoke test (no CRT, no Windows SDK).
// A guest run with exit code 0 is required for runtime certification.
#define WI __declspec(dllimport)
WI void __stdcall ExitProcess(unsigned int);
WI unsigned int __stdcall GetCurrentProcessId(void);
WI void * __stdcall GetModuleHandleA(const char *);
WI unsigned int __stdcall GetModuleFileNameA(void *,char *,unsigned int);
WI void * __stdcall LoadLibraryA(const char *);
WI void * __stdcall GetProcAddress(void *,const char *);
WI int __stdcall FreeLibrary(void *);
WI unsigned int __stdcall GetLastError(void);
WI void __stdcall SetLastError(unsigned int);
WI const unsigned short * __stdcall GetCommandLineW(void);
WI unsigned int __stdcall GetEnvironmentVariableA(const char *,char *,unsigned int);
WI unsigned int __stdcall GetTempPathA(unsigned int,char *);
WI unsigned int __stdcall GetCurrentDirectoryA(unsigned int,char *);
WI void __stdcall GetSystemInfo(void *);
WI void * __stdcall GetProcessHeap(void);
WI void * __stdcall HeapAlloc(void *,unsigned int,unsigned long long);
WI int __stdcall HeapFree(void *,unsigned int,void *);
WI void * __stdcall HeapReAlloc(void *,unsigned int,void *,unsigned long long);
WI void * __stdcall RtlGetCurrentPeb(void);
WI unsigned long __stdcall TlsAlloc(void);
WI int __stdcall TlsFree(unsigned long);
WI void * __stdcall TlsGetValue(unsigned long);
WI int __stdcall TlsSetValue(unsigned long,void *);
WI void __stdcall InitializeCriticalSection(void *);
WI int __stdcall InitializeCriticalSectionAndSpinCount(void *,unsigned long);
WI int __stdcall TryEnterCriticalSection(void *);
WI void __stdcall EnterCriticalSection(void *);
WI void __stdcall LeaveCriticalSection(void *);
WI void __stdcall DeleteCriticalSection(void *);
WI int __stdcall RtlInitializeCriticalSection(void *);
WI int __stdcall RtlDeleteCriticalSection(void *);

typedef int (__stdcall *Probe)(int);
void mainCRTStartup(void)
{
    char path[256]; char env[64]; char temp[64]; char directory[64];
    unsigned char info[48];
    void *self = GetModuleHandleA(0);
    void *kernel = GetModuleHandleA("KERNEL32.DLL");
    if (!self || !kernel || self == kernel) ExitProcess(1);
    if (GetProcAddress(kernel,"GetModuleFileNameA") == 0) ExitProcess(2);
    if (GetProcAddress(kernel,"ThisFunctionDoesNotExist") != 0) ExitProcess(3);
    if (GetModuleFileNameA(0,path,sizeof(path)) == 0 || path[0] != 'C') ExitProcess(4);
    if (GetEnvironmentVariableA("PROCESSOR_ARCHITECTURE",env,sizeof(env)) != 5 ||
        env[0] != 'A' || env[1] != 'M' || env[2] != 'D') ExitProcess(5);
    if (GetTempPathA(sizeof(temp),temp) == 0 || temp[0] != 'C') ExitProcess(6);
    if (GetCurrentDirectoryA(sizeof(directory),directory) != 3) ExitProcess(7);
    if (GetCurrentProcessId() == 0 || !GetCommandLineW()) ExitProcess(8);
    GetSystemInfo(info);
    if (info[0] != 9 || info[4] != 0 || info[5] != 16) ExitProcess(9);
    void *peb = RtlGetCurrentPeb();
    if (!peb || *(void **)((char *)peb + 0x10) != self) ExitProcess(10);
    if (!*(void **)((char *)peb + 0x20)) ExitProcess(11);
    void *heap = GetProcessHeap();
    if (!heap) ExitProcess(12);
    unsigned char *buffer = (unsigned char *)HeapAlloc(heap,8,64);
    if (!buffer) ExitProcess(13);
    for (int i=0;i<64;i++) if (buffer[i] != 0) ExitProcess(14);
    buffer[0] = 0x55; buffer[63] = 0xAA;
    buffer = (unsigned char *)HeapReAlloc(heap,8,buffer,128);
    if (!buffer || buffer[0] != 0x55 || buffer[63] != 0xAA || buffer[127] != 0) ExitProcess(15);
    if (!HeapFree(heap,0,buffer)) ExitProcess(16);
    SetLastError(777);
    if (GetLastError() != 777) ExitProcess(17);
    void *module = LoadLibraryA("WINCORE.DLL");
    if (!module || module == kernel || module == self) ExitProcess(18);
    Probe probe = (Probe)GetProcAddress(module,"WinCoreDllProbe");
    if (!probe || probe(23) != 123) ExitProcess(19);
    if (GetProcAddress(kernel,"WinCoreDllProbe") != 0) ExitProcess(20);
    if (!FreeLibrary(module)) ExitProcess(21);
    unsigned long tls = TlsAlloc();
    if (tls == 0xFFFFFFFFU) ExitProcess(22);
    if (!TlsSetValue(tls, (void *)0x1234) || TlsGetValue(tls) != (void *)0x1234) ExitProcess(23);
    SetLastError(91);
    if (!TlsSetValue(tls, 0) || TlsGetValue(tls) != 0 || GetLastError() != 0) ExitProcess(24);
    if (!TlsFree(tls) || TlsGetValue(tls) != 0 || GetLastError() != 87) ExitProcess(25);
    unsigned long long critical[5] = {0}; // x64 RTL_CRITICAL_SECTION = 40 bytes
    InitializeCriticalSection(critical);
    if (!TryEnterCriticalSection(critical)) ExitProcess(26);
    EnterCriticalSection(critical); // Recursive acquisition must work.
    LeaveCriticalSection(critical);
    LeaveCriticalSection(critical);
    DeleteCriticalSection(critical);
    if (RtlInitializeCriticalSection(critical) != 0) ExitProcess(27);
    if (!TryEnterCriticalSection(critical)) ExitProcess(28);
    LeaveCriticalSection(critical);
    if (RtlDeleteCriticalSection(critical) != 0) ExitProcess(29);
    if (!InitializeCriticalSectionAndSpinCount(critical, 1024)) ExitProcess(30);
    if (!TryEnterCriticalSection(critical)) ExitProcess(31);
    LeaveCriticalSection(critical);
    DeleteCriticalSection(critical);
    ExitProcess(0);
}
