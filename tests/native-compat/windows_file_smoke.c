// Windows x86_64 PE smoke fixture for the first-party DefenderOS Win32 API.
// This source can be linked without any Windows SDK or CRT.
#define WINIMPORT __declspec(dllimport)
WINIMPORT void __stdcall ExitProcess(unsigned int);
WINIMPORT void * __stdcall CreateFileA(const char *,unsigned int,unsigned int,void *,unsigned int,unsigned int,void *);
WINIMPORT int __stdcall WriteFile(void *,const void *,unsigned int,unsigned int *,void *);
WINIMPORT int __stdcall ReadFile(void *,void *,unsigned int,unsigned int *,void *);
WINIMPORT int __stdcall CloseHandle(void *);
WINIMPORT unsigned int __stdcall GetFileSize(void *,unsigned int *);
WINIMPORT unsigned int __stdcall SetFilePointer(void *,int,int *,unsigned int);
WINIMPORT int __stdcall CreateDirectoryA(const char *, void *);
WINIMPORT int __stdcall RemoveDirectoryA(const char *);
WINIMPORT int __stdcall DeleteFileA(const char *);
WINIMPORT unsigned int __stdcall GetFileAttributesA(const char *);
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
static const char payload[]="DefenderOS Win32 file ABI smoke test\n";
void mainCRTStartup(void) {
    unsigned int n=0;
    if(!CreateDirectoryA("C:\\TEST",0)) ExitProcess(9);
    void *h=CreateFileA("C:\\TEST\\WINSMOKE.TXT",GENERIC_READ|GENERIC_WRITE,3,0,2,0,0);
    if(h==(void*)-1) ExitProcess(10);
    if(!WriteFile(h,payload,sizeof(payload)-1,&n,0) || n != sizeof(payload)-1) ExitProcess(11);
    if(GetFileSize(h,0)!=sizeof(payload)-1) ExitProcess(12);
    if(SetFilePointer(h,0,0,0)!=0) ExitProcess(13);
    char received[sizeof(payload)];
    if(!ReadFile(h,received,sizeof(payload)-1,&n,0) || n!=sizeof(payload)-1) ExitProcess(14);
    for(unsigned int i=0;i<n;i++) if(received[i]!=payload[i]) ExitProcess(15);
    if(!CloseHandle(h)) ExitProcess(16);
    if(GetFileAttributesA("C:\\TEST\\WINSMOKE.TXT")==0xFFFFFFFFu) ExitProcess(17);
    if(!DeleteFileA("C:\\TEST\\WINSMOKE.TXT")) ExitProcess(18);
    if(!RemoveDirectoryA("C:\\TEST")) ExitProcess(19);
    ExitProcess(0);
}
