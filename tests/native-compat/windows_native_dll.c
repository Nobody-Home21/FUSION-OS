// Deliberately no Windows SDK or C runtime: test pure PE DLL attach/exports.
static volatile int attached;
int __stdcall DllMain(void *instance, unsigned int reason, void *reserved)
{
    (void)instance; (void)reserved;
    if (reason == 1) attached = 1;
    if (reason == 0) attached = 0;
    return 1;
}
__declspec(dllexport) int __stdcall WinCoreDllProbe(int x)
{
    return attached ? 100 + x : -1;
}
