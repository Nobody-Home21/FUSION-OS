using System.Runtime.InteropServices;

internal enum DefenderWindowsServiceState : uint { Stopped=1, StartPending=2, StopPending=3, Running=4, ContinuePending=5, PausePending=6, Paused=7 }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsServiceRecord
{
    internal byte Used;
    internal byte Deleted;
    internal byte Automatic;
    internal byte Driver;
    internal DefenderWindowsServiceState State;
    internal uint Handle;
    internal int OwnerProcessId;
    internal ulong ControlHandler;
    internal fixed byte Name[64];
    internal fixed byte DisplayName[96];
    internal fixed byte ImagePath[192];
}

[StructLayout(LayoutKind.Sequential,Size=64*384)]
internal unsafe struct DefenderWindowsServiceStorage { internal fixed byte Bytes[64*384]; }

internal static unsafe class DefenderWindowsServiceRuntime
{
    private const uint ManagerHandle=0xD5000001U;
    private const uint ServiceHandleBase=0xD5100000U;
    private const int MaximumServices=64;
    private const int RecordBytes=384;
    private static DefenderWindowsServiceStorage s_storage;
    private static KernelMutex s_mutex;

    internal static long OpenManager(UserProcess* process)=>process==null?0:ManagerHandle;

    internal static bool InstallService(byte* name,int nameLength,byte* display,int displayLength,
        byte* image,int imageLength,bool driver,bool automatic)
    {
        if(name==null||nameLength<=0||image==null||imageLength<=0||!SafeImagePath(image,imageLength))return false;
        s_mutex.Acquire();DefenderWindowsServiceRecord* slot=FindByName(name,nameLength);int slotIndex=-1;
        fixed(byte* b=s_storage.Bytes){for(int i=0;i<MaximumServices;i++){DefenderWindowsServiceRecord* r=(DefenderWindowsServiceRecord*)(b+i*RecordBytes);if(r==slot){slotIndex=i;break;}if(slot==null&&(r->Used==0||r->Deleted!=0)){slot=r;slotIndex=i;break;}}}
        if(slot==null||slotIndex<0){s_mutex.Release();return false;}*slot=default;slot->Used=1;slot->Handle=ServiceHandleBase+(uint)slotIndex+1;slot->State=DefenderWindowsServiceState.Stopped;slot->Driver=driver?(byte)1:(byte)0;slot->Automatic=automatic?(byte)1:(byte)0;Copy(slot->Name,64,name,nameLength);Copy(slot->DisplayName,96,display,displayLength);Copy(slot->ImagePath,192,image,imageLength);Persist(slot);s_mutex.Release();return true;
    }

    internal static bool RemoveInstalledService(byte* name,int nameLength)
    {DefenderWindowsServiceRecord* r=FindByName(name,nameLength);if(r==null)return false;r->Deleted=1;r->State=DefenderWindowsServiceState.Stopped;DeletePersistent(r);return true;}

    internal static bool StartInstalledService(byte* name,int nameLength,uint ownerProcessId)
    {DefenderWindowsServiceRecord* r=FindByName(name,nameLength);if(r==null||r->Driver!=0)return r!=null;r->State=DefenderWindowsServiceState.StartPending;DefenderCompatibilityLaunchResult result=NativeExecutableCompatibilityRuntime.Launch(r->ImagePath,Length(r->ImagePath,192),null,0,ownerProcessId==0?1U:ownerProcessId);r->State=result==DefenderCompatibilityLaunchResult.Success?DefenderWindowsServiceState.Running:DefenderWindowsServiceState.Stopped;Persist(r);return result==DefenderCompatibilityLaunchResult.Success;}

    internal static long CreateService(UserProcess* process,ulong namePointer,ulong displayPointer,ulong imagePointer,bool wide)
    {
        if(process==null||namePointer==0||imagePointer==0)return 0;
        byte* name=stackalloc byte[64];byte* display=stackalloc byte[96];byte* image=stackalloc byte[192];
        int nl=ReadString(process,namePointer,wide,name,64),dl=displayPointer==0?0:ReadString(process,displayPointer,wide,display,96),il=ReadString(process,imagePointer,wide,image,192);
        if(nl<=0||il<=0||!SafeImagePath(image,il))return 0;
        s_mutex.Acquire();DefenderWindowsServiceRecord* existing=FindByName(name,nl);if(existing!=null&&existing->Deleted==0){s_mutex.Release();return existing->Handle;}
        DefenderWindowsServiceRecord* slot=existing;int slotIndex=-1;
        fixed(byte* b=s_storage.Bytes){for(int i=0;i<MaximumServices;i++){DefenderWindowsServiceRecord* r=(DefenderWindowsServiceRecord*)(b+i*RecordBytes);if(r==slot){slotIndex=i;break;}if(slot==null&&(r->Used==0||r->Deleted!=0)){slot=r;slotIndex=i;break;}}}
        if(slot==null||slotIndex<0){s_mutex.Release();return 0;}*slot=default;slot->Used=1;slot->Handle=ServiceHandleBase+(uint)slotIndex+1;slot->OwnerProcessId=process->ProcessId;slot->State=DefenderWindowsServiceState.Stopped;Copy(slot->Name,64,name,nl);Copy(slot->DisplayName,96,display,dl);Copy(slot->ImagePath,192,image,il);Persist(slot);uint handle=slot->Handle;s_mutex.Release();return handle;
    }

    internal static long OpenService(UserProcess* process,ulong namePointer,bool wide)
    {if(process==null||namePointer==0)return 0;byte* n=stackalloc byte[64];int l=ReadString(process,namePointer,wide,n,64);if(l<=0)return 0;DefenderWindowsServiceRecord* r=FindByName(n,l);return r==null||r->Deleted!=0?0:r->Handle;}

    internal static long StartService(UserProcess* process,ulong handle)
    {
        DefenderWindowsServiceRecord* r=FindByHandle((uint)handle);if(process==null||r==null||r->Deleted!=0)return 0;
        r->State=DefenderWindowsServiceState.StartPending;int il=Length(r->ImagePath,192);
        DefenderCompatibilityLaunchResult result=NativeExecutableCompatibilityRuntime.Launch(r->ImagePath,il,null,0,(uint)process->ProcessId);
        r->State=result==DefenderCompatibilityLaunchResult.Success?DefenderWindowsServiceState.Running:DefenderWindowsServiceState.Stopped;Persist(r);return result==DefenderCompatibilityLaunchResult.Success?1:0;
    }

    internal static long ControlService(UserProcess* process,ulong handle,uint control,ulong statusPointer)
    {DefenderWindowsServiceRecord* r=FindByHandle((uint)handle);if(process==null||r==null)return 0;if(control==1)r->State=DefenderWindowsServiceState.Stopped;else if(control==2)r->State=DefenderWindowsServiceState.Paused;else if(control==3)r->State=DefenderWindowsServiceState.Running;else if(control==4)r->State=DefenderWindowsServiceState.Running;else return 0;Persist(r);WriteStatus(process,statusPointer,r->State);return 1;}
    internal static long DeleteService(UserProcess* process,ulong handle){DefenderWindowsServiceRecord* r=FindByHandle((uint)handle);if(process==null||r==null)return 0;r->Deleted=1;r->State=DefenderWindowsServiceState.Stopped;DeletePersistent(r);return 1;}
    internal static long CloseHandle(UserProcess* process,ulong handle)=>process!=null&&(handle==ManagerHandle||FindByHandle((uint)handle)!=null)?1:0;

    internal static long StartDispatcher(UserProcess* process,ulong tablePointer,bool wide)
    {
        if(process==null||tablePointer==0)return 0;byte* entry=stackalloc byte[16];byte* n=stackalloc byte[64];
        for(int i=0;i<32;i++){if(!UserAddressSpaceManager.ReadUserBytes(process,tablePointer+(ulong)i*16UL,entry,16))return 0;ulong name=DefenderPortablePeRuntime.Read64(entry),start=DefenderPortablePeRuntime.Read64(entry+8);if(name==0&&start==0)break;if(start==0)return 0;int nl=ReadString(process,name,wide,n,64);DefenderWindowsServiceRecord* r=FindByName(n,nl);if(r!=null)r->State=DefenderWindowsServiceState.Running;}
        return 1;
    }
    internal static long RegisterControlHandler(UserProcess* process,ulong namePointer,ulong handler,bool wide)
    {if(process==null||namePointer==0||handler==0)return 0;byte* n=stackalloc byte[64];int l=ReadString(process,namePointer,wide,n,64);DefenderWindowsServiceRecord* r=FindByName(n,l);if(r==null)return 0;r->ControlHandler=handler;return r->Handle;}
    internal static long SetServiceStatus(UserProcess* process,ulong handle,ulong statusPointer)
    {DefenderWindowsServiceRecord* r=FindByHandle((uint)handle);if(process==null||r==null||statusPointer==0)return 0;byte* status=stackalloc byte[28];if(!UserAddressSpaceManager.ReadUserBytes(process,statusPointer,status,28))return 0;uint state=DefenderPortablePeRuntime.Read32(status+4);if(state>=1&&state<=7)r->State=(DefenderWindowsServiceState)state;Persist(r);return 1;}

    internal static void ReleaseProcess(UserProcess* process){if(process==null)return;fixed(byte* b=s_storage.Bytes){for(int i=0;i<MaximumServices;i++){DefenderWindowsServiceRecord* r=(DefenderWindowsServiceRecord*)(b+i*RecordBytes);if(r->OwnerProcessId==process->ProcessId&&r->State==DefenderWindowsServiceState.StartPending)r->State=DefenderWindowsServiceState.Stopped;}}}

    private static DefenderWindowsServiceRecord* FindByHandle(uint h){if(h<=ServiceHandleBase||h>ServiceHandleBase+MaximumServices)return null;fixed(byte* b=s_storage.Bytes){DefenderWindowsServiceRecord* r=(DefenderWindowsServiceRecord*)(b+(h-ServiceHandleBase-1)*RecordBytes);return r->Used!=0&&r->Handle==h?r:null;}}
    private static DefenderWindowsServiceRecord* FindByName(byte* n,int l){if(n==null||l<=0)return null;fixed(byte* b=s_storage.Bytes){for(int i=0;i<MaximumServices;i++){DefenderWindowsServiceRecord* r=(DefenderWindowsServiceRecord*)(b+i*RecordBytes);if(r->Used!=0&&EqualsIgnoreCase(r->Name,Length(r->Name,64),n,l))return r;}}return null;}
    private static void Persist(DefenderWindowsServiceRecord* r){byte* key=stackalloc byte[96];int kl=Literal(key,96,"HKLM\\SYSTEM\\CURRENTCONTROLSET\\SERVICES\\");int nl=Length(r->Name,64);for(int i=0;i<nl&&kl<95;i++)key[kl++]=r->Name[i];key[kl]=0;byte* image=stackalloc byte[16];int il=Literal(image,16,"ImagePath");SystemRegistry.SetValue(key,kl,image,il,RegistryValueType.String,r->ImagePath,Length(r->ImagePath,192));byte* state=stackalloc byte[16];int sl=Literal(state,16,"DefenderState");byte* value=stackalloc byte[16];int vl=WriteUnsigned(value,16,(uint)r->State);SystemRegistry.SetValue(key,kl,state,sl,RegistryValueType.Dword,value,vl);}
    private static void DeletePersistent(DefenderWindowsServiceRecord* r){byte* key=stackalloc byte[96];int kl=Literal(key,96,"HKLM\\SYSTEM\\CURRENTCONTROLSET\\SERVICES\\");int nl=Length(r->Name,64);for(int i=0;i<nl&&kl<95;i++)key[kl++]=r->Name[i];key[kl]=0;byte* name=stackalloc byte[16];int l=Literal(name,16,"ImagePath");SystemRegistry.DeleteValue(key,kl,name,l);l=Literal(name,16,"DefenderState");SystemRegistry.DeleteValue(key,kl,name,l);}
    private static void WriteStatus(UserProcess* p,ulong a,DefenderWindowsServiceState state){if(a==0)return;byte* b=stackalloc byte[28];for(int i=0;i<28;i++)b[i]=0;DefenderPortablePeRuntime.Write32(b+4,(uint)state);UserAddressSpaceManager.WriteUserBytes(p,a,b,28);}
    private static int ReadString(UserProcess* p,ulong a,bool wide,byte* d,int cap){if(a==0)return 0;byte* t=stackalloc byte[2];for(int i=0;i<cap-1;i++){if(!UserAddressSpaceManager.ReadUserBytes(p,a+(ulong)i*(wide?2UL:1UL),t,wide?(nuint)2:1))return 0;ushort c=wide?DefenderPortablePeRuntime.Read16(t):t[0];if(c==0){d[i]=0;return i;}d[i]=c<128?(byte)c:(byte)'?';}d[cap-1]=0;return cap-1;}
    private static bool SafeImagePath(byte* p,int n){if(n<=0||n>191)return false;for(int i=0;i<n;i++)if(p[i]==0||p[i]==(byte)'*'||p[i]==(byte)'?'||p[i]==(byte)'|'||p[i]==(byte)'<'||p[i]==(byte)'>')return false;return true;}
    private static int Length(byte* p,int c){int n=0;while(n<c&&p[n]!=0)n++;return n;}private static void Copy(byte* d,int c,byte* s,int n){int m=n<c-1?n:c-1;for(int i=0;i<m;i++)d[i]=s[i];d[m]=0;}
    private static bool EqualsIgnoreCase(byte* a,int al,byte* b,int bl){if(al!=bl)return false;for(int i=0;i<al;i++){byte x=a[i],y=b[i];if(x>='a'&&x<='z')x-=32;if(y>='a'&&y<='z')y-=32;if(x!=y)return false;}return true;}
    private static int Literal(byte* d,int c,string s){int n=s.Length<c-1?s.Length:c-1;for(int i=0;i<n;i++)d[i]=(byte)s[i];d[n]=0;return n;}private static int WriteUnsigned(byte* d,int c,uint v){byte* rev=stackalloc byte[16];int n=0;do{rev[n++]=(byte)('0'+v%10);v/=10;}while(v!=0&&n<16);int o=0;while(n>0&&o<c-1)d[o++]=rev[--n];d[o]=0;return o;}
}

internal static unsafe class DefenderWindowsDriverRuntime
{
    private const int MaximumDrivers=32;
    private static ulong* s_loaded;
    private static bool Ensure(){if(s_loaded!=null)return true;s_loaded=(ulong*)Kernel.AllocateKernelMemory((nuint)(MaximumDrivers*16),16);if(s_loaded==null)return false;for(int i=0;i<MaximumDrivers*2;i++)s_loaded[i]=0;return true;}
    internal static long LoadDriver(UserProcess* process,ulong unicodeStringPointer)
    {
        if(process==null||unicodeStringPointer==0||!Ensure())return unchecked((int)0xC000000DU);byte* u=stackalloc byte[16];if(!UserAddressSpaceManager.ReadUserBytes(process,unicodeStringPointer,u,16))return unchecked((int)0xC000000DU);ushort bytes=DefenderPortablePeRuntime.Read16(u);ulong buffer=DefenderPortablePeRuntime.Read64(u+8);if(bytes==0||bytes>382||buffer==0)return unchecked((int)0xC000000DU);byte* key=stackalloc byte[192];int chars=bytes/2;byte* pair=stackalloc byte[2];for(int i=0;i<chars&&i<191;i++){if(!UserAddressSpaceManager.ReadUserBytes(process,buffer+(ulong)i*2,pair,2))return unchecked((int)0xC000000DU);ushort c=DefenderPortablePeRuntime.Read16(pair);key[i]=c<128?(byte)c:(byte)'?';}key[chars<191?chars:191]=0;NormalizeRegistryPath(key,chars);byte* valueName=stackalloc byte[16];int vn=Literal(valueName,16,"ImagePath");RegistryEntrySnapshot entry=default;if(!SystemRegistry.TryGetValue(key,Length(key,192),valueName,vn,&entry))return unchecked((int)0xC0000034U);int pl=Length(entry.Value,160);if(pl<4)return unchecked((int)0xC0000034U);uint size,cluster;byte attr;if(!StorageStack.GetFileInfo(entry.Value,pl,out size,out cluster,out attr)||size<256||size>64U*1024U*1024U)return unchecked((int)0xC000007BU);byte* file=(byte*)Kernel.AllocateKernelMemory(size,16);if(file==null)return unchecked((int)0xC000009AU);int read;DefenderPortablePeImage image=default;bool valid=StorageStack.ReadFile(entry.Value,pl,file,(int)size,out read)&&read==(int)size&&DefenderPortablePeRuntime.Inspect(file,read,&image);Kernel.FreeKernelMemory(file);if(!valid)return unchecked((int)0xC000007BU);bool providerHandled;int providerStatus=DefenderWindowsRuntimeBroker.LoadDriver(entry.Value,pl,0,out providerHandled);if(providerHandled)return providerStatus;ulong digest=Hash(entry.Value,pl);if(!DefenderWindowsKernelDriverHost.Admit(entry.Value,pl,image.Machine,digest,process->ProcessId))return unchecked((int)0xC000009AU);for(int i=0;i<MaximumDrivers;i++)if(s_loaded[i*2]==0||s_loaded[i*2]==digest){s_loaded[i*2]=digest;s_loaded[i*2+1]=(ulong)process->ProcessId;SystemLogManager.Log(SystemLogLevel.Audit,"windrv","Windows driver admitted to isolated compatibility host (ring-3 NT boundary); direct Defender ring-0 execution remains prohibited.");return 0;}DefenderWindowsKernelDriverHost.UnloadOwned(process->ProcessId);return unchecked((int)0xC000009AU);
    }
    internal static long UnloadDriver(UserProcess* process,ulong unicodeStringPointer){if(process==null||unicodeStringPointer==0||s_loaded==null)return unchecked((int)0xC000000DU);bool unloaded=false;for(int i=0;i<MaximumDrivers;i++)if(s_loaded[i*2+1]==(ulong)process->ProcessId){s_loaded[i*2]=0;s_loaded[i*2+1]=0;unloaded=true;}if(unloaded){DefenderWindowsKernelDriverHost.UnloadOwned(process->ProcessId);return 0;}return unchecked((int)0xC0000034U);}
    private static void NormalizeRegistryPath(byte* p,int n){byte* prefix=stackalloc byte[40];int l=Literal(prefix,40,"\\REGISTRY\\MACHINE\\");if(Starts(p,n,prefix,l)){int rest=n-l;for(int i=rest-1;i>=0;i--)p[i+5]=p[i+l];p[0]=(byte)'H';p[1]=(byte)'K';p[2]=(byte)'L';p[3]=(byte)'M';p[4]=(byte)'\\';p[rest+5]=0;}for(int i=0;i<n;i++)if(p[i]>='a'&&p[i]<='z')p[i]-=32;}
    private static bool Starts(byte* p,int n,byte* q,int m){if(n<m)return false;for(int i=0;i<m;i++){byte a=p[i],b=q[i];if(a>='a'&&a<='z')a-=32;if(b>='a'&&b<='z')b-=32;if(a!=b)return false;}return true;}private static ulong Hash(byte* p,int n){ulong h=1469598103934665603UL;for(int i=0;i<n;i++){h^=p[i];h*=1099511628211UL;}return h;}private static int Length(byte* p,int c){int n=0;while(n<c&&p[n]!=0)n++;return n;}private static int Literal(byte* d,int c,string s){int n=s.Length<c-1?s.Length:c-1;for(int i=0;i<n;i++)d[i]=(byte)s[i];d[n]=0;return n;}
}
