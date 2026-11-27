using System.Runtime.InteropServices;

internal enum DefenderDxObjectKind : byte { None=0, Factory=1, Device=2, Context=3, RenderTarget=4, SwapChain=5 }

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderDxObject
{
    internal ulong UserPointer;
    internal int ProcessId;
    internal uint ReferenceCount;
    internal DefenderDxObjectKind Kind;
    internal uint GraphicsContext;
    internal uint ClearColor;
}

internal static unsafe class DefenderWin32DirectXRuntime
{
    private const int MaximumObjects = 96;
    private static DefenderDxObject* s_objects;
    private static bool s_initialized;

    internal static long CreateDevice(UserProcess* process, DefenderWin32ProcessState* state,
        ulong adapter, ulong driverType, ulong software, ulong flags, ulong featureLevels, ulong stackPointer)
    {
        _ = adapter; _ = driverType; _ = software; _ = flags; _ = featureLevels;
        if (!Initialize() || process == null || state == null || stackPointer == 0) return unchecked((int)0x8007000EU);
        if (!DefenderGraphicsApiRuntime.IsInitialized && !DefenderGraphicsApiRuntime.Initialize())
            return unchecked((int)0x887A0004U);
        uint graphics = DefenderGraphicsApiRuntime.CreateContext((uint)process->ProcessId,
            DefenderGraphicsApi.Direct3D11, 800, 600);
        if (graphics == 0 || !DefenderGraphicsApiRuntime.CompileDefaultPipeline(graphics))
            return unchecked((int)0x887A0004U);
        if (!DefenderGraphicsApiRuntime.UploadDefaultTriangle(graphics, 800, 600))
        {
            DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);
            return unchecked((int)0x887A0004U);
        }
        ulong device = CreateComObject(process,state,DefenderDxObjectKind.Device,graphics,64);
        ulong context = CreateComObject(process,state,DefenderDxObjectKind.Context,graphics,128);
        if(device==0||context==0){DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);return unchecked((int)0x8007000EU);}
        ulong ppDevice=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,8);
        ulong pFeature=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,9);
        ulong ppContext=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,10);
        if(ppDevice!=0&&!UserAddressSpaceManager.WriteUserUInt64(process,ppDevice,device))return unchecked((int)0x80070057U);
        if(pFeature!=0&&!Write32(process,pFeature,0xB000U))return unchecked((int)0x80070057U);
        if(ppContext!=0&&!UserAddressSpaceManager.WriteUserUInt64(process,ppContext,context))return unchecked((int)0x80070057U);
        return 0;
    }


    internal static long CreateDeviceAndSwapChain(UserProcess* process, DefenderWin32ProcessState* state,
        ulong adapter, ulong driverType, ulong software, ulong flags, ulong featureLevels, ulong stackPointer)
    {
        _ = adapter; _ = driverType; _ = software; _ = flags; _ = featureLevels;
        if (!Initialize() || process == null || state == null || stackPointer == 0) return unchecked((int)0x8007000EU);
        if (!DefenderGraphicsApiRuntime.IsInitialized && !DefenderGraphicsApiRuntime.Initialize())
            return unchecked((int)0x887A0004U);
        ulong swapDescription = DefenderWin32SystemCallDispatcher.ReadStackArgument(process, stackPointer, 8);
        uint width = 800, height = 600;
        if (swapDescription != 0)
        {
            byte* description = stackalloc byte[32];
            if (UserAddressSpaceManager.ReadUserBytes(process, swapDescription, description, 32))
            {
                uint requestedWidth = DefenderPortablePeRuntime.Read32(description);
                uint requestedHeight = DefenderPortablePeRuntime.Read32(description + 4);
                if (requestedWidth >= 64 && requestedWidth <= 4096) width = requestedWidth;
                if (requestedHeight >= 64 && requestedHeight <= 2160) height = requestedHeight;
            }
        }
        uint graphics = DefenderGraphicsApiRuntime.CreateContext((uint)process->ProcessId, DefenderGraphicsApi.Direct3D11, width, height);
        if (graphics == 0 || !DefenderGraphicsApiRuntime.CompileDefaultPipeline(graphics)) return unchecked((int)0x887A0004U);
        if (!DefenderGraphicsApiRuntime.UploadDefaultTriangle(graphics, width, height))
        {
            DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);
            return unchecked((int)0x887A0004U);
        }
        ulong device=CreateComObject(process,state,DefenderDxObjectKind.Device,graphics,64);
        ulong context=CreateComObject(process,state,DefenderDxObjectKind.Context,graphics,128);
        ulong swapChain=CreateComObject(process,state,DefenderDxObjectKind.SwapChain,graphics,32);
        if(device==0||context==0||swapChain==0){DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);return unchecked((int)0x8007000EU);}
        ulong ppSwap=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,9);
        ulong ppDevice=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,10);
        ulong pFeature=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,11);
        ulong ppContext=DefenderWin32SystemCallDispatcher.ReadStackArgument(process,stackPointer,12);
        if(ppSwap!=0&&!UserAddressSpaceManager.WriteUserUInt64(process,ppSwap,swapChain))return unchecked((int)0x80070057U);
        if(ppDevice!=0&&!UserAddressSpaceManager.WriteUserUInt64(process,ppDevice,device))return unchecked((int)0x80070057U);
        if(pFeature!=0&&!Write32(process,pFeature,0xB000U))return unchecked((int)0x80070057U);
        if(ppContext!=0&&!UserAddressSpaceManager.WriteUserUInt64(process,ppContext,context))return unchecked((int)0x80070057U);
        return 0;
    }

    internal static long CreateFactory(UserProcess* process,DefenderWin32ProcessState* state,ulong iid,ulong output)
    {
        _=iid;if(!Initialize()||process==null||state==null||output==0)return unchecked((int)0x80070057U);
        ulong factory=CreateComObject(process,state,DefenderDxObjectKind.Factory,0,32);
        return factory!=0&&UserAddressSpaceManager.WriteUserUInt64(process,output,factory)?0:unchecked((int)0x8007000EU);
    }

    internal static long QueryInterface(UserProcess* process,ulong self,ulong iid,ulong output)
    { _=iid;DefenderDxObject* o=Find(process,self);if(o==null||output==0)return unchecked((int)0x80004002U);o->ReferenceCount++;return UserAddressSpaceManager.WriteUserUInt64(process,output,self)?0:unchecked((int)0x80070057U); }
    internal static long AddRef(UserProcess* process,ulong self){DefenderDxObject* o=Find(process,self);return o==null?0:++o->ReferenceCount;}
    internal static long Release(UserProcess* process,ulong self){DefenderDxObject* o=Find(process,self);if(o==null)return 0;if(o->ReferenceCount>0)o->ReferenceCount--;uint value=o->ReferenceCount;if(value==0)*o=default;return value;}

    internal static long CreateRenderTargetView(UserProcess* process,ulong device,ulong resource,ulong description,ulong output)
    {
        _=resource;_=description;DefenderDxObject* d=Find(process,device);if(d==null||d->Kind!=DefenderDxObjectKind.Device||output==0)return unchecked((int)0x80070057U);
        DefenderWin32ProcessState* state=DefenderWin32RuntimeState.Find(process);if(state==null)return unchecked((int)0x80070057U);
        ulong view=CreateComObject(process,state,DefenderDxObjectKind.RenderTarget,d->GraphicsContext,16);
        return view!=0&&UserAddressSpaceManager.WriteUserUInt64(process,output,view)?0:unchecked((int)0x8007000EU);
    }
    internal static long ClearRenderTargetView(UserProcess* process,ulong context,ulong view,ulong colorPointer)
    {
        DefenderDxObject* c=Find(process,context);DefenderDxObject* v=Find(process,view);if(c==null||v==null||colorPointer==0)return 0;
        byte* f=stackalloc byte[16];if(!UserAddressSpaceManager.ReadUserBytes(process,colorPointer,f,16))return 0;
        uint r=ClampColorBits(DefenderPortablePeRuntime.Read32(f)),g=ClampColorBits(DefenderPortablePeRuntime.Read32(f+4)),b=ClampColorBits(DefenderPortablePeRuntime.Read32(f+8)),a=ClampColorBits(DefenderPortablePeRuntime.Read32(f+12));
        v->ClearColor=(a<<24)|(r<<16)|(g<<8)|b;return 0;
    }
    internal static long Draw(UserProcess* process,ulong context,uint vertices,uint start)
    { _=vertices;_=start;DefenderDxObject* c=Find(process,context);if(c==null||c->Kind!=DefenderDxObjectKind.Context)return 0;DefenderGraphicsSubmitStatus s=DefenderGraphicsApiRuntime.Draw(c->GraphicsContext,0xFF202040U,DefenderGraphicsBackend.Software);return s==DefenderGraphicsSubmitStatus.Success?0:unchecked((int)0x887A0001U); }
    internal static long Present(UserProcess* process,ulong swapChain,uint interval,uint flags)
    {
        _=interval;_=flags;DefenderDxObject* s=Find(process,swapChain);
        if(s==null||s->Kind!=DefenderDxObjectKind.SwapChain)return unchecked((int)0x887A0001U);
        DefenderGraphicsSubmitStatus status=DefenderGraphicsApiRuntime.Draw(s->GraphicsContext,0xFF202040U,DefenderGraphicsBackend.Software);
        return status==DefenderGraphicsSubmitStatus.Success?0:unchecked((int)0x887A0001U);
    }

    internal static void ReleaseProcess(UserProcess* process)
    {if(process==null||!s_initialized)return;for(int i=0;i<MaximumObjects;i++)if(s_objects[i].ProcessId==process->ProcessId)s_objects[i]=default;DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);}

    private static bool Initialize(){if(s_initialized)return true;s_objects=(DefenderDxObject*)Kernel.AllocateKernelMemory((nuint)(sizeof(DefenderDxObject)*MaximumObjects),64);if(s_objects==null)return false;for(int i=0;i<MaximumObjects;i++)s_objects[i]=default;s_initialized=true;return true;}
    private static ulong CreateComObject(UserProcess* process,DefenderWin32ProcessState* state,DefenderDxObjectKind kind,uint graphics,int vtableEntries)
    {
        if(vtableEntries<3)vtableEntries=3;ulong vtable=DefenderWin32SystemCallDispatcher.Allocate(process,state,(ulong)vtableEntries*8UL);ulong obj=DefenderWin32SystemCallDispatcher.Allocate(process,state,32);if(vtable==0||obj==0)return 0;
        ulong notImpl=DefenderWin32ImportResolver.GetOrCreateThunk(process,state,DefenderWin32Api.ComNotImplemented);
        for(int i=0;i<vtableEntries;i++)if(!UserAddressSpaceManager.WriteUserUInt64(process,vtable+(ulong)i*8UL,notImpl))return 0;
        WriteVtable(process,state,vtable,0,DefenderWin32Api.ComQueryInterface);WriteVtable(process,state,vtable,1,DefenderWin32Api.ComAddRef);WriteVtable(process,state,vtable,2,DefenderWin32Api.ComRelease);
        if(kind==DefenderDxObjectKind.Device)WriteVtable(process,state,vtable,9,DefenderWin32Api.D3D11CreateRenderTargetView);
        if(kind==DefenderDxObjectKind.Context){WriteVtable(process,state,vtable,13,DefenderWin32Api.D3D11Draw);WriteVtable(process,state,vtable,50,DefenderWin32Api.D3D11ClearRenderTargetView);}
        if(kind==DefenderDxObjectKind.SwapChain)WriteVtable(process,state,vtable,8,DefenderWin32Api.DxgiPresent);
        if(!UserAddressSpaceManager.WriteUserUInt64(process,obj,vtable))return 0;
        for(int i=0;i<MaximumObjects;i++)if(s_objects[i].UserPointer==0){s_objects[i].UserPointer=obj;s_objects[i].ProcessId=process->ProcessId;s_objects[i].ReferenceCount=1;s_objects[i].Kind=kind;s_objects[i].GraphicsContext=graphics;return obj;}return 0;
    }
    private static void WriteVtable(UserProcess* process,DefenderWin32ProcessState* state,ulong table,int index,DefenderWin32Api api){ulong thunk=DefenderWin32ImportResolver.GetOrCreateThunk(process,state,api);UserAddressSpaceManager.WriteUserUInt64(process,table+(ulong)index*8UL,thunk);}
    private static DefenderDxObject* Find(UserProcess* process,ulong pointer){if(process==null||!s_initialized)return null;for(int i=0;i<MaximumObjects;i++)if(s_objects[i].UserPointer==pointer&&s_objects[i].ProcessId==process->ProcessId)return &s_objects[i];return null;}
    private static bool Write32(UserProcess* p,ulong a,uint v){byte* b=stackalloc byte[4];DefenderPortablePeRuntime.Write32(b,v);return UserAddressSpaceManager.WriteUserBytes(p,a,b,4);}
    private static uint ClampColorBits(uint bits)
    {
        if ((bits & 0x80000000U) != 0) return 0;
        uint exponent = (bits >> 23) & 0xFFU;
        uint fraction = bits & 0x7FFFFFU;
        if (exponent == 0xFFU) return fraction == 0 ? 255U : 0U;
        if (exponent >= 127U) return 255U;
        if (exponent <= 118U) return 0U;
        ulong mantissa = 0x800000UL | fraction;
        int shift = 150 - (int)exponent;
        return (uint)((mantissa * 255UL) >> shift);
    }
}
