using System.Runtime.InteropServices;

internal enum DefenderPortableMachine : ushort
{
    I386 = 0x014c,
    Amd64 = 0x8664,
    ArmNt = 0x01C4,
    Arm64 = 0xAA64
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderPortablePeImage
{
    internal uint PeOffset;
    internal DefenderPortableMachine Machine;
    internal ushort SectionCount;
    internal ushort OptionalMagic;
    internal ushort OptionalBytes;
    internal uint EntryRva;
    internal ulong PreferredBase;
    internal uint SizeOfImage;
    internal uint SizeOfHeaders;
    internal uint SectionTable;
    internal uint ImportRva;
    internal uint ImportBytes;
    internal uint RelocationRva;
    internal uint RelocationBytes;
    internal uint TlsRva;
    internal uint TlsBytes;
    internal uint CliRva;
    internal uint CliBytes;
}

internal static unsafe class DefenderPortablePeRuntime
{
    internal const int MaximumImageBytes = 64 * 1024 * 1024;
    private const int MaximumHeaderProbeBytes = 256 * 1024;
    internal const uint X86ImportSentinel = 0xFFF00000U;
    internal const uint Arm32ImportSentinel = 0xFFE00000U;
    internal const ulong Arm64ImportSentinel = 0xFFFF000000000000UL;

    internal static bool Inspect(byte* file, int fileBytes, DefenderPortablePeImage* image)
    {
        return InspectCore(file, fileBytes, (uint)(fileBytes < 0 ? 0 : fileBytes), image, true);
    }

    internal static bool InspectFileHeader(byte* path, int pathLength,
        DefenderPortablePeImage* image, bool enforcePortableLimit)
    {
        if (path == null || pathLength <= 0 || pathLength > 191 || image == null) return false;
        uint fileBytes, firstCluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileBytes, out firstCluster, out attributes) ||
            (attributes & 0x10) != 0 || fileBytes < 0x100) return false;
        int probeBytes = fileBytes > MaximumHeaderProbeBytes
            ? MaximumHeaderProbeBytes : (int)fileBytes;
        byte* header = (byte*)Kernel.AllocateKernelMemory((nuint)probeBytes, 16);
        if (header == null) return false;
        int read;
        bool valid = StorageStack.ReadFile(path, pathLength, header, probeBytes, out read) &&
            read >= 0x100 && InspectCore(header, read, fileBytes, image, enforcePortableLimit);
        Kernel.FreeKernelMemory(header);
        return valid;
    }

    private static bool InspectCore(byte* file, int availableBytes, uint actualFileBytes,
        DefenderPortablePeImage* image, bool enforcePortableLimit)
    {
        if (file == null || image == null || availableBytes < 0x100 || actualFileBytes < 0x100 ||
            file[0] != (byte)'M' || file[1] != (byte)'Z') return false;
        uint pe = Read32(file + 0x3C);
        if (pe > (uint)(availableBytes - 24) || Read32(file + pe) != 0x00004550U) return false;
        ushort machine = Read16(file + pe + 4), sections = Read16(file + pe + 6),
            optionalBytes = Read16(file + pe + 20);
        if ((machine != (ushort)DefenderPortableMachine.I386 && machine != (ushort)DefenderPortableMachine.Amd64 &&
            machine != (ushort)DefenderPortableMachine.ArmNt && machine != (ushort)DefenderPortableMachine.Arm64) ||
            sections == 0 || sections > 96 || pe + 24U + optionalBytes > (uint)availableBytes) return false;
        byte* optional = file + pe + 24;
        ushort magic = Read16(optional);
        uint minimumOptionalBytes = magic == 0x10B ? 0xE0U : magic == 0x20B ? 0xF0U : 0U;
        if (minimumOptionalBytes == 0 || optionalBytes < minimumOptionalBytes ||
            ((machine == (ushort)DefenderPortableMachine.I386 || machine == (ushort)DefenderPortableMachine.ArmNt) && magic != 0x10B) ||
            ((machine == (ushort)DefenderPortableMachine.Amd64 || machine == (ushort)DefenderPortableMachine.Arm64) && magic != 0x20B)) return false;
        *image = default; image->PeOffset = pe; image->Machine = (DefenderPortableMachine)machine;
        image->SectionCount = sections; image->OptionalMagic = magic; image->OptionalBytes = optionalBytes;
        image->EntryRva = Read32(optional + 16);
        image->PreferredBase = magic == 0x10B ? Read32(optional + 28) : Read64(optional + 24);
        image->SizeOfImage = Read32(optional + 56); image->SizeOfHeaders = Read32(optional + 60);
        image->SectionTable = pe + 24U + optionalBytes;
        uint directory = magic == 0x10B ? 96U : 112U;
        uint reportedDirectories = Read32(optional + (magic == 0x10B ? 92 : 108));
        uint availableDirectories = optionalBytes > directory ? ((uint)optionalBytes - directory) / 8U : 0U;
        uint directories = reportedDirectories < availableDirectories ? reportedDirectories : availableDirectories;
        if (directories > 1) { image->ImportRva = Read32(optional + directory + 8); image->ImportBytes = Read32(optional + directory + 12); }
        if (directories > 5) { image->RelocationRva = Read32(optional + directory + 40); image->RelocationBytes = Read32(optional + directory + 44); }
        if (directories > 9) { image->TlsRva = Read32(optional + directory + 72); image->TlsBytes = Read32(optional + directory + 76); }
        if (directories > 14) { image->CliRva = Read32(optional + directory + 112); image->CliBytes = Read32(optional + directory + 116); }
        uint sectionBytes = (uint)sections * 40U;
        if (image->SizeOfImage == 0 || image->SizeOfHeaders == 0 ||
            image->SizeOfHeaders > actualFileBytes || image->EntryRva >= image->SizeOfImage ||
            image->SectionTable > (uint)availableBytes || sectionBytes > (uint)availableBytes - image->SectionTable ||
            (enforcePortableLimit && image->SizeOfImage > MaximumImageBytes)) return false;
        for (int index = 0; index < sections; index++)
        {
            byte* section = file + image->SectionTable + index * 40;
            uint rawBytes = Read32(section + 16), rawOffset = Read32(section + 20);
            if (rawBytes != 0 && (rawOffset >= actualFileBytes || rawBytes > actualFileBytes - rawOffset))
                return false;
        }
        return Range(image->ImportRva, image->ImportBytes, image->SizeOfImage) &&
            Range(image->RelocationRva, image->RelocationBytes, image->SizeOfImage) &&
            Range(image->TlsRva, image->TlsBytes, image->SizeOfImage) &&
            Range(image->CliRva, image->CliBytes, image->SizeOfImage);
    }

    internal static byte* Map(byte* file, int fileBytes, DefenderPortablePeImage* image)
    {
        byte* mapped = (byte*)Kernel.AllocateKernelMemory(image->SizeOfImage, 16);
        if (mapped == null) return null;
        Zero(mapped, image->SizeOfImage);
        uint headers = image->SizeOfHeaders < (uint)fileBytes ? image->SizeOfHeaders : (uint)fileBytes;
        Copy(mapped, file, headers);
        for (int index = 0; index < image->SectionCount; index++)
        {
            byte* section = file + image->SectionTable + index * 40;
            uint virtualSize = Read32(section + 8), virtualAddress = Read32(section + 12);
            uint rawSize = Read32(section + 16), rawOffset = Read32(section + 20);
            uint mappedBytes = virtualSize > rawSize ? virtualSize : rawSize;
            if (virtualAddress >= image->SizeOfImage || mappedBytes > image->SizeOfImage - virtualAddress ||
                (rawSize != 0 && (rawOffset >= (uint)fileBytes || rawSize > (uint)fileBytes - rawOffset)))
            { Kernel.FreeKernelMemory(mapped); return null; }
            if (rawSize != 0) Copy(mapped + virtualAddress, file + rawOffset, rawSize);
        }
        return mapped;
    }

    internal static bool ApplyRelocations(byte* mapped, DefenderPortablePeImage* image, ulong actualBase)
    {
        if (mapped == null || image == null) return false;
        if (actualBase == image->PreferredBase || image->RelocationBytes == 0) return actualBase == image->PreferredBase;
        long delta = unchecked((long)(actualBase - image->PreferredBase));
        uint consumed = 0;
        while (consumed < image->RelocationBytes)
        {
            if (consumed > image->RelocationBytes - 8) return false;
            byte* block = mapped + image->RelocationRva + consumed;
            uint page = Read32(block), blockBytes = Read32(block + 4);
            if (blockBytes < 8 || blockBytes > image->RelocationBytes - consumed || (blockBytes & 1) != 0) return false;
            uint count = (blockBytes - 8) / 2;
            for (uint index = 0; index < count; index++)
            {
                ushort entry = Read16(block + 8 + index * 2U); uint type = (uint)(entry >> 12);
                uint rva = page + (uint)(entry & 0x0FFF);
                if (type == 0) continue;
                if ((image->Machine == DefenderPortableMachine.I386 || image->Machine == DefenderPortableMachine.ArmNt) &&
                    type == 3 && rva <= image->SizeOfImage - 4)
                    Write32(mapped + rva, unchecked((uint)(Read32(mapped + rva) + delta)));
                else if (image->Machine == DefenderPortableMachine.ArmNt && type == 7 && rva <= image->SizeOfImage - 8)
                { if (!ApplyThumbMov32Relocation(mapped + rva, delta)) return false; }
                else if ((image->Machine == DefenderPortableMachine.Amd64 || image->Machine == DefenderPortableMachine.Arm64) &&
                    type == 10 && rva <= image->SizeOfImage - 8)
                    Write64(mapped + rva, unchecked((ulong)((long)Read64(mapped + rva) + delta)));
                else return false;
            }
            consumed += blockBytes;
        }
        return consumed == image->RelocationBytes;
    }

    // Import descriptors and thunk arrays are untrusted RVA-based tables.
    // Check each lookup and patch slot BEFORE dereferencing: the older loop
    // advanced either array beyond SizeOfImage when its terminator was absent.
    internal static bool ResolvePortableImports(byte* mapped, DefenderPortablePeImage* image)
    {
        if (mapped == null || image == null) return false;
        if (image->ImportBytes == 0) return true;
        if (!Range(image->ImportRva, image->ImportBytes, image->SizeOfImage) ||
            image->ImportBytes < 20 || image->ImportBytes % 20 != 0) return false;
        byte* dll = stackalloc byte[96]; byte* function = stackalloc byte[128];
        for (uint consumed = 0; consumed < image->ImportBytes; consumed += 20)
        {
            byte* descriptor = mapped + image->ImportRva + consumed;
            uint lookup = Read32(descriptor), nameRva = Read32(descriptor + 12);
            uint firstThunk = Read32(descriptor + 16);
            if (lookup == 0 && nameRva == 0 && firstThunk == 0) return true;
            if (nameRva == 0 || firstThunk == 0 ||
                !ReadAscii(mapped, image->SizeOfImage, nameRva, dll, 96, out int dllLength)) return false;
            if (lookup == 0) lookup = firstThunk;
            uint stride = image->OptionalMagic == 0x10B ? 4U : 8U;
            if (lookup >= image->SizeOfImage || firstThunk >= image->SizeOfImage) return false;
            uint availableLookup = (image->SizeOfImage - lookup) / stride;
            uint availableThunk = (image->SizeOfImage - firstThunk) / stride;
            uint capacity = availableLookup < availableThunk ? availableLookup : availableThunk;
            if (capacity > 4096) capacity = 4096;
            bool terminated = false;
            for (uint index = 0; index < capacity; index++)
            {
                uint offset = index * stride;
                ulong item = stride == 4 ? Read32(mapped + lookup + offset) :
                    Read64(mapped + lookup + offset);
                if (item == 0) { terminated = true; break; }
                bool ordinalImport = stride == 4 ? (item & 0x80000000UL) != 0 :
                    (item & 0x8000000000000000UL) != 0;
                DefenderWin32Api api;
                if (ordinalImport)
                {
                    ushort ordinal = (ushort)item;
                    if (!DefenderWin32ImportResolver.TryMapOrdinal(dll, dllLength, ordinal, out api)) return false;
                }
                else
                {
                    // Import-by-name uses a two-byte hint followed by ASCII.
                    if (item > (ulong)(image->SizeOfImage - 3) ||
                        !ReadAscii(mapped, image->SizeOfImage, (uint)item + 2U,
                            function, 128, out int functionLength) ||
                        !DefenderWin32ImportResolver.TryMapApi(dll, dllLength, function,
                            functionLength, out api)) return false;
                }
                if (stride == 4) Write32(mapped + firstThunk + offset,
                    image->Machine == DefenderPortableMachine.ArmNt ?
                    Arm32ImportSentinel | (uint)api : X86ImportSentinel | (uint)api);
                else Write64(mapped + firstThunk + offset, Arm64ImportSentinel | (uint)api);
            }
            if (!terminated) return false;
        }
        return false;
    }

    internal static int ReadTlsCallbacks(byte* mapped, DefenderPortablePeImage* image, ulong actualBase,
        ulong* callbacks, int capacity)
    {
        if (mapped == null || image == null || callbacks == null || capacity <= 0 || image->TlsBytes == 0) return 0;
        bool is32 = image->Machine == DefenderPortableMachine.I386 ||
            image->Machine == DefenderPortableMachine.ArmNt;
        uint callbackOffset = is32 ? 12U : 24U;
        uint fieldBytes = is32 ? 4U : 8U;
        if (image->TlsBytes < callbackOffset + fieldBytes ||
            image->TlsRva > image->SizeOfImage ||
            image->SizeOfImage - image->TlsRva < callbackOffset + fieldBytes) return -1;
        ulong callbackVa = is32 ? Read32(mapped + image->TlsRva + callbackOffset) :
            Read64(mapped + image->TlsRva + callbackOffset);
        if (callbackVa < actualBase || callbackVa >= actualBase + image->SizeOfImage) return -1;
        uint rva = (uint)(callbackVa - actualBase); int count = 0;
        uint stride = fieldBytes;
        while (count < capacity)
        {
            if (rva > image->SizeOfImage || (ulong)(uint)count * stride + stride >
                image->SizeOfImage - rva) return -1;
            ulong callback = is32 ? Read32(mapped + rva + (uint)count * 4U) :
                Read64(mapped + rva + (uint)count * 8U);
            if (callback == 0) return count;
            if (callback < actualBase || callback >= actualBase + image->SizeOfImage) return -1;
            callbacks[count++] = callback;
        }
        return -1;
    }

    private static bool ApplyThumbMov32Relocation(byte* instruction, long delta)
    {
        ushort low0 = Read16(instruction), low1 = Read16(instruction + 2);
        ushort high0 = Read16(instruction + 4), high1 = Read16(instruction + 6);
        if ((low0 & 0xFBF0) != 0xF240 || (high0 & 0xFBF0) != 0xF2C0) return false;
        uint low = ((uint)(low0 & 0x000F) << 12) | ((uint)(low0 & 0x0400) << 1) |
            ((uint)(low1 & 0x7000) >> 4) | (uint)(low1 & 0x00FF);
        uint high = ((uint)(high0 & 0x000F) << 12) | ((uint)(high0 & 0x0400) << 1) |
            ((uint)(high1 & 0x7000) >> 4) | (uint)(high1 & 0x00FF);
        uint value = unchecked((uint)(((high << 16) | low) + delta));
        WriteThumbImmediate(instruction, (ushort)value);
        WriteThumbImmediate(instruction + 4, (ushort)(value >> 16));
        return true;
    }

    private static void WriteThumbImmediate(byte* instruction, ushort value)
    {
        ushort first = Read16(instruction), second = Read16(instruction + 2);
        first = (ushort)((first & 0xFBE0) | ((value >> 12) & 0x000F) | ((value >> 1) & 0x0400));
        second = (ushort)((second & 0x8F00) | ((value << 4) & 0x7000) | (value & 0x00FF));
        Write16(instruction, first); Write16(instruction + 2, second);
    }

    internal static ushort Read16(byte* p) => (ushort)(p[0] | (p[1] << 8));
    internal static uint Read32(byte* p) => (uint)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
    internal static ulong Read64(byte* p) => Read32(p) | ((ulong)Read32(p + 4) << 32);
    internal static void Write16(byte* p, ushort v) { p[0] = (byte)v; p[1] = (byte)(v >> 8); }
    internal static void Write32(byte* p, uint v) { p[0]=(byte)v;p[1]=(byte)(v>>8);p[2]=(byte)(v>>16);p[3]=(byte)(v>>24); }
    internal static void Write64(byte* p, ulong v) { Write32(p,(uint)v);Write32(p+4,(uint)(v>>32)); }
    private static bool Range(uint rva,uint bytes,uint total)=>bytes==0||(rva!=0&&rva<total&&bytes<=total-rva);
    private static bool ReadAscii(byte* mapped,uint mappedBytes,uint rva,byte* destination,int capacity,out int length){length=0;if(rva>=mappedBytes)return false;for(int i=0;i<capacity-1&&rva+(uint)i<mappedBytes;i++){byte v=mapped[rva+(uint)i];destination[i]=v;if(v==0){length=i;return i>0;}}return false;}
    private static void Zero(byte* p,uint n){for(uint i=0;i<n;i++)p[i]=0;}
    private static void Copy(byte* d,byte* s,uint n){for(uint i=0;i<n;i++)d[i]=s[i];}
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderX86Cpu
{
    internal fixed uint R[8]; // eax,ecx,edx,ebx,esp,ebp,esi,edi
    internal uint Eip;
    internal uint Eflags;
    internal uint ImageBase;
    internal uint ImageBytes;
    internal byte* Image;
    internal uint StackBase;
    internal uint StackBytes;
    internal byte* Stack;
    internal uint ExitCode;
    internal byte Exited;
}

internal static unsafe class DefenderX86EmulationRuntime
{
    private const int MaximumInstructions = 20_000_000;
    private const uint StackBase = 0x70000000U;
    private const uint StackBytes = 1024 * 1024;
    private const uint FlagZero = 0x40;
    private const uint FlagSign = 0x80;

    internal static DefenderCompatibilityLaunchResult Launch(byte* path, int pathLength, byte* commandLine, int commandLineLength)
    {
        byte* file; int fileBytes; DefenderPortablePeImage image;
        if (!LoadFile(path,pathLength,out file,out fileBytes,out image) || image.Machine != DefenderPortableMachine.I386 || image.CliBytes != 0)
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        byte* mapped=DefenderPortablePeRuntime.Map(file,fileBytes,&image); Kernel.FreeKernelMemory(file);
        if(mapped==null)return DefenderCompatibilityLaunchResult.ResourceLimit;
        uint baseAddress=(uint)image.PreferredBase;
        if(!DefenderPortablePeRuntime.ApplyRelocations(mapped,&image,baseAddress)||!DefenderPortablePeRuntime.ResolvePortableImports(mapped,&image))
        {Kernel.FreeKernelMemory(mapped);return DefenderCompatibilityLaunchResult.ImportRejected;}
        byte* stack=(byte*)Kernel.AllocateKernelMemory(StackBytes,16); if(stack==null){Kernel.FreeKernelMemory(mapped);return DefenderCompatibilityLaunchResult.ResourceLimit;}
        for(uint i=0;i<StackBytes;i++)stack[i]=0;
        DefenderX86Cpu cpu=default; cpu.Image=mapped;cpu.ImageBase=baseAddress;cpu.ImageBytes=image.SizeOfImage;cpu.Stack=stack;cpu.StackBase=StackBase;cpu.StackBytes=StackBytes;
        cpu.R[4]=StackBase+StackBytes-64;
        ulong* callbacks=stackalloc ulong[32]; int count=DefenderPortablePeRuntime.ReadTlsCallbacks(mapped,&image,baseAddress,callbacks,32);
        bool ok=count>=0;
        for(int i=0;ok&&i<count;i++)ok=RunFunction(&cpu,(uint)callbacks[i],baseAddress,1,0);
        if(ok)ok=RunFunction(&cpu,baseAddress+image.EntryRva,0,0,0);
        uint exit=cpu.ExitCode;Kernel.FreeKernelMemory(stack);Kernel.FreeKernelMemory(mapped);
        return ok||cpu.Exited!=0?(exit==0?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.LaunchFailure):DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    internal static DefenderCompatibilityLaunchResult Validate(byte* path,int pathLength)
    { byte* f;int n;DefenderPortablePeImage i;if(!LoadFile(path,pathLength,out f,out n,out i))return DefenderCompatibilityLaunchResult.InvalidImage;Kernel.FreeKernelMemory(f);return i.Machine==DefenderPortableMachine.I386&&i.CliBytes==0?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.UnsupportedArchitecture; }

    private static bool RunFunction(DefenderX86Cpu* cpu,uint entry,uint a0,uint a1,uint a2)
    {
        uint originalSp=cpu->R[4]; if(!Push(cpu,0)||!Push(cpu,a2)||!Push(cpu,a1)||!Push(cpu,a0)){cpu->R[4]=originalSp;return false;} cpu->Eip=entry;
        for(int steps=0;steps<MaximumInstructions&&cpu->Exited==0;steps++)
        {
            if(cpu->Eip==0){cpu->R[4]=originalSp;return true;}
            if((cpu->Eip&0xFFF00000U)==DefenderPortablePeRuntime.X86ImportSentinel)
            { if(!Dispatch(cpu,(DefenderWin32Api)(cpu->Eip&0xFFFU)))return false;continue; }
            byte op;if(!Read8(cpu,cpu->Eip++,&op))return false;
            while(op==0x66||op==0x67||op==0xF2||op==0xF3){if(!Read8(cpu,cpu->Eip++,&op))return false;}
            if(op==0x90)continue;
            if(op>=0x50&&op<=0x57){if(!Push(cpu,cpu->R[op-0x50]))return false;continue;}
            if(op>=0x58&&op<=0x5F){uint v;if(!Pop(cpu,&v))return false;cpu->R[op-0x58]=v;continue;}
            if(op>=0xB8&&op<=0xBF){uint v;if(!Fetch32(cpu,&v))return false;cpu->R[op-0xB8]=v;continue;}
            if(op==0x68){uint v;if(!Fetch32(cpu,&v)||!Push(cpu,v))return false;continue;}
            if(op==0x6A){byte v;if(!Read8(cpu,cpu->Eip++,&v)||!Push(cpu,(uint)(int)(sbyte)v))return false;continue;}
            if(op==0xC3){uint target;if(!Pop(cpu,&target))return false;cpu->Eip=target;continue;}
            if(op==0xC2){ushort adjust;uint target;if(!Fetch16(cpu,&adjust)||!Pop(cpu,&target))return false;cpu->R[4]+=adjust;cpu->Eip=target;continue;}
            if(op==0xC9){cpu->R[4]=cpu->R[5];uint value;if(!Pop(cpu,&value))return false;cpu->R[5]=value;continue;}
            if(op==0xE8){uint rel;if(!Fetch32(cpu,&rel)||!Push(cpu,cpu->Eip))return false;cpu->Eip=unchecked(cpu->Eip+(uint)(int)rel);continue;}
            if(op==0xE9){uint rel;if(!Fetch32(cpu,&rel))return false;cpu->Eip=unchecked(cpu->Eip+(uint)(int)rel);continue;}
            if(op==0xEB){byte rel;if(!Read8(cpu,cpu->Eip++,&rel))return false;cpu->Eip=unchecked(cpu->Eip+(uint)(int)(sbyte)rel);continue;}
            if(op>=0x70&&op<=0x7F){byte rel;if(!Read8(cpu,cpu->Eip++,&rel))return false;if(Condition(cpu,op&0xF))cpu->Eip=unchecked(cpu->Eip+(uint)(int)(sbyte)rel);continue;}
            if(op==0x0F){byte op2;if(!Read8(cpu,cpu->Eip++,&op2))return false;if(op2>=0x80&&op2<=0x8F){uint rel;if(!Fetch32(cpu,&rel))return false;if(Condition(cpu,op2&0xF))cpu->Eip=unchecked(cpu->Eip+(uint)(int)rel);continue;}return false;}
            if(op==0xA1){uint address,value;if(!Fetch32(cpu,&address)||!Read32(cpu,address,&value))return false;cpu->R[0]=value;continue;}
            if(op==0xA3){uint address;if(!Fetch32(cpu,&address)||!Write32(cpu,address,cpu->R[0]))return false;continue;}
            if(op==0x31||op==0x33||op==0x89||op==0x8B||op==0x8D||op==0x39||op==0x3B||op==0x85||op==0xC7||op==0x81||op==0x83||op==0xFF)
            {if(!ExecuteModRm(cpu,op))return false;continue;}
            if(op==0x05||op==0x2D||op==0x3D){uint v;if(!Fetch32(cpu,&v))return false;if(op==0x05)cpu->R[0]+=v;else if(op==0x2D)cpu->R[0]-=v;else SetFlags(cpu,cpu->R[0]-v);continue;}
            if(op==0xCC)return false;
            return false;
        }
        return cpu->Exited!=0;
    }

    private static bool ExecuteModRm(DefenderX86Cpu* c,byte op)
    {
        byte modrm;if(!Read8(c,c->Eip++,&modrm))return false;int mod=modrm>>6,reg=(modrm>>3)&7,rm=modrm&7;uint address=0;bool memory=mod!=3;
        if(memory&&!DecodeAddress(c,mod,rm,&address))return false;
        uint right=c->R[reg],left=memory?0:c->R[rm];if(memory&&!Read32(c,address,&left))return false;
        if(op==0x89)return memory?Write32(c,address,right):(c->R[rm]=right)>=0;
        if(op==0x8B){c->R[reg]=left;return true;}
        if(op==0x8D){if(!memory)return false;c->R[reg]=address;return true;}
        if(op==0x31){uint v=left^right;if(memory){if(!Write32(c,address,v))return false;}else c->R[rm]=v;SetFlags(c,v);return true;}
        if(op==0x33){uint v=right^left;c->R[reg]=v;SetFlags(c,v);return true;}
        if(op==0x39){SetFlags(c,left-right);return true;}
        if(op==0x3B){SetFlags(c,right-left);return true;}
        if(op==0x85){SetFlags(c,left&right);return true;}
        if(op==0xC7){if(reg!=0)return false;uint imm;if(!Fetch32(c,&imm))return false;return memory?Write32(c,address,imm):(c->R[rm]=imm)>=0;}
        if(op==0x81||op==0x83){uint imm;if(op==0x81){if(!Fetch32(c,&imm))return false;}else{byte b;if(!Read8(c,c->Eip++,&b))return false;imm=(uint)(int)(sbyte)b;}uint v=left;
            if(reg==0)v=left+imm;else if(reg==4)v=left&imm;else if(reg==5)v=left-imm;else if(reg==6)v=left^imm;else if(reg==7){SetFlags(c,left-imm);return true;}else return false;
            if(memory){if(!Write32(c,address,v))return false;}else c->R[rm]=v;SetFlags(c,v);return true;}
        if(op==0xFF){if(reg==0||reg==1){uint v=reg==0?left+1:left-1;if(memory){if(!Write32(c,address,v))return false;}else c->R[rm]=v;SetFlags(c,v);return true;}
            if(reg==2){if(!Push(c,c->Eip))return false;c->Eip=left;return true;}if(reg==4){c->Eip=left;return true;}if(reg==6)return Push(c,left);return false;}
        return false;
    }

    private static bool DecodeAddress(DefenderX86Cpu* c,int mod,int rm,uint* address)
    {
        uint basis=0,index=0;int scale=1;
        if(rm==4){byte sib;if(!Read8(c,c->Eip++,&sib))return false;scale=1<<(sib>>6);int i=(sib>>3)&7,b=sib&7;if(i!=4)index=c->R[i];if(b==5&&mod==0){uint d;if(!Fetch32(c,&d))return false;basis=d;}else basis=c->R[b];}
        else if(rm==5&&mod==0){uint d;if(!Fetch32(c,&d))return false;basis=d;}else basis=c->R[rm];
        int displacement=0;if(mod==1){byte d;if(!Read8(c,c->Eip++,&d))return false;displacement=(sbyte)d;}else if(mod==2){uint d;if(!Fetch32(c,&d))return false;displacement=(int)d;}
        *address=unchecked(basis+index*(uint)scale+(uint)displacement);return true;
    }

    private static bool Dispatch(DefenderX86Cpu* c,DefenderWin32Api api)
    {
        uint returnAddress;if(!Read32(c,c->R[4],&returnAddress))return false;uint a1=0,a2=0,a3=0,a4=0;Read32(c,c->R[4]+4,&a1);Read32(c,c->R[4]+8,&a2);Read32(c,c->R[4]+12,&a3);Read32(c,c->R[4]+16,&a4);uint result=0,arguments=0;
        switch(api)
        {
            case DefenderWin32Api.ExitProcess: c->ExitCode=a1;c->Exited=1;return true;
            case DefenderWin32Api.GetStdHandle:result=a1==unchecked((uint)-10)?0U:a1==unchecked((uint)-11)?1U:2U;arguments=1;break;
            case DefenderWin32Api.WriteFile:{byte* buffer=stackalloc byte[512];uint remaining=a3,source=a2,written=0;while(remaining!=0){uint chunk=remaining>512?512:remaining;if(!ReadBytes(c,source,buffer,chunk))return false;Kernel.ConsoleWriteAscii(buffer,(int)chunk);source+=chunk;remaining-=chunk;written+=chunk;}if(a4!=0)Write32(c,a4,written);result=1;arguments=5;break;}
            case DefenderWin32Api.GetTickCount:result=(uint)Kernel.ClockTicks;break;
            case DefenderWin32Api.Sleep:Kernel.EnableInterrupts();Kernel.SleepKernelThread(a1==0?1UL:a1);Kernel.DisableInterrupts();arguments=1;break;
            case DefenderWin32Api.GetCurrentProcessId:result=1;break;
            case DefenderWin32Api.GetCurrentThreadId:result=1;break;
            case DefenderWin32Api.IsDebuggerPresent:result=0;break;
            case DefenderWin32Api.MessageBoxA:{byte* text=stackalloc byte[256];int n=ReadString(c,a2,text,256);if(n>0)Kernel.ConsoleWriteAscii(text,n);Kernel.ConsoleWriteLine("");result=1;arguments=4;break;}
            case DefenderWin32Api.MemSet:{for(uint i=0;i<a3;i++){byte b=(byte)a2;if(!WriteBytes(c,a1+i,&b,1))return false;}result=a1;arguments=0;break;}
            case DefenderWin32Api.StrLen:{byte* t=stackalloc byte[256];int n=ReadString(c,a1,t,256);result=n<0?0U:(uint)n;break;}
            default:return false;
        }
        c->R[0]=result;c->R[4]+=4+arguments*4;c->Eip=returnAddress;return true;
    }

    private static bool Condition(DefenderX86Cpu* c,int condition){bool z=(c->Eflags&FlagZero)!=0,s=(c->Eflags&FlagSign)!=0;return condition==4?z:condition==5?!z:condition==8?s:condition==9?!s:condition==0?false:condition==1?true:false;}
    private static void SetFlags(DefenderX86Cpu* c,uint v){c->Eflags&=~(FlagZero|FlagSign);if(v==0)c->Eflags|=FlagZero;if((v&0x80000000U)!=0)c->Eflags|=FlagSign;}
    private static bool Push(DefenderX86Cpu* c,uint v){c->R[4]-=4;return Write32(c,c->R[4],v);}private static bool Pop(DefenderX86Cpu* c,uint* v){if(!Read32(c,c->R[4],v))return false;c->R[4]+=4;return true;}
    private static bool Fetch16(DefenderX86Cpu* c,ushort* v){byte* b=stackalloc byte[2];if(!ReadBytes(c,c->Eip,b,2))return false;*v=DefenderPortablePeRuntime.Read16(b);c->Eip+=2;return true;}
    private static bool Fetch32(DefenderX86Cpu* c,uint* v){if(!Read32(c,c->Eip,v))return false;c->Eip+=4;return true;}
    private static bool Read8(DefenderX86Cpu* c,uint a,byte* v)=>ReadBytes(c,a,v,1);
    private static bool Read32(DefenderX86Cpu* c,uint a,uint* v){byte* b=stackalloc byte[4];if(!ReadBytes(c,a,b,4))return false;*v=DefenderPortablePeRuntime.Read32(b);return true;}
    private static bool Write32(DefenderX86Cpu* c,uint a,uint v){byte* b=stackalloc byte[4];DefenderPortablePeRuntime.Write32(b,v);return WriteBytes(c,a,b,4);}
    private static bool ReadBytes(DefenderX86Cpu* c,uint a,byte* d,uint n){byte* s=Translate(c,a,n);if(s==null)return false;for(uint i=0;i<n;i++)d[i]=s[i];return true;}
    private static bool WriteBytes(DefenderX86Cpu* c,uint a,byte* s,uint n){byte* d=Translate(c,a,n);if(d==null)return false;for(uint i=0;i<n;i++)d[i]=s[i];return true;}
    private static byte* Translate(DefenderX86Cpu* c,uint a,uint n){if(a>=c->ImageBase&&a-c->ImageBase<=c->ImageBytes&&n<=c->ImageBytes-(a-c->ImageBase))return c->Image+(a-c->ImageBase);if(a>=c->StackBase&&a-c->StackBase<=c->StackBytes&&n<=c->StackBytes-(a-c->StackBase))return c->Stack+(a-c->StackBase);return null;}
    private static int ReadString(DefenderX86Cpu* c,uint a,byte* d,int cap){for(int i=0;i<cap-1;i++){if(!Read8(c,a+(uint)i,&d[i]))return -1;if(d[i]==0){d[i]=0;return i;}}d[cap-1]=0;return cap-1;}
    private static bool LoadFile(byte* path,int pathLength,out byte* file,out int fileBytes,out DefenderPortablePeImage image){file=null;fileBytes=0;image=default;DefenderPortablePeImage inspectedImage=default;uint size,cluster;byte attrs;if(!StorageStack.GetFileInfo(path,pathLength,out size,out cluster,out attrs)||(attrs&0x10)!=0||size<256||size>DefenderPortablePeRuntime.MaximumImageBytes)return false;file=(byte*)Kernel.AllocateKernelMemory(size,16);if(file==null)return false;int read;if(!StorageStack.ReadFile(path,pathLength,file,(int)size,out read)||read!=(int)size||!DefenderPortablePeRuntime.Inspect(file,(int)size,&inspectedImage)){Kernel.FreeKernelMemory(file);file=null;return false;}image=inspectedImage;fileBytes=(int)size;return true;}
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderArm64Cpu
{
    internal fixed ulong X[31];
    internal ulong Pc;
    internal ulong Sp;
    internal uint Nzcv;
    internal ulong ImageBase;
    internal uint ImageBytes;
    internal byte* Image;
    internal ulong StackBase;
    internal uint StackBytes;
    internal byte* Stack;
    internal uint ExitCode;
    internal byte Exited;
}

internal static unsafe class DefenderArm64EmulationRuntime
{
    private const int MaximumInstructions=20_000_000;private const ulong StackBase=0x0000000070000000UL;private const uint StackBytes=1024*1024;
    internal static DefenderCompatibilityLaunchResult Validate(byte* path,int pathLength){byte* f;int n;DefenderPortablePeImage i;if(!LoadFile(path,pathLength,out f,out n,out i))return DefenderCompatibilityLaunchResult.InvalidImage;Kernel.FreeKernelMemory(f);return i.Machine==DefenderPortableMachine.Arm64&&i.CliBytes==0?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.UnsupportedArchitecture;}
    internal static DefenderCompatibilityLaunchResult Launch(byte* path,int pathLength,byte* commandLine,int commandLineLength)
    {
        byte* file;int fileBytes;DefenderPortablePeImage image;if(!LoadFile(path,pathLength,out file,out fileBytes,out image)||image.Machine!=DefenderPortableMachine.Arm64||image.CliBytes!=0)return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        byte* mapped=DefenderPortablePeRuntime.Map(file,fileBytes,&image);Kernel.FreeKernelMemory(file);if(mapped==null)return DefenderCompatibilityLaunchResult.ResourceLimit;
        ulong baseAddress=image.PreferredBase;if(!DefenderPortablePeRuntime.ApplyRelocations(mapped,&image,baseAddress)||!DefenderPortablePeRuntime.ResolvePortableImports(mapped,&image)){Kernel.FreeKernelMemory(mapped);return DefenderCompatibilityLaunchResult.ImportRejected;}
        byte* stack=(byte*)Kernel.AllocateKernelMemory(StackBytes,16);if(stack==null){Kernel.FreeKernelMemory(mapped);return DefenderCompatibilityLaunchResult.ResourceLimit;}for(uint i=0;i<StackBytes;i++)stack[i]=0;
        DefenderArm64Cpu cpu=default;cpu.Image=mapped;cpu.ImageBase=baseAddress;cpu.ImageBytes=image.SizeOfImage;cpu.Stack=stack;cpu.StackBase=StackBase;cpu.StackBytes=StackBytes;cpu.Sp=StackBase+StackBytes-64;
        ulong* callbacks=stackalloc ulong[32];int count=DefenderPortablePeRuntime.ReadTlsCallbacks(mapped,&image,baseAddress,callbacks,32);bool ok=count>=0;
        for(int i=0;ok&&i<count;i++)ok=RunFunction(&cpu,callbacks[i],baseAddress,1,0);if(ok)ok=RunFunction(&cpu,baseAddress+image.EntryRva,0,0,0);
        uint exit=cpu.ExitCode;Kernel.FreeKernelMemory(stack);Kernel.FreeKernelMemory(mapped);return ok||cpu.Exited!=0?(exit==0?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.LaunchFailure):DefenderCompatibilityLaunchResult.LaunchFailure;
    }
    private static bool RunFunction(DefenderArm64Cpu* c,ulong entry,ulong a0,ulong a1,ulong a2)
    {
        c->X[0]=a0;c->X[1]=a1;c->X[2]=a2;c->X[30]=0;c->Pc=entry;
        for(int steps=0;steps<MaximumInstructions&&c->Exited==0;steps++)
        {
            if(c->Pc==0)return true;if((c->Pc&0xFFFF000000000000UL)==DefenderPortablePeRuntime.Arm64ImportSentinel){if(!Dispatch(c,(DefenderWin32Api)(c->Pc&0xFFFF)))return false;continue;}
            uint ins;if(!Read32(c,c->Pc,&ins))return false;ulong pc=c->Pc;c->Pc+=4;
            if(ins==0xD503201F)continue; // nop
            if((ins&0xFFFFFC1FU)==0xD65F0000U){int rn=(int)((ins>>5)&31);c->Pc=rn==31?0:c->X[rn];continue;}
            if((ins&0xFFFFFC1FU)==0xD61F0000U){int rn=(int)((ins>>5)&31);c->Pc=c->X[rn];continue;}
            if((ins&0xFFFFFC1FU)==0xD63F0000U){int rn=(int)((ins>>5)&31);c->X[30]=c->Pc;c->Pc=c->X[rn];continue;}
            if((ins&0x7C000000U)==0x14000000U){long off=SignExtend(ins&0x03FFFFFFU,26)<<2;if((ins&0x80000000U)!=0)c->X[30]=c->Pc;c->Pc=unchecked((ulong)((long)pc+off));continue;}
            if((ins&0x9F000000U)==0x90000000U){int rd=(int)(ins&31);long imm=SignExtend(((ins>>29)&3)|((ins>>3)&0x1FFFFC),21)<<12;c->X[rd]=(pc&~0xFFFUL)+(ulong)imm;continue;}
            if((ins&0x9F000000U)==0x10000000U){int rd=(int)(ins&31);long imm=SignExtend(((ins>>29)&3)|((ins>>3)&0x1FFFFC),21);c->X[rd]=unchecked((ulong)((long)pc+imm));continue;}
            if((ins&0x7F800000U)==0x52800000U||(ins&0x7F800000U)==0x72800000U){bool wide=(ins&0x80000000U)!=0;bool keep=(ins&0x20000000U)!=0;int rd=(int)(ins&31),shift=(int)((ins>>21)&3)*16;ulong value=(ulong)((ins>>5)&0xFFFF)<<shift;if(keep)value=(c->X[rd]&~(0xFFFFUL<<shift))|value;c->X[rd]=wide?value:(uint)value;continue;}
            if((ins&0x1F000000U)==0x11000000U){bool sub=(ins&0x40000000U)!=0,set=(ins&0x20000000U)!=0,wide=(ins&0x80000000U)!=0;int rd=(int)(ins&31),rn=(int)((ins>>5)&31);ulong imm=(ins>>10)&0xFFF;if((ins&0x00400000U)!=0)imm<<=12;ulong left=rn==31?c->Sp:c->X[rn],v=sub?left-imm:left+imm;if(rd==31)c->Sp=v;else c->X[rd]=wide?v:(uint)v;if(set)SetFlags(c,v,wide);continue;}
            if((ins&0x3B000000U)==0x39000000U){bool load=(ins&0x00400000U)!=0;int size=(int)(ins>>30),rt=(int)(ins&31),rn=(int)((ins>>5)&31);ulong address=(rn==31?c->Sp:c->X[rn])+(((ins>>10)&0xFFFUL)<<(size));if(load){ulong v;if(!ReadSized(c,address,size,&v))return false;if(rt!=31)c->X[rt]=v;}else{if(!WriteSized(c,address,size,rt==31?0:c->X[rt]))return false;}continue;}
            if((ins&0x3E000000U)==0x28000000U){bool load=(ins&0x00400000U)!=0;bool pre=(ins&0x01800000U)==0x01800000U,post=(ins&0x01800000U)==0x00800000U;int rt=(int)(ins&31),rn=(int)((ins>>5)&31),rt2=(int)((ins>>10)&31);long off=SignExtend((ins>>15)&0x7F,7)*8;ulong basis=rn==31?c->Sp:c->X[rn],address=post?basis:unchecked((ulong)((long)basis+off));if(pre){if(rn==31)c->Sp=address;else c->X[rn]=address;}if(load){ulong a,b;if(!Read64(c,address,&a)||!Read64(c,address+8,&b))return false;if(rt!=31)c->X[rt]=a;if(rt2!=31)c->X[rt2]=b;}else if(!Write64(c,address,rt==31?0:c->X[rt])||!Write64(c,address+8,rt2==31?0:c->X[rt2]))return false;if(post){ulong updated=unchecked((ulong)((long)basis+off));if(rn==31)c->Sp=updated;else c->X[rn]=updated;}continue;}
            if((ins&0x7F000000U)==0x34000000U){bool nonzero=(ins&0x01000000U)!=0,wide=(ins&0x80000000U)!=0;int rt=(int)(ins&31);ulong v=rt==31?0:c->X[rt];if(!wide)v=(uint)v;if((v!=0)==nonzero){long off=SignExtend((ins>>5)&0x7FFFF,19)<<2;c->Pc=unchecked((ulong)((long)pc+off));}continue;}
            if((ins&0xFF000010U)==0x54000000U){long off=SignExtend((ins>>5)&0x7FFFF,19)<<2;if(Condition(c,(int)(ins&15)))c->Pc=unchecked((ulong)((long)pc+off));continue;}
            if((ins&0x7FE0FC00U)==0x2A0003E0U){int rd=(int)(ins&31),rm=(int)((ins>>16)&31);c->X[rd]=(ins&0x80000000U)!=0?c->X[rm]:(uint)c->X[rm];continue;}
            return false;
        }
        return c->Exited!=0;
    }
    private static bool Dispatch(DefenderArm64Cpu* c,DefenderWin32Api api){ulong result=0;switch(api){case DefenderWin32Api.ExitProcess:c->ExitCode=(uint)c->X[0];c->Exited=1;return true;case DefenderWin32Api.GetStdHandle:result=c->X[0]==unchecked((uint)-10)?0UL:c->X[0]==unchecked((uint)-11)?1UL:2UL;break;case DefenderWin32Api.WriteFile:{byte* b=stackalloc byte[512];ulong source=c->X[1];uint remaining=(uint)c->X[2],written=0;while(remaining!=0){uint chunk=remaining>512?512:remaining;if(!ReadBytes(c,source,b,chunk))return false;Kernel.ConsoleWriteAscii(b,(int)chunk);source+=chunk;remaining-=chunk;written+=chunk;}if(c->X[3]!=0)Write32(c,c->X[3],written);result=1;break;}case DefenderWin32Api.GetTickCount:result=(uint)Kernel.ClockTicks;break;case DefenderWin32Api.Sleep:Kernel.EnableInterrupts();Kernel.SleepKernelThread(c->X[0]==0?1UL:c->X[0]);Kernel.DisableInterrupts();break;case DefenderWin32Api.GetCurrentProcessId:case DefenderWin32Api.GetCurrentThreadId:result=1;break;case DefenderWin32Api.IsDebuggerPresent:result=0;break;default:return false;}c->X[0]=result;c->Pc=c->X[30];return true;}
    private static bool Condition(DefenderArm64Cpu* c, int cond)
    {
        bool negative = (c->Nzcv & 8) != 0;
        bool zero = (c->Nzcv & 4) != 0;
        bool carry = (c->Nzcv & 2) != 0;
        bool overflow = (c->Nzcv & 1) != 0;

        switch (cond & 15)
        {
            case 0: return zero;                          // EQ
            case 1: return !zero;                         // NE
            case 2: return carry;                         // CS/HS
            case 3: return !carry;                        // CC/LO
            case 4: return negative;                      // MI
            case 5: return !negative;                     // PL
            case 6: return overflow;                      // VS
            case 7: return !overflow;                     // VC
            case 8: return carry && !zero;                // HI
            case 9: return !carry || zero;                // LS
            case 10: return negative == overflow;         // GE
            case 11: return negative != overflow;         // LT
            case 12: return !zero && negative == overflow;// GT
            case 13: return zero || negative != overflow; // LE
            case 14: return true;                         // AL
            default: return false;                        // NV/reserved
        }
    }
    private static void SetFlags(DefenderArm64Cpu* c,ulong value,bool wide){c->Nzcv=0;if((wide?value:(uint)value)==0)c->Nzcv|=4;if(wide?(value&0x8000000000000000UL)!=0:((uint)value&0x80000000U)!=0)c->Nzcv|=8;}
    private static long SignExtend(uint v,int bits){int shift=64-bits;return ((long)v<<shift)>>shift;}
    private static bool ReadSized(DefenderArm64Cpu* c,ulong a,int size,ulong* v){if(size==0){byte b;if(!ReadBytes(c,a,&b,1))return false;*v=b;return true;}if(size==1){byte* b=stackalloc byte[2];if(!ReadBytes(c,a,b,2))return false;*v=DefenderPortablePeRuntime.Read16(b);return true;}if(size==2){uint x;if(!Read32(c,a,&x))return false;*v=x;return true;}return Read64(c,a,v);}
    private static bool WriteSized(DefenderArm64Cpu* c,ulong a,int size,ulong v){if(size==0){byte b=(byte)v;return WriteBytes(c,a,&b,1);}if(size==1){byte* b=stackalloc byte[2];DefenderPortablePeRuntime.Write16(b,(ushort)v);return WriteBytes(c,a,b,2);}if(size==2)return Write32(c,a,(uint)v);return Write64(c,a,v);}
    private static bool Read32(DefenderArm64Cpu* c,ulong a,uint* v){byte* b=stackalloc byte[4];if(!ReadBytes(c,a,b,4))return false;*v=DefenderPortablePeRuntime.Read32(b);return true;}private static bool Read64(DefenderArm64Cpu* c,ulong a,ulong* v){byte* b=stackalloc byte[8];if(!ReadBytes(c,a,b,8))return false;*v=DefenderPortablePeRuntime.Read64(b);return true;}private static bool Write32(DefenderArm64Cpu* c,ulong a,uint v){byte* b=stackalloc byte[4];DefenderPortablePeRuntime.Write32(b,v);return WriteBytes(c,a,b,4);}private static bool Write64(DefenderArm64Cpu* c,ulong a,ulong v){byte* b=stackalloc byte[8];DefenderPortablePeRuntime.Write64(b,v);return WriteBytes(c,a,b,8);}
    private static bool ReadBytes(DefenderArm64Cpu* c,ulong a,byte* d,uint n){byte* s=Translate(c,a,n);if(s==null)return false;for(uint i=0;i<n;i++)d[i]=s[i];return true;}private static bool WriteBytes(DefenderArm64Cpu* c,ulong a,byte* s,uint n){byte* d=Translate(c,a,n);if(d==null)return false;for(uint i=0;i<n;i++)d[i]=s[i];return true;}private static byte* Translate(DefenderArm64Cpu* c,ulong a,uint n){if(a>=c->ImageBase&&a-c->ImageBase<=c->ImageBytes&&n<=c->ImageBytes-(a-c->ImageBase))return c->Image+(a-c->ImageBase);if(a>=c->StackBase&&a-c->StackBase<=c->StackBytes&&n<=c->StackBytes-(a-c->StackBase))return c->Stack+(a-c->StackBase);return null;}
    private static bool LoadFile(byte* path,int pathLength,out byte* file,out int fileBytes,out DefenderPortablePeImage image){file=null;fileBytes=0;image=default;DefenderPortablePeImage inspectedImage=default;uint size,cluster;byte attrs;if(!StorageStack.GetFileInfo(path,pathLength,out size,out cluster,out attrs)||(attrs&0x10)!=0||size<256||size>DefenderPortablePeRuntime.MaximumImageBytes)return false;file=(byte*)Kernel.AllocateKernelMemory(size,16);if(file==null)return false;int read;if(!StorageStack.ReadFile(path,pathLength,file,(int)size,out read)||read!=(int)size||!DefenderPortablePeRuntime.Inspect(file,(int)size,&inspectedImage)){Kernel.FreeKernelMemory(file);file=null;return false;}image=inspectedImage;fileBytes=(int)size;return true;}
}

internal enum DefenderManagedValueKind : byte { Empty=0, Integer=1, UserString=2 }
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderManagedValue { internal DefenderManagedValueKind Kind; internal long Integer; internal byte* Pointer; internal int Length; }

internal static unsafe class DefenderManagedAssemblyRuntime
{
    private const int MaximumAssemblyBytes=64*1024*1024;private const int MaximumEvaluationStack=256;private const int MaximumCallDepth=32;private const int MaximumInstructions=2_000_000;
    internal static DefenderCompatibilityLaunchResult Validate(byte* path,int pathLength){byte* f;int n;DefenderPortablePeImage i;if(!Load(path,pathLength,out f,out n,out i))return DefenderCompatibilityLaunchResult.InvalidImage;Kernel.FreeKernelMemory(f);return i.CliBytes>=72?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.InvalidImage;}
    internal static DefenderCompatibilityLaunchResult Launch(byte* path,int pathLength,byte* commandLine,int commandLineLength)
    {
        byte* file;int fileBytes;DefenderPortablePeImage image;if(!Load(path,pathLength,out file,out fileBytes,out image)||image.CliBytes<72)return DefenderCompatibilityLaunchResult.InvalidImage;
        uint cliOffset;if(!RvaToOffset(file,fileBytes,&image,image.CliRva,72,&cliOffset)){Kernel.FreeKernelMemory(file);return DefenderCompatibilityLaunchResult.InvalidImage;}uint metadataRva=DefenderPortablePeRuntime.Read32(file+cliOffset+8),metadataBytes=DefenderPortablePeRuntime.Read32(file+cliOffset+12),entryToken=DefenderPortablePeRuntime.Read32(file+cliOffset+20);uint metadataOffset;if(entryToken==0||!RvaToOffset(file,fileBytes,&image,metadataRva,metadataBytes,&metadataOffset)){Kernel.FreeKernelMemory(file);return DefenderCompatibilityLaunchResult.InvalidImage;}
        DefenderManagedMetadata md=default;if(!OpenMetadata(file,fileBytes,metadataOffset,metadataBytes,&md)){Kernel.FreeKernelMemory(file);return DefenderCompatibilityLaunchResult.InvalidImage;}
        bool ok=ExecuteMethod(file,fileBytes,&image,&md,entryToken,0);Kernel.FreeKernelMemory(file);return ok?DefenderCompatibilityLaunchResult.Success:DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DefenderManagedMetadata{internal byte* Root;internal uint RootBytes;internal byte* Tables;internal uint TablesBytes;internal byte* Strings;internal uint StringsBytes;internal byte* UserStrings;internal uint UserStringsBytes;internal byte* Blob;internal uint BlobBytes;internal byte HeapSizes;internal fixed uint Rows[64];internal fixed uint Offsets[64];}

    private static bool OpenMetadata(byte* file,int fileBytes,uint offset,uint bytes,DefenderManagedMetadata* md)
    {
        if(offset>(uint)fileBytes||bytes>(uint)fileBytes-offset||bytes<32||DefenderPortablePeRuntime.Read32(file+offset)!=0x424A5342U)return false;*md=default;md->Root=file+offset;md->RootBytes=bytes;uint versionBytes=DefenderPortablePeRuntime.Read32(file+offset+12),cursor=16+((versionBytes+3)&~3U);if(cursor+4>bytes)return false;ushort streams=DefenderPortablePeRuntime.Read16(file+offset+cursor+2);cursor+=4;
        for(int i=0;i<streams;i++){if(cursor+8>bytes)return false;uint streamOffset=DefenderPortablePeRuntime.Read32(file+offset+cursor),streamBytes=DefenderPortablePeRuntime.Read32(file+offset+cursor+4);cursor+=8;byte* name=file+offset+cursor;int nameLength=0;while(cursor+(uint)nameLength<bytes&&name[nameLength]!=0&&nameLength<31)nameLength++;if(nameLength>=31)return false;cursor+=(uint)((nameLength+1+3)&~3);if(streamOffset>bytes||streamBytes>bytes-streamOffset)return false;if(Equals(name,nameLength,"#~")||Equals(name,nameLength,"#-")){md->Tables=file+offset+streamOffset;md->TablesBytes=streamBytes;}else if(Equals(name,nameLength,"#Strings")){md->Strings=file+offset+streamOffset;md->StringsBytes=streamBytes;}else if(Equals(name,nameLength,"#US")){md->UserStrings=file+offset+streamOffset;md->UserStringsBytes=streamBytes;}else if(Equals(name,nameLength,"#Blob")){md->Blob=file+offset+streamOffset;md->BlobBytes=streamBytes;}}
        if(md->Tables==null||md->Strings==null||md->UserStrings==null||md->Blob==null||md->TablesBytes<24)return false;md->HeapSizes=md->Tables[6];ulong valid=DefenderPortablePeRuntime.Read64(md->Tables+8);uint p=24;for(int table=0;table<64;table++){if((valid&(1UL<<table))==0)continue;if(p+4>md->TablesBytes)return false;md->Rows[table]=DefenderPortablePeRuntime.Read32(md->Tables+p);p+=4;}uint tableData=p;for(int table=0;table<64;table++){md->Offsets[table]=tableData;if(md->Rows[table]==0)continue;uint rowBytes=RowSize(md,table);if(rowBytes==0||md->Rows[table]>uint.MaxValue/rowBytes)return false;uint total=md->Rows[table]*rowBytes;if(tableData>md->TablesBytes||total>md->TablesBytes-tableData)return false;tableData+=total;}return true;
    }

    private static bool ExecuteMethod(byte* file,int fileBytes,DefenderPortablePeImage* image,DefenderManagedMetadata* md,uint token,int depth)
    {
        if(depth>MaximumCallDepth||(token>>24)!=0x06)return false;uint row=(token&0xFFFFFFU);if(row==0||row>md->Rows[6])return false;uint rowSize=RowSize(md,6),offset=md->Offsets[6]+(row-1)*rowSize;if(offset+rowSize>md->TablesBytes)return false;byte* record=md->Tables+offset;uint rva=DefenderPortablePeRuntime.Read32(record);uint bodyOffset;if(!RvaToOffset(file,fileBytes,image,rva,1,&bodyOffset))return false;byte first=file[bodyOffset];uint codeBytes,codeOffset;if((first&3)==2){codeBytes=(uint)(first>>2);codeOffset=bodyOffset+1;}else if((first&3)==3){if(bodyOffset+12>(uint)fileBytes)return false;ushort flags=DefenderPortablePeRuntime.Read16(file+bodyOffset);uint headerBytes=(uint)((flags>>12)*4);codeBytes=DefenderPortablePeRuntime.Read32(file+bodyOffset+4);codeOffset=bodyOffset+headerBytes;}else return false;if(codeOffset>(uint)fileBytes||codeBytes>(uint)fileBytes-codeOffset)return false;
        DefenderManagedValue* stack=stackalloc DefenderManagedValue[MaximumEvaluationStack];int sp=0;uint ip=0;int instructions=0;
        while(ip<codeBytes&&instructions++<MaximumInstructions){byte op=file[codeOffset+ip++];if(op==0x00)continue;if(op==0x2A)return true;if(op==0x14){if(sp>=MaximumEvaluationStack)return false;stack[sp++]=default;continue;}if(op>=0x16&&op<=0x1E){if(sp>=MaximumEvaluationStack)return false;stack[sp]=default;stack[sp].Kind=DefenderManagedValueKind.Integer;stack[sp++].Integer=op-0x16;continue;}if(op==0x15){if(sp>=MaximumEvaluationStack)return false;stack[sp]=default;stack[sp].Kind=DefenderManagedValueKind.Integer;stack[sp++].Integer=-1;continue;}if(op==0x1F){if(ip>=codeBytes||sp>=MaximumEvaluationStack)return false;stack[sp]=default;stack[sp].Kind=DefenderManagedValueKind.Integer;stack[sp++].Integer=(sbyte)file[codeOffset+ip++];continue;}if(op==0x20){if(ip>codeBytes-4||sp>=MaximumEvaluationStack)return false;stack[sp]=default;stack[sp].Kind=DefenderManagedValueKind.Integer;stack[sp++].Integer=(int)DefenderPortablePeRuntime.Read32(file+codeOffset+ip);ip+=4;continue;}if(op==0x72){if(ip>codeBytes-4||sp>=MaximumEvaluationStack)return false;uint us=DefenderPortablePeRuntime.Read32(file+codeOffset+ip);ip+=4;DefenderManagedValue value=default;if(!ReadUserString(md,us,&value))return false;stack[sp++]=value;continue;}if(op==0x25){if(sp<=0||sp>=MaximumEvaluationStack)return false;stack[sp]=stack[sp-1];sp++;continue;}if(op==0x26){if(sp<=0)return false;sp--;continue;}if(op==0x58||op==0x59||op==0x5A||op==0x5B){if(sp<2)return false;long b=stack[--sp].Integer,a=stack[sp-1].Integer;stack[sp-1].Kind=DefenderManagedValueKind.Integer;stack[sp-1].Integer=op==0x58?a+b:op==0x59?a-b:op==0x5A?a*b:b==0?0:a/b;continue;}if(op==0x28||op==0x6F){if(ip>codeBytes-4)return false;uint call=DefenderPortablePeRuntime.Read32(file+codeOffset+ip);ip+=4;if(!DispatchManagedCall(file,fileBytes,image,md,call,stack,&sp,depth+1))return false;continue;}if(op==0x2B){if(ip>=codeBytes)return false;ip=unchecked((uint)((int)ip+(sbyte)file[codeOffset+ip]));continue;}if(op==0x38){if(ip>codeBytes-4)return false;int rel=(int)DefenderPortablePeRuntime.Read32(file+codeOffset+ip);ip=unchecked((uint)((int)ip+4+rel));continue;}if(op==0x2C||op==0x2D){if(ip>=codeBytes||sp<=0)return false;long value=stack[--sp].Integer;sbyte rel=(sbyte)file[codeOffset+ip++];if((op==0x2C&&value==0)||(op==0x2D&&value!=0))ip=unchecked((uint)((int)ip+rel));continue;}return false;}return false;
    }

    private static bool DispatchManagedCall(byte* file,int fileBytes,DefenderPortablePeImage* image,DefenderManagedMetadata* md,uint token,DefenderManagedValue* stack,int* sp,int depth)
    {
        uint table=token>>24;if(table==0x06)return ExecuteMethod(file,fileBytes,image,md,token,depth);if(table!=0x0A)return false;uint row=token&0xFFFFFFU;if(row==0||row>md->Rows[10])return false;uint size=RowSize(md,10),offset=md->Offsets[10]+(row-1)*size;if(offset+size>md->TablesBytes)return false;byte* record=md->Tables+offset;uint classBytes=CodedIndexSize(md,3,0x0C000046UL),stringBytes=(md->HeapSizes&1)!=0?4U:2U;uint nameIndex=ReadIndex(record+classBytes,stringBytes);byte* name;int nameLength;if(!ReadString(md,nameIndex,out name,out nameLength))return false;
        if(Equals(name,nameLength,"WriteLine")){if(*sp<=0)return false;DefenderManagedValue value=stack[--(*sp)];if(value.Kind==DefenderManagedValueKind.UserString){PrintUtf16(value.Pointer,value.Length);Kernel.ConsoleWriteLine("");}else{Kernel.ConsoleWriteSigned(value.Integer);Kernel.ConsoleWriteLine("");}return true;}
        if(Equals(name,nameLength,"Write")){if(*sp<=0)return false;DefenderManagedValue value=stack[--(*sp)];if(value.Kind==DefenderManagedValueKind.UserString)PrintUtf16(value.Pointer,value.Length);else Kernel.ConsoleWriteSigned(value.Integer);return true;}
        if(Equals(name,nameLength,"Exit")){if(*sp<=0)return false;long code=stack[--(*sp)].Integer;return code==0;}
        if(Equals(name,nameLength,".ctor"))return true;
        return false;
    }

    private static bool ReadUserString(DefenderManagedMetadata* md,uint token,DefenderManagedValue* value){if((token>>24)!=0x70)return false;uint offset=token&0xFFFFFFU;if(offset>=md->UserStringsBytes)return false;uint bytes,header;if(!Compressed(md->UserStrings+offset,md->UserStringsBytes-offset,&bytes,&header)||bytes==0||header+bytes>md->UserStringsBytes-offset)return false;value->Kind=DefenderManagedValueKind.UserString;value->Pointer=md->UserStrings+offset+header;value->Length=(int)(bytes-1)/2;return true;}
    private static bool ReadString(DefenderManagedMetadata* md,uint index,out byte* value,out int length){value=null;length=0;if(index>=md->StringsBytes)return false;value=md->Strings+index;while(index+(uint)length<md->StringsBytes&&value[length]!=0&&length<512)length++;return index+(uint)length<md->StringsBytes;}
    private static void PrintUtf16(byte* value,int chars){byte* text=stackalloc byte[256];int position=0;for(int i=0;i<chars;i++){ushort ch=DefenderPortablePeRuntime.Read16(value+i*2);text[position++]=ch>=0x20&&ch<0x7F?(byte)ch:(byte)'?';if(position==256){Kernel.ConsoleWriteAscii(text,position);position=0;}}if(position>0)Kernel.ConsoleWriteAscii(text,position);}
    private static uint RowSize(DefenderManagedMetadata* md,int t){uint s=(md->HeapSizes&1)!=0?4U:2U,b=(md->HeapSizes&4)!=0?4U:2U,g=(md->HeapSizes&2)!=0?4U:2U;switch(t){case 0:return 2+s+g+g+g;case 1:return CodedIndexSize(md,2,0x0804000003UL)+s+s;case 2:return 4+s+s+CodedIndexSize(md,2,0x08000006UL)+TableIndex(md,4)+TableIndex(md,6);case 4:return 2+s+b;case 6:return 8+s+b+TableIndex(md,8);case 8:return 4+s;case 9:return TableIndex(md,2)+CodedIndexSize(md,2,0x08000006UL);case 10:return CodedIndexSize(md,3,0x0C000046UL)+s+b;case 11:return 2+CodedIndexSize(md,2,0x00800110UL)+b;case 12:return CodedIndexSize(md,5,0x15C90C924757UL)+CodedIndexSize(md,3,0x00000440UL)+b;case 13:return CodedIndexSize(md,1,0x00000110UL)+b;case 14:return 2+CodedIndexSize(md,2,0x100000044UL)+b;case 15:return 6+TableIndex(md,2);case 16:return 4+TableIndex(md,4);case 17:return b;case 18:return TableIndex(md,2)+TableIndex(md,20);case 20:return 2+s+CodedIndexSize(md,2,0x100000044UL);case 21:return TableIndex(md,2)+TableIndex(md,23);case 23:return 2+s+b;case 24:return 2+TableIndex(md,6)+CodedIndexSize(md,1,0x00900000UL);case 25:return TableIndex(md,2)+CodedIndexSize(md,1,0x00000440UL)+CodedIndexSize(md,1,0x00000440UL);case 26:return s;case 27:return b;case 28:return 2+CodedIndexSize(md,1,0x00000050UL)+s+TableIndex(md,26);case 29:return 4+TableIndex(md,4);case 32:return 16+b+s+s;case 35:return 12+8+4+b+s+s+b;case 38:return 4+s+b;case 39:return 8+4+s+s+CodedIndexSize(md,2,0x0C800000000UL);case 40:return 8+s+CodedIndexSize(md,2,0x0C800000000UL);case 41:return TableIndex(md,2)+TableIndex(md,2);case 42:return 4+CodedIndexSize(md,1,0x00000044UL)+s;case 43:return CodedIndexSize(md,1,0x00000440UL)+b;case 44:return TableIndex(md,42)+CodedIndexSize(md,2,0x08000006UL);default:return 0;}}
    private static uint TableIndex(DefenderManagedMetadata* md,int table)=>md->Rows[table]<65536?2U:4U;
    private static uint CodedIndexSize(DefenderManagedMetadata* md,int bits,ulong tableMask){uint max=0;for(int table=0;table<64;table++)if((tableMask&(1UL<<table))!=0&&md->Rows[table]>max)max=md->Rows[table];return max<(1U<<(16-bits))?2U:4U;}
    private static uint ReadIndex(byte* p,uint bytes)=>bytes==2?DefenderPortablePeRuntime.Read16(p):DefenderPortablePeRuntime.Read32(p);
    private static bool Compressed(byte* p,uint available,uint* value,uint* bytes){*value=*bytes=0;if(available==0)return false;byte a=p[0];if((a&0x80)==0){*value=a;*bytes=1;return true;}if((a&0xC0)==0x80&&available>=2){*value=(uint)(((a&0x3F)<<8)|p[1]);*bytes=2;return true;}if((a&0xE0)==0xC0&&available>=4){*value=(uint)(((a&0x1F)<<24)|(p[1]<<16)|(p[2]<<8)|p[3]);*bytes=4;return true;}return false;}
    private static bool RvaToOffset(byte* file,int fileBytes,DefenderPortablePeImage* image,uint rva,uint bytes,uint* offset){if(rva<image->SizeOfHeaders&&rva<=(uint)fileBytes&&bytes<=(uint)fileBytes-rva){*offset=rva;return true;}for(int i=0;i<image->SectionCount;i++){byte* s=file+image->SectionTable+i*40;uint va=DefenderPortablePeRuntime.Read32(s+12),raw=DefenderPortablePeRuntime.Read32(s+20),rawBytes=DefenderPortablePeRuntime.Read32(s+16),virtualBytes=DefenderPortablePeRuntime.Read32(s+8);uint span=rawBytes>virtualBytes?rawBytes:virtualBytes;if(rva>=va&&rva-va<=span&&bytes<=span-(rva-va)&&raw+(rva-va)<=(uint)fileBytes&&bytes<=(uint)fileBytes-(raw+(rva-va))){*offset=raw+(rva-va);return true;}}return false;}
    private static bool Equals(byte* v,int n,string expected){fixed(char* c=expected){int m=*(int*)((byte*)c-sizeof(int));if(n!=m)return false;for(int i=0;i<n;i++)if(v[i]!=(byte)c[i])return false;}return true;}
    private static bool Load(byte* path,int pathLength,out byte* file,out int fileBytes,out DefenderPortablePeImage image){file=null;fileBytes=0;image=default;DefenderPortablePeImage inspectedImage=default;uint size,cluster;byte attrs;if(!StorageStack.GetFileInfo(path,pathLength,out size,out cluster,out attrs)||(attrs&0x10)!=0||size<256||size>MaximumAssemblyBytes)return false;file=(byte*)Kernel.AllocateKernelMemory(size,16);if(file==null)return false;int read;if(!StorageStack.ReadFile(path,pathLength,file,(int)size,out read)||read!=(int)size||!DefenderPortablePeRuntime.Inspect(file,(int)size,&inspectedImage)){Kernel.FreeKernelMemory(file);file=null;return false;}image=inspectedImage;fileBytes=(int)size;return true;}
}

internal static unsafe class DefenderWindowsExecutableRuntime
{
    internal static DefenderCompatibilityLaunchResult Validate(byte* path,int pathLength)
    {
        DefenderPortablePeImage image=default;if(!DefenderPortablePeRuntime.InspectFileHeader(path,pathLength,&image,false))return DefenderCompatibilityLaunchResult.InvalidImage;if(image.SizeOfImage>DefenderPortablePeRuntime.MaximumImageBytes)return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        if(image.CliBytes!=0)
        {
            DefenderManagedRuntimeRequirements requirements = DefenderManagedWindowsHost.Inspect(path, pathLength);
            DefenderCompatibilityLaunchResult provider = DefenderWindowsRuntimeBroker.ValidateManaged(path, pathLength, out bool handled);
            if (handled) return provider;
            return DefenderManagedWindowsHost.IsFallbackEligible(requirements) ?
                DefenderManagedAssemblyRuntime.Validate(path,pathLength) : DefenderCompatibilityLaunchResult.ProviderUnavailable;
        }
        if(image.Machine==DefenderPortableMachine.Amd64)return DefenderWin32Loader.Validate(path,pathLength);
        DefenderCompatibilityLaunchResult translated = DefenderWindowsRuntimeBroker.ValidateCpu(image.Machine, path, pathLength, out bool translatedHandled);
        if(translatedHandled)return translated;
        if(image.Machine==DefenderPortableMachine.I386)return DefenderX86EmulationRuntime.Validate(path,pathLength);
        if(image.Machine==DefenderPortableMachine.ArmNt)return DefenderArm32ThumbRuntime.Validate(path,pathLength);
        if(image.Machine==DefenderPortableMachine.Arm64)return DefenderArm64EmulationRuntime.Validate(path,pathLength);
        return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
    }
    internal static DefenderCompatibilityLaunchResult Launch(byte* path,int pathLength,byte* commandLine,int commandLineLength,uint ownerProcessId)
    {
        DefenderPortablePeImage image=default;if(!DefenderPortablePeRuntime.InspectFileHeader(path,pathLength,&image,false))return DefenderCompatibilityLaunchResult.InvalidImage;if(image.SizeOfImage>DefenderPortablePeRuntime.MaximumImageBytes)return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        if(image.CliBytes!=0)
        {
            DefenderManagedRuntimeRequirements requirements = DefenderManagedWindowsHost.Inspect(path, pathLength);
            DefenderCompatibilityLaunchResult provider = DefenderWindowsRuntimeBroker.LaunchManaged(path, pathLength,
                commandLine, commandLineLength, ownerProcessId, out bool handled);
            if (handled) return provider;
            return DefenderManagedWindowsHost.IsFallbackEligible(requirements) ?
                DefenderManagedAssemblyRuntime.Launch(path,pathLength,commandLine,commandLineLength) :
                DefenderCompatibilityLaunchResult.ProviderUnavailable;
        }
        if(image.Machine==DefenderPortableMachine.Amd64)return DefenderWin32Loader.Launch(path,pathLength,commandLine,commandLineLength,ownerProcessId);
        DefenderCompatibilityLaunchResult translated = DefenderWindowsRuntimeBroker.LaunchCpu(image.Machine, path, pathLength,
            commandLine, commandLineLength, ownerProcessId, out bool translatedHandled);
        if(translatedHandled)return translated;
        if(image.Machine==DefenderPortableMachine.I386)return DefenderX86EmulationRuntime.Launch(path,pathLength,commandLine,commandLineLength);
        if(image.Machine==DefenderPortableMachine.ArmNt)return DefenderArm32ThumbRuntime.Launch(path,pathLength,commandLine,commandLineLength);
        if(image.Machine==DefenderPortableMachine.Arm64)return DefenderArm64EmulationRuntime.Launch(path,pathLength,commandLine,commandLineLength);
        return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
    }
}
