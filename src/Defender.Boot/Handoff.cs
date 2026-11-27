using System;

internal static unsafe partial class Program
{
    private const nuint FinalMemoryMapDescriptorReserve = 32;
    private const nuint RuntimeThunkPageCount = 1;

    private static ulong PrepareRuntimeThunks(
        EfiBootServices* services,
        BootInfo* bootInfo)
    {
        ulong page = 0;
        ulong status = services->AllocatePages(
            AllocateAnyPages,
            EfiLoaderCode,
            RuntimeThunkPageCount,
            &page);

        if (IsError(status) || page == 0)
        {
            return IsError(status) ? status : 0x8000000000000009UL;
        }

        byte* code = (byte*)page;
        ZeroMemory(code, (nuint)PageSize);

        // Handoff thunk, Microsoft x64 ABI:
        // RCX = kernel entry, RDX = BootInfo*, R8 = kernel stack top.
        // cli; mov rax,rcx; mov rsp,r8; and rsp,-16; sub rsp,32;
        // mov rcx,rdx; call rax; ud2; cli/hlt loop.
        code[0x00] = 0xFA;
        code[0x01] = 0x48; code[0x02] = 0x89; code[0x03] = 0xC8;
        code[0x04] = 0x4C; code[0x05] = 0x89; code[0x06] = 0xC4;
        code[0x07] = 0x48; code[0x08] = 0x83; code[0x09] = 0xE4; code[0x0A] = 0xF0;
        code[0x0B] = 0x48; code[0x0C] = 0x83; code[0x0D] = 0xEC; code[0x0E] = 0x20;
        code[0x0F] = 0x48; code[0x10] = 0x89; code[0x11] = 0xD1;
        code[0x12] = 0xFF; code[0x13] = 0xD0;
        code[0x14] = 0x0F; code[0x15] = 0x0B;
        code[0x16] = 0xFA; code[0x17] = 0xF4; code[0x18] = 0xEB; code[0x19] = 0xFD;

        // out8(ushort port, byte value): preserve value before DX is loaded
        // with the port. Microsoft x64 passes port in RCX and value in RDX.
        code[0x40] = 0x88; code[0x41] = 0xD0; // mov al,dl
        code[0x42] = 0x66; code[0x43] = 0x89; code[0x44] = 0xCA; // mov dx,cx
        code[0x45] = 0xEE; code[0x46] = 0xC3;

        // in8(ushort port): mov dx,cx; in al,dx; movzx eax,al; ret
        code[0x50] = 0x66; code[0x51] = 0x89; code[0x52] = 0xCA;
        code[0x53] = 0xEC;
        code[0x54] = 0x0F; code[0x55] = 0xB6; code[0x56] = 0xC0;
        code[0x57] = 0xC3;

        // out32(ushort port, uint value): preserve value before DX is loaded
        // with the port. Microsoft x64 passes port in RCX and value in RDX.
        code[0x130] = 0x89; code[0x131] = 0xD0; // mov eax,edx
        code[0x132] = 0x66; code[0x133] = 0x89; code[0x134] = 0xCA; // mov dx,cx
        code[0x135] = 0xEF; code[0x136] = 0xC3;

        // in32(ushort port): mov dx,cx; in eax,dx; ret
        code[0x140] = 0x66; code[0x141] = 0x89; code[0x142] = 0xCA;
        code[0x143] = 0xED; code[0x144] = 0xC3;

        // halt(): cli; hlt; jmp hlt
        code[0x60] = 0xFA; code[0x61] = 0xF4;
        code[0x62] = 0xEB; code[0x63] = 0xFD;

        // readCr3(): mov rax,cr3; ret
        code[0x70] = 0x0F; code[0x71] = 0x20; code[0x72] = 0xD8;
        code[0x73] = 0xC3;

        // writeCr3(ulong value): mov cr3,rcx; ret
        code[0x80] = 0x0F; code[0x81] = 0x22; code[0x82] = 0xD9;
        code[0x83] = 0xC3;

        // invalidatePage(ulong address): invlpg [rcx]; ret
        code[0x90] = 0x0F; code[0x91] = 0x01; code[0x92] = 0x39;
        code[0x93] = 0xC3;

        // disableInterrupts(): cli; ret
        code[0xA0] = 0xFA; code[0xA1] = 0xC3;

        // enableInterrupts(): sti; ret
        code[0xB0] = 0xFB; code[0xB1] = 0xC3;

        // readCr2(): mov rax,cr2; ret
        code[0xC0] = 0x0F; code[0xC1] = 0x20; code[0xC2] = 0xD0;
        code[0xC3] = 0xC3;

        // loadGdtAndSegments(GDTR*): install GDT, reload data segments,
        // reload CS with a far return, then return to the managed caller.
        code[0xD0] = 0x0F; code[0xD1] = 0x01; code[0xD2] = 0x11;
        code[0xD3] = 0x66; code[0xD4] = 0xB8; code[0xD5] = 0x10; code[0xD6] = 0x00;
        code[0xD7] = 0x8E; code[0xD8] = 0xD8;
        code[0xD9] = 0x8E; code[0xDA] = 0xC0;
        code[0xDB] = 0x8E; code[0xDC] = 0xD0;
        code[0xDD] = 0x6A; code[0xDE] = 0x08;
        code[0xDF] = 0x48; code[0xE0] = 0x8D; code[0xE1] = 0x05;
        code[0xE2] = 0x03; code[0xE3] = 0x00; code[0xE4] = 0x00; code[0xE5] = 0x00;
        code[0xE6] = 0x50;
        code[0xE7] = 0x48; code[0xE8] = 0xCB;
        code[0xE9] = 0xC3;

        // loadIdt(IDTR*): lidt [rcx]; ret
        code[0xF0] = 0x0F; code[0xF1] = 0x01; code[0xF2] = 0x19;
        code[0xF3] = 0xC3;

        // loadTaskRegister(ushort selector): ltr cx; ret
        code[0x100] = 0x0F; code[0x101] = 0x00; code[0x102] = 0xD9;
        code[0x103] = 0xC3;

        // readRflags(): pushfq; pop rax; ret
        code[0x110] = 0x9C; code[0x111] = 0x58; code[0x112] = 0xC3;

        // waitForInterrupt(): hlt; ret. Interrupts must already be enabled.
        code[0x120] = 0xF4; code[0x121] = 0xC3;

        // writeMsr(uint index, ulong value): ECX=index, EDX:RAX=value, wrmsr, ret.
        code[0x150] = 0x48; code[0x151] = 0x89; code[0x152] = 0xD0;
        code[0x153] = 0x48; code[0x154] = 0xC1; code[0x155] = 0xEA; code[0x156] = 0x20;
        code[0x157] = 0x0F; code[0x158] = 0x30; code[0x159] = 0xC3;

        // out16(ushort port, ushort value): preserve value before DX is loaded.
        code[0x160] = 0x66; code[0x161] = 0x89; code[0x162] = 0xD0; // mov ax,dx
        code[0x163] = 0x66; code[0x164] = 0x89; code[0x165] = 0xCA; // mov dx,cx
        code[0x166] = 0x66; code[0x167] = 0xEF; code[0x168] = 0xC3; // out dx,ax; ret

        // readMsr(uint index): rdmsr; combine EDX:EAX into RAX; ret.
        code[0x170] = 0x0F; code[0x171] = 0x32;
        code[0x172] = 0x48; code[0x173] = 0xC1; code[0x174] = 0xE2; code[0x175] = 0x20;
        code[0x176] = 0x48; code[0x177] = 0x09; code[0x178] = 0xD0; code[0x179] = 0xC3;

        // atomicExchange(int* target, int value): mov eax,edx; xchg [rcx],eax; ret
        code[0x1B0] = 0x89; code[0x1B1] = 0xD0;
        code[0x1B2] = 0x87; code[0x1B3] = 0x01; code[0x1B4] = 0xC3;

        // cpuPause(): pause; ret
        code[0x1C0] = 0xF3; code[0x1C1] = 0x90; code[0x1C2] = 0xC3;

        // saveFxState(void* area): fxsave64 [rcx]; ret
        code[0x1D0] = 0x48; code[0x1D1] = 0x0F; code[0x1D2] = 0xAE;
        code[0x1D3] = 0x01; code[0x1D4] = 0xC3;

        // restoreFxState(void* area): fxrstor64 [rcx]; ret
        code[0x1E0] = 0x48; code[0x1E1] = 0x0F; code[0x1E2] = 0xAE;
        code[0x1E3] = 0x09; code[0x1E4] = 0xC3;

        // interruptibleWait(): STI; HLT; RET. STI defers external interrupt
        // recognition until after the immediately following HLT, eliminating the
        // enable-then-sleep lost-wakeup window in blocking syscall paths.
        code[0x1F0] = 0xFB; code[0x1F1] = 0xF4; code[0x1F2] = 0xC3;

        // in16(ushort port): mov dx,cx; in ax,dx; movzx eax,ax; ret
        code[0x180] = 0x66; code[0x181] = 0x89; code[0x182] = 0xCA;
        code[0x183] = 0x66; code[0x184] = 0xED;
        code[0x185] = 0x0F; code[0x186] = 0xB7; code[0x187] = 0xC0;
        code[0x188] = 0xC3;

        // enterUserMode(entry, userStack): build an IRETQ frame for CS=0x23, SS=0x1B.
        // RCX=entry, RDX=user stack. This call does not return normally.
        code[0x190] = 0xFA;
        code[0x191] = 0x66; code[0x192] = 0xB8; code[0x193] = 0x1B; code[0x194] = 0x00;
        code[0x195] = 0x8E; code[0x196] = 0xD8; code[0x197] = 0x8E; code[0x198] = 0xC0;
        code[0x199] = 0x6A; code[0x19A] = 0x1B;
        code[0x19B] = 0x52;
        code[0x19C] = 0x9C;
        code[0x19D] = 0x58;
        code[0x19E] = 0x48; code[0x19F] = 0x0D; code[0x1A0] = 0x00; code[0x1A1] = 0x02; code[0x1A2] = 0x00; code[0x1A3] = 0x00;
        code[0x1A4] = 0x50;
        code[0x1A5] = 0x6A; code[0x1A6] = 0x23;
        code[0x1A7] = 0x51;
        code[0x1A8] = 0x48; code[0x1A9] = 0xCF;

        // cpuid(uint leaf, uint subleaf, uint* output): preserve RBX and return
        // EAX/EBX/ECX/EDX in the caller-owned four-word output buffer.
        code[0x6C0] = 0x53;                                      // push rbx
        code[0x6C1] = 0x89; code[0x6C2] = 0xC8;                 // mov eax,ecx
        code[0x6C3] = 0x89; code[0x6C4] = 0xD1;                 // mov ecx,edx
        code[0x6C5] = 0x0F; code[0x6C6] = 0xA2;                 // cpuid
        code[0x6C7] = 0x41; code[0x6C8] = 0x89; code[0x6C9] = 0x00;
        code[0x6CA] = 0x41; code[0x6CB] = 0x89; code[0x6CC] = 0x58; code[0x6CD] = 0x04;
        code[0x6CE] = 0x41; code[0x6CF] = 0x89; code[0x6D0] = 0x48; code[0x6D1] = 0x08;
        code[0x6D2] = 0x41; code[0x6D3] = 0x89; code[0x6D4] = 0x50; code[0x6D5] = 0x0C;
        code[0x6D6] = 0x5B; code[0x6D7] = 0xC3;                 // pop rbx; ret

        // tryRdrand64(ulong* output): return 1 only when the CPU reports a
        // successful hardware CSPRNG sample. No deterministic fallback exists.
        code[0x700] = 0x48; code[0x701] = 0x0F; code[0x702] = 0xC7; code[0x703] = 0xF0;
        code[0x704] = 0x73; code[0x705] = 0x09;                 // jnc failure
        code[0x706] = 0x48; code[0x707] = 0x89; code[0x708] = 0x01;
        code[0x709] = 0xB8; code[0x70A] = 0x01; code[0x70B] = 0x00; code[0x70C] = 0x00; code[0x70D] = 0x00;
        code[0x70E] = 0xC3;
        code[0x70F] = 0x31; code[0x710] = 0xC0; code[0x711] = 0xC3;

        // tryRdseed64(ulong* output): seed-quality hardware entropy when the
        // CPUID feature bit is present. Callers retry a bounded number of times.
        code[0x740] = 0x48; code[0x741] = 0x0F; code[0x742] = 0xC7; code[0x743] = 0xF8;
        code[0x744] = 0x73; code[0x745] = 0x09;                 // jnc failure
        code[0x746] = 0x48; code[0x747] = 0x89; code[0x748] = 0x01;
        code[0x749] = 0xB8; code[0x74A] = 0x01; code[0x74B] = 0x00; code[0x74C] = 0x00; code[0x74D] = 0x00;
        code[0x74E] = 0xC3;
        code[0x74F] = 0x31; code[0x750] = 0xC0; code[0x751] = 0xC3;

        // initializeCpuState(): normalize CR0/CR4 for x87/SSE FXSAVE use.
        // Clear EM/TS, set MP, enable OSFXSR/OSXMMEXCPT, then FINIT.
        code[0x600] = 0x0F; code[0x601] = 0x20; code[0x602] = 0xC0;
        code[0x603] = 0x48; code[0x604] = 0x83; code[0x605] = 0xE0; code[0x606] = 0xF3;
        code[0x607] = 0x48; code[0x608] = 0x83; code[0x609] = 0xC8; code[0x60A] = 0x02;
        code[0x60B] = 0x0F; code[0x60C] = 0x22; code[0x60D] = 0xC0;
        code[0x60E] = 0x0F; code[0x60F] = 0x20; code[0x610] = 0xE0;
        code[0x611] = 0x48; code[0x612] = 0x0D; code[0x613] = 0x00; code[0x614] = 0x06; code[0x615] = 0x00; code[0x616] = 0x00;
        code[0x617] = 0x0F; code[0x618] = 0x22; code[0x619] = 0xE0;
        code[0x61A] = 0xDB; code[0x61B] = 0xE3;
        code[0x61C] = 0xC3;

        // Exception vectors 0-31. Each fail-stop stub disables interrupts
        // and halts locally. No serial device is required by the kernel.
        for (uint vector = 0; vector < 32; vector++)
        {
            nuint offset = (nuint)(0x200U + vector * 0x20U);
            byte* stub = code + offset;
            stub[0x00] = 0xFA;
            stub[0x01] = 0xF4;
            stub[0x02] = 0xEB; stub[0x03] = 0xFD;
        }

        bootInfo->RuntimeThunkPage = page;
        bootInfo->HandoffThunk = page;
        bootInfo->PortOut8Thunk = page + 0x40;
        bootInfo->PortIn8Thunk = page + 0x50;
        bootInfo->PortOut32Thunk = page + 0x130;
        bootInfo->PortIn32Thunk = page + 0x140;
        bootInfo->CpuHaltThunk = page + 0x60;
        bootInfo->ReadCr3Thunk = page + 0x70;
        bootInfo->WriteCr3Thunk = page + 0x80;
        bootInfo->InvalidatePageThunk = page + 0x90;
        bootInfo->DisableInterruptsThunk = page + 0xA0;
        bootInfo->EnableInterruptsThunk = page + 0xB0;
        bootInfo->ReadCr2Thunk = page + 0xC0;
        bootInfo->LoadGdtThunk = page + 0xD0;
        bootInfo->LoadIdtThunk = page + 0xF0;
        bootInfo->LoadTaskRegisterThunk = page + 0x100;
        bootInfo->ReadRflagsThunk = page + 0x110;
        bootInfo->WaitForInterruptThunk = page + 0x120;
        bootInfo->WriteMsrThunk = page + 0x150;
        bootInfo->ReadMsrThunk = page + 0x170;
        bootInfo->EnterUserModeThunk = page + 0x190;
        bootInfo->InitializeCpuStateThunk = page + 0x600;
        bootInfo->ExceptionStubBase = page + 0x200;
        bootInfo->ExceptionStubStride = 0x20;
        bootInfo->CpuAbiVersion = 7;
        return EfiSuccess;
    }



    private static ulong PrepareApplicationProcessorTrampoline(
        EfiBootServices* services,
        BootInfo* bootInfo)
    {
        if (services == null || bootInfo == null) return EfiInvalidParameter;
        ulong page = 0x00000000000FF000UL;
        ulong status = services->AllocatePages(
            AllocateMaxAddress,
            EfiLoaderCode,
            1,
            &page);
        if (IsError(status) || page == 0 || page >= 0x00100000UL || (page & (PageSize - 1)) != 0)
            return IsError(status) ? status : 0x8000000000000009UL;
        ZeroMemory((byte*)page, (nuint)PageSize);
        bootInfo->ApTrampolinePage = page;
        return EfiSuccess;
    }

    private static byte HexAscii(byte value)
    {
        return (byte)(value < 10 ? (byte)('0' + value) : (byte)('A' + value - 10));
    }

    private const int ExitBootServicesMaximumAttempts = 8;

    private static ulong ExitFirmwareAndEnterKernel(
        EfiHandle imageHandle,
        EfiSystemTable* systemTable,
        BootInfo* bootInfo)
    {
        MemoryMapResult finalMap;
        ulong status = AcquireFinalMemoryMap(
            systemTable->BootServices,
            &finalMap);

        if (IsError(status))
        {
            return status;
        }

        for (int attempt = 0; attempt < ExitBootServicesMaximumAttempts; attempt++)
        {
            if (attempt != 0)
            {
                nuint mapSize = finalMap.BufferCapacity;
                nuint mapKey = 0;
                nuint descriptorSize = finalMap.DescriptorSize;
                uint descriptorVersion = finalMap.DescriptorVersion;

                status = systemTable->BootServices->GetMemoryMap(
                    &mapSize,
                    finalMap.Buffer,
                    &mapKey,
                    &descriptorSize,
                    &descriptorVersion);

                if (IsError(status))
                {
                    return status;
                }

                finalMap.MapSize = mapSize;
                finalMap.MapKey = mapKey;
                finalMap.DescriptorSize = descriptorSize;
                finalMap.DescriptorVersion = descriptorVersion;
            }

            ApplyMemoryMapToBootInfo(bootInfo, &finalMap);
            AnalyzeMemoryMap(bootInfo);
            // No firmware console calls, allocations, protocol operations, or
            // pool changes are permitted between this point and ExitBootServices.
            status = systemTable->BootServices->ExitBootServices(
                imageHandle,
                finalMap.MapKey);

            if (status == EfiSuccess)
            {
                delegate* unmanaged<ulong, BootInfo*, ulong, void> handoff =
                    (delegate* unmanaged<ulong, BootInfo*, ulong, void>)
                        bootInfo->HandoffThunk;

                handoff(
                    bootInfo->KernelEntry,
                    bootInfo,
                    bootInfo->KernelStackTop);

                return 0x8000000000000001UL;
            }

            if (status != EfiInvalidParameter)
            {
                return status;
            }
        }

        return EfiInvalidParameter;
    }

    private static ulong AcquireFinalMemoryMap(
        EfiBootServices* services,
        MemoryMapResult* result)
    {
        nuint requiredSize = 0;
        nuint mapKey = 0;
        nuint descriptorSize = 0;
        uint descriptorVersion = 0;

        ulong status = services->GetMemoryMap(
            &requiredSize,
            null,
            &mapKey,
            &descriptorSize,
            &descriptorVersion);

        if (status != EfiBufferTooSmall || descriptorSize == 0)
        {
            return status;
        }

        nuint capacity = requiredSize +
            (descriptorSize * FinalMemoryMapDescriptorReserve) +
            (nuint)PageSize;

        void* buffer = null;
        status = services->AllocatePool(EfiLoaderData, capacity, &buffer);
        if (IsError(status) || buffer == null)
        {
            return IsError(status) ? status : 0x8000000000000009UL;
        }

        ZeroMemory((byte*)buffer, capacity);
        nuint actualSize = capacity;
        status = services->GetMemoryMap(
            &actualSize,
            (EfiMemoryDescriptor*)buffer,
            &mapKey,
            &descriptorSize,
            &descriptorVersion);

        if (IsError(status))
        {
            services->FreePool(buffer);
            return status;
        }

        result->Buffer = (EfiMemoryDescriptor*)buffer;
        result->MapSize = actualSize;
        result->MapKey = mapKey;
        result->DescriptorSize = descriptorSize;
        result->DescriptorVersion = descriptorVersion;
        result->BufferCapacity = capacity;
        return EfiSuccess;
    }

    private static void ApplyMemoryMapToBootInfo(
        BootInfo* bootInfo,
        MemoryMapResult* memoryMap)
    {
        bootInfo->MemoryMap = memoryMap->Buffer;
        bootInfo->MemoryMapSize = memoryMap->MapSize;
        bootInfo->MemoryMapKey = memoryMap->MapKey;
        bootInfo->MemoryDescriptorSize = memoryMap->DescriptorSize;
        bootInfo->MemoryDescriptorVersion = memoryMap->DescriptorVersion;
        bootInfo->MemoryDescriptorCount = 0;
        bootInfo->ConventionalMemoryBytes = 0;
    }
}
