using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderArm32Cpu
{
    internal fixed uint R[16];
    internal uint Cpsr;
    internal uint ImageBase;
    internal uint ImageBytes;
    internal byte* Image;
    internal uint StackBase;
    internal uint StackBytes;
    internal byte* Stack;
    internal uint ExitCode;
    internal byte Exited;
    internal byte Thumb;
}

internal static unsafe class DefenderArm32ThumbRuntime
{
    private const int MaximumInstructions = 40_000_000;
    private const uint StackBase = 0x70000000U;
    private const uint StackBytes = 2U * 1024U * 1024U;
    private const uint FlagN = 1U << 31;
    private const uint FlagZ = 1U << 30;
    private const uint FlagC = 1U << 29;
    private const uint FlagV = 1U << 28;

    internal static DefenderCompatibilityLaunchResult Validate(byte* path, int pathLength)
    {
        byte* file; int fileBytes; DefenderPortablePeImage image;
        if (!LoadFile(path, pathLength, out file, out fileBytes, out image))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        Kernel.FreeKernelMemory(file);
        return image.Machine == DefenderPortableMachine.ArmNt && image.CliBytes == 0 ?
            DefenderCompatibilityLaunchResult.Success : DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
    }

    internal static DefenderCompatibilityLaunchResult Launch(byte* path, int pathLength,
        byte* commandLine, int commandLineLength)
    {
        _ = commandLine; _ = commandLineLength;
        byte* file; int fileBytes; DefenderPortablePeImage image;
        if (!LoadFile(path, pathLength, out file, out fileBytes, out image) ||
            image.Machine != DefenderPortableMachine.ArmNt || image.CliBytes != 0)
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        byte* mapped = DefenderPortablePeRuntime.Map(file, fileBytes, &image);
        Kernel.FreeKernelMemory(file);
        if (mapped == null) return DefenderCompatibilityLaunchResult.ResourceLimit;
        uint imageBase = (uint)image.PreferredBase;
        if (!DefenderPortablePeRuntime.ApplyRelocations(mapped, &image, imageBase) ||
            !DefenderPortablePeRuntime.ResolvePortableImports(mapped, &image))
        { Kernel.FreeKernelMemory(mapped); return DefenderCompatibilityLaunchResult.ImportRejected; }
        byte* stack = (byte*)Kernel.AllocateKernelMemory(StackBytes, 16);
        if (stack == null) { Kernel.FreeKernelMemory(mapped); return DefenderCompatibilityLaunchResult.ResourceLimit; }
        for (uint index = 0; index < StackBytes; index++) stack[index] = 0;
        DefenderArm32Cpu cpu = default;
        cpu.Image = mapped; cpu.ImageBase = imageBase; cpu.ImageBytes = image.SizeOfImage;
        cpu.Stack = stack; cpu.StackBase = StackBase; cpu.StackBytes = StackBytes;
        cpu.R[13] = StackBase + StackBytes - 64;
        ulong* callbacks = stackalloc ulong[64];
        int callbackCount = DefenderPortablePeRuntime.ReadTlsCallbacks(mapped, &image, imageBase, callbacks, 64);
        bool successful = callbackCount >= 0;
        for (int index = 0; successful && index < callbackCount; index++)
            successful = RunFunction(&cpu, (uint)callbacks[index], imageBase, 1, 0);
        if (successful) successful = RunFunction(&cpu, imageBase + image.EntryRva, 0, 0, 0);
        uint exitCode = cpu.ExitCode;
        Kernel.FreeKernelMemory(stack); Kernel.FreeKernelMemory(mapped);
        return successful || cpu.Exited != 0 ? (exitCode == 0 ? DefenderCompatibilityLaunchResult.Success :
            DefenderCompatibilityLaunchResult.LaunchFailure) : DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    private static bool RunFunction(DefenderArm32Cpu* cpu, uint entry, uint argument0, uint argument1, uint argument2)
    {
        cpu->R[0] = argument0; cpu->R[1] = argument1; cpu->R[2] = argument2;
        cpu->R[14] = 0; cpu->Thumb = 1; cpu->R[15] = entry & ~1U;
        for (int steps = 0; steps < MaximumInstructions && cpu->Exited == 0; steps++)
        {
            uint pc = cpu->R[15];
            if (pc == 0) return true;
            if ((pc & 0xFFF00000U) == DefenderPortablePeRuntime.Arm32ImportSentinel)
            { if (!Dispatch(cpu, (DefenderWin32Api)(pc & 0xFFFFU))) return false; continue; }
            if (cpu->Thumb != 0)
            {
                ushort first;
                if (!Read16(cpu, pc, &first)) return false;
                cpu->R[15] = pc + 2;
                if (!ExecuteThumb(cpu, pc, first)) return false;
            }
            else
            {
                uint instruction;
                if (!Read32(cpu, pc, &instruction)) return false;
                cpu->R[15] = pc + 4;
                if (!ExecuteArm(cpu, pc, instruction)) return false;
            }
        }
        return cpu->Exited != 0;
    }

    private static bool ExecuteThumb(DefenderArm32Cpu* cpu, uint pc, ushort instruction)
    {
        if (instruction == 0xBF00 || (instruction & 0xFF00) == 0xBF00) return true;
        if ((instruction & 0xF800) == 0x2000)
        { int rd = (instruction >> 8) & 7; cpu->R[rd] = (uint)(instruction & 0xFF); SetNz(cpu, cpu->R[rd]); return true; }
        if ((instruction & 0xF800) == 0x2800)
        { int rn = (instruction >> 8) & 7; SubFlags(cpu, cpu->R[rn], (uint)(instruction & 0xFF), cpu->R[rn] - (uint)(instruction & 0xFF)); return true; }
        if ((instruction & 0xF800) == 0x3000 || (instruction & 0xF800) == 0x3800)
        {
            int rd = (instruction >> 8) & 7; uint immediate = (uint)(instruction & 0xFF), left = cpu->R[rd];
            uint result = (instruction & 0x0800) == 0 ? left + immediate : left - immediate;
            if ((instruction & 0x0800) == 0) AddFlags(cpu, left, immediate, result); else SubFlags(cpu, left, immediate, result);
            cpu->R[rd] = result; return true;
        }
        if ((instruction & 0xFC00) == 0x1800)
        {
            int operation = (instruction >> 9) & 3, rn = (instruction >> 3) & 7, rd = instruction & 7;
            uint right = (instruction & 0x0400) != 0 ? (uint)((instruction >> 6) & 7) : cpu->R[(instruction >> 6) & 7];
            uint left = cpu->R[rn], result = (operation & 1) == 0 ? left + right : left - right;
            if ((operation & 1) == 0) AddFlags(cpu, left, right, result); else SubFlags(cpu, left, right, result);
            cpu->R[rd] = result; return true;
        }
        if ((instruction & 0xFC00) == 0x4000) return ExecuteThumbData(cpu, instruction);
        if ((instruction & 0xFC00) == 0x4400)
        {
            int operation = (instruction >> 8) & 3;
            int rm = (instruction >> 3) & 15;
            int rd = (instruction & 7) | ((instruction >> 4) & 8);
            if (operation == 0) { cpu->R[rd] += cpu->R[rm]; return true; }
            if (operation == 1) { uint result = cpu->R[rd] - cpu->R[rm]; SubFlags(cpu, cpu->R[rd], cpu->R[rm], result); return true; }
            if (operation == 2) { cpu->R[rd] = cpu->R[rm]; if (rd == 15) SetPc(cpu, cpu->R[rd]); return true; }
            uint target = cpu->R[rm]; if ((instruction & 0x0080) != 0) cpu->R[14] = cpu->R[15] | 1U;
            SetPc(cpu, target); return true;
        }
        if ((instruction & 0xF800) == 0x4800)
        {
            int rt = (instruction >> 8) & 7; uint address = ((pc + 4) & ~3U) + (uint)(instruction & 0xFF) * 4U;
            return Read32(cpu, address, &cpu->R[rt]);
        }
        if ((instruction & 0xE000) == 0x6000)
        {
            bool load = (instruction & 0x0800) != 0; bool byteAccess = (instruction & 0x1000) != 0;
            int immediate = (instruction >> 6) & 0x1F, rn = (instruction >> 3) & 7, rt = instruction & 7;
            uint address = cpu->R[rn] + (uint)(byteAccess ? immediate : immediate * 4);
            if (byteAccess)
            { byte value; if (load) { if (!Read8(cpu, address, &value)) return false; cpu->R[rt] = value; return true; }
              value = (byte)cpu->R[rt]; return Write8(cpu, address, value); }
            if (load) return Read32(cpu, address, &cpu->R[rt]);
            return Write32(cpu, address, cpu->R[rt]);
        }
        if ((instruction & 0xF000) == 0x8000)
        {
            bool load = (instruction & 0x0800) != 0; int immediate = (instruction >> 6) & 0x1F;
            int rn = (instruction >> 3) & 7, rt = instruction & 7; uint address = cpu->R[rn] + (uint)immediate * 2U;
            ushort value; if (load) { if (!Read16(cpu, address, &value)) return false; cpu->R[rt] = value; return true; }
            return Write16(cpu, address, (ushort)cpu->R[rt]);
        }
        if ((instruction & 0xF000) == 0x9000)
        {
            bool load = (instruction & 0x0800) != 0; int rt = (instruction >> 8) & 7;
            uint address = cpu->R[13] + (uint)(instruction & 0xFF) * 4U;
            if (load) return Read32(cpu, address, &cpu->R[rt]); return Write32(cpu, address, cpu->R[rt]);
        }
        if ((instruction & 0xF000) == 0xA000)
        {
            int rd = (instruction >> 8) & 7; uint basis = (instruction & 0x0800) != 0 ? cpu->R[13] : ((pc + 4) & ~3U);
            cpu->R[rd] = basis + (uint)(instruction & 0xFF) * 4U; return true;
        }
        if ((instruction & 0xFF80) == 0xB000)
        { uint amount = (uint)(instruction & 0x7F) * 4U; cpu->R[13] = (instruction & 0x0080) == 0 ? cpu->R[13] + amount : cpu->R[13] - amount; return true; }
        if ((instruction & 0xFE00) == 0xB400 || (instruction & 0xFE00) == 0xBC00)
            return ExecuteThumbPushPop(cpu, instruction);
        if ((instruction & 0xF500) == 0xB100)
        {
            int rn = instruction & 7; bool nonzero = (instruction & 0x0800) != 0;
            uint offset = (uint)(((instruction >> 3) & 0x1F) | ((instruction >> 4) & 0x40)) * 2U;
            if ((cpu->R[rn] != 0) == nonzero) cpu->R[15] += offset; return true;
        }
        if ((instruction & 0xF000) == 0xD000)
        {
            int condition = (instruction >> 8) & 15;
            if (condition == 15) return Dispatch(cpu, (DefenderWin32Api)(instruction & 0xFF));
            if (condition == 14) return false;
            if (Condition(cpu, condition)) cpu->R[15] = unchecked(cpu->R[15] + (uint)((sbyte)(instruction & 0xFF) * 2));
            return true;
        }
        if ((instruction & 0xF800) == 0xE000)
        { int displacement = SignExtend(instruction & 0x7FF, 11) << 1; cpu->R[15] = unchecked(cpu->R[15] + (uint)displacement); return true; }
        if ((instruction & 0xF800) == 0xF000 || (instruction & 0xF800) == 0xF200)
        {
            ushort second; if (!Read16(cpu, cpu->R[15], &second)) return false;
            if ((second & 0xD000) == 0xD000)
            {
                cpu->R[15] += 2; uint s = (uint)(instruction >> 10) & 1U, j1 = (uint)(second >> 13) & 1U, j2 = (uint)(second >> 11) & 1U;
                uint i1 = (~(j1 ^ s)) & 1U, i2 = (~(j2 ^ s)) & 1U;
                int displacement = SignExtend((int)((s << 24) | (i1 << 23) | (i2 << 22) |
                    ((uint)(instruction & 0x03FF) << 12) | ((uint)(second & 0x07FF) << 1)), 25);
                uint returnAddress = cpu->R[15] | 1U; cpu->R[14] = returnAddress;
                SetPc(cpu, unchecked((uint)((int)(pc + 4) + displacement))); return true;
            }
            if ((instruction & 0xFBF0) == 0xF240 || (instruction & 0xFBF0) == 0xF2C0)
            {
                cpu->R[15] += 2; int rd = (second >> 8) & 15;
                uint immediate = ((uint)(instruction & 0x000F) << 12) | ((uint)(instruction & 0x0400) << 1) |
                    ((uint)(second & 0x7000) >> 4) | (uint)(second & 0x00FF);
                if ((instruction & 0x0080) == 0) cpu->R[rd] = immediate;
                else cpu->R[rd] = (cpu->R[rd] & 0xFFFFU) | (immediate << 16);
                return true;
            }
        }
        return false;
    }

    private static bool ExecuteThumbData(DefenderArm32Cpu* cpu, ushort instruction)
    {
        int operation = (instruction >> 6) & 15, rm = (instruction >> 3) & 7, rd = instruction & 7;
        uint left = cpu->R[rd], right = cpu->R[rm], result;
        if (operation == 0) result = left & right;
        else if (operation == 1) result = left ^ right;
        else if (operation == 2) result = left << (int)(right & 31);
        else if (operation == 3) result = left >> (int)(right & 31);
        else if (operation == 4) result = unchecked((uint)((int)left >> (int)(right & 31)));
        else if (operation == 5) { result = left + right + ((cpu->Cpsr & FlagC) != 0 ? 1U : 0U); AddFlags(cpu, left, right, result); cpu->R[rd] = result; return true; }
        else if (operation == 6) { uint borrow = (cpu->Cpsr & FlagC) != 0 ? 0U : 1U; result = left - right - borrow; SubFlags(cpu, left, right + borrow, result); cpu->R[rd] = result; return true; }
        else if (operation == 7) { int shift = (int)(right & 31); result = shift == 0 ? left : (left >> shift) | (left << (32 - shift)); }
        else if (operation == 8) { SetNz(cpu, left & right); return true; }
        else if (operation == 9) { result = unchecked(0U - right); SubFlags(cpu, 0, right, result); cpu->R[rd] = result; return true; }
        else if (operation == 10) { result = left - right; SubFlags(cpu, left, right, result); return true; }
        else if (operation == 11) { result = left + right; AddFlags(cpu, left, right, result); return true; }
        else if (operation == 12) result = left | right;
        else if (operation == 13) result = left * right;
        else if (operation == 14) result = left & ~right;
        else result = ~right;
        cpu->R[rd] = result; SetNz(cpu, result); return true;
    }

    private static bool ExecuteThumbPushPop(DefenderArm32Cpu* cpu, ushort instruction)
    {
        bool pop = (instruction & 0x0800) != 0; uint mask = (uint)(instruction & 0xFF);
        if ((instruction & 0x0100) != 0) mask |= pop ? 1U << 15 : 1U << 14;
        if (!pop)
        {
            for (int register = 15; register >= 0; register--)
                if ((mask & (1U << register)) != 0) { cpu->R[13] -= 4; if (!Write32(cpu, cpu->R[13], cpu->R[register])) return false; }
        }
        else
        {
            for (int register = 0; register < 16; register++)
                if ((mask & (1U << register)) != 0)
                { uint value; if (!Read32(cpu, cpu->R[13], &value)) return false; cpu->R[13] += 4; if (register == 15) SetPc(cpu, value); else cpu->R[register] = value; }
        }
        return true;
    }

    private static bool ExecuteArm(DefenderArm32Cpu* cpu, uint pc, uint instruction)
    {
        int condition = (int)(instruction >> 28);
        if (condition != 14 && !Condition(cpu, condition)) return true;
        if ((instruction & 0x0FFFFFF0U) == 0x012FFF10U || (instruction & 0x0FFFFFF0U) == 0x012FFF30U)
        {
            int rm = (int)(instruction & 15); if ((instruction & 0x20) != 0) cpu->R[14] = pc + 4;
            SetPc(cpu, cpu->R[rm]); return true;
        }
        if ((instruction & 0x0E000000U) == 0x0A000000U)
        {
            int displacement = SignExtend((int)(instruction & 0x00FFFFFFU), 24) << 2;
            if ((instruction & 0x01000000U) != 0) cpu->R[14] = pc + 4;
            cpu->R[15] = unchecked((uint)((int)(pc + 8) + displacement)); return true;
        }
        if ((instruction & 0x0C000000U) == 0x00000000U)
            return ExecuteArmData(cpu, pc, instruction);
        if ((instruction & 0x0C000000U) == 0x04000000U)
        {
            bool immediate = (instruction & 0x02000000U) == 0, pre = (instruction & 0x01000000U) != 0,
                add = (instruction & 0x00800000U) != 0, byteAccess = (instruction & 0x00400000U) != 0,
                writeback = (instruction & 0x00200000U) != 0, load = (instruction & 0x00100000U) != 0;
            if (!immediate) return false;
            int rn = (int)((instruction >> 16) & 15), rt = (int)((instruction >> 12) & 15);
            uint basis = rn == 15 ? pc + 8 : cpu->R[rn], offset = instruction & 0xFFFU;
            uint address = pre ? (add ? basis + offset : basis - offset) : basis;
            if (load)
            { if (byteAccess) { byte value; if (!Read8(cpu, address, &value)) return false; cpu->R[rt] = value; }
              else if (!Read32(cpu, address, &cpu->R[rt])) return false; if (rt == 15) SetPc(cpu, cpu->R[15]); }
            else
            { uint value = rt == 15 ? pc + 12 : cpu->R[rt]; if (byteAccess) { if (!Write8(cpu, address, (byte)value)) return false; }
              else if (!Write32(cpu, address, value)) return false; }
            if (!pre || writeback) cpu->R[rn] = add ? basis + offset : basis - offset;
            return true;
        }
        if ((instruction & 0x0E000000U) == 0x08000000U)
            return ExecuteArmMultiple(cpu, instruction);
        if ((instruction & 0x0F000000U) == 0x0F000000U)
            return Dispatch(cpu, (DefenderWin32Api)(instruction & 0xFFFFU));
        return false;
    }

    private static bool ExecuteArmData(DefenderArm32Cpu* cpu, uint pc, uint instruction)
    {
        bool immediate = (instruction & 0x02000000U) != 0, setFlags = (instruction & 0x00100000U) != 0;
        int opcode = (int)((instruction >> 21) & 15), rn = (int)((instruction >> 16) & 15), rd = (int)((instruction >> 12) & 15);
        uint left = rn == 15 ? pc + 8 : cpu->R[rn], right;
        if (immediate)
        { int rotate = (int)((instruction >> 8) & 15) * 2; uint value = instruction & 0xFFU; right = rotate == 0 ? value : (value >> rotate) | (value << (32 - rotate)); }
        else
        { int rm = (int)(instruction & 15); if ((instruction & 0x10) != 0) return false; int shift = (int)((instruction >> 7) & 31), type = (int)((instruction >> 5) & 3); right = Shift(cpu->R[rm], type, shift); }
        uint result;
        if (opcode == 0) result = left & right; else if (opcode == 1) result = left ^ right;
        else if (opcode == 2) result = left - right; else if (opcode == 3) result = right - left;
        else if (opcode == 4) result = left + right; else if (opcode == 5) result = left + right + ((cpu->Cpsr & FlagC) != 0 ? 1U : 0U);
        else if (opcode == 6) result = left - right - ((cpu->Cpsr & FlagC) != 0 ? 0U : 1U);
        else if (opcode == 7) result = right - left - ((cpu->Cpsr & FlagC) != 0 ? 0U : 1U);
        else if (opcode == 8) { SetNz(cpu, left & right); return true; }
        else if (opcode == 9) { SetNz(cpu, left ^ right); return true; }
        else if (opcode == 10) { result = left - right; SubFlags(cpu, left, right, result); return true; }
        else if (opcode == 11) { result = left + right; AddFlags(cpu, left, right, result); return true; }
        else if (opcode == 12) result = left | right; else if (opcode == 13) result = right;
        else if (opcode == 14) result = left & ~right; else result = ~right;
        if (setFlags)
        { if (opcode >= 2 && opcode <= 3) SubFlags(cpu, opcode == 2 ? left : right, opcode == 2 ? right : left, result);
          else if (opcode >= 4 && opcode <= 7) AddFlags(cpu, left, right, result); else SetNz(cpu, result); }
        if (rd == 15) SetPc(cpu, result); else cpu->R[rd] = result;
        return true;
    }

    private static bool ExecuteArmMultiple(DefenderArm32Cpu* cpu, uint instruction)
    {
        bool pre = (instruction & 0x01000000U) != 0, add = (instruction & 0x00800000U) != 0,
            writeback = (instruction & 0x00200000U) != 0, load = (instruction & 0x00100000U) != 0;
        int rn = (int)((instruction >> 16) & 15); uint mask = instruction & 0xFFFFU, count = 0;
        for (int register = 0; register < 16; register++) if ((mask & (1U << register)) != 0) count++;
        if (count == 0) return false;
        uint basis = cpu->R[rn], address = add ? basis + (pre ? 4U : 0U) : basis - count * 4U + (pre ? 0U : 4U);
        for (int register = 0; register < 16; register++)
        {
            if ((mask & (1U << register)) == 0) continue;
            if (load) { uint value; if (!Read32(cpu, address, &value)) return false; if (register == 15) SetPc(cpu, value); else cpu->R[register] = value; }
            else if (!Write32(cpu, address, cpu->R[register])) return false;
            address += 4;
        }
        if (writeback) cpu->R[rn] = add ? basis + count * 4U : basis - count * 4U;
        return true;
    }

    private static bool Dispatch(DefenderArm32Cpu* cpu, DefenderWin32Api api)
    {
        uint result = 0;
        switch (api)
        {
            case DefenderWin32Api.ExitProcess: cpu->ExitCode = cpu->R[0]; cpu->Exited = 1; return true;
            case DefenderWin32Api.GetStdHandle: result = cpu->R[0] == unchecked((uint)-10) ? 0U : cpu->R[0] == unchecked((uint)-11) ? 1U : 2U; break;
            case DefenderWin32Api.WriteFile:
            {
                byte* buffer = stackalloc byte[512]; uint source = cpu->R[1], remaining = cpu->R[2], written = 0;
                while (remaining != 0)
                { uint chunk = remaining > 512 ? 512 : remaining; if (!ReadBytes(cpu, source, buffer, chunk)) return false;
                  Kernel.ConsoleWriteAscii(buffer, (int)chunk); source += chunk; remaining -= chunk; written += chunk; }
                if (cpu->R[3] != 0 && !Write32(cpu, cpu->R[3], written)) return false; result = 1; break;
            }
            case DefenderWin32Api.GetTickCount: result = (uint)Kernel.ClockTicks; break;
            case DefenderWin32Api.GetTickCount64: result = (uint)Kernel.ClockTicks; break;
            case DefenderWin32Api.Sleep: Kernel.EnableInterrupts(); Kernel.SleepKernelThread(cpu->R[0] == 0 ? 1UL : cpu->R[0]); Kernel.DisableInterrupts(); break;
            case DefenderWin32Api.GetCurrentProcessId:
            case DefenderWin32Api.GetCurrentThreadId: result = 1; break;
            case DefenderWin32Api.IsDebuggerPresent: result = 0; break;
            case DefenderWin32Api.MessageBoxA:
            { byte* text = stackalloc byte[256]; int length = ReadString(cpu, cpu->R[1], text, 256); if (length < 0) return false;
              Kernel.ConsoleWriteAscii(text, length); Kernel.ConsoleWriteLine(""); result = 1; break; }
            case DefenderWin32Api.MemSet:
            { byte value = (byte)cpu->R[1]; for (uint index = 0; index < cpu->R[2]; index++) if (!Write8(cpu, cpu->R[0] + index, value)) return false; result = cpu->R[0]; break; }
            case DefenderWin32Api.MemCpy:
            case DefenderWin32Api.MemMove:
            { uint destination = cpu->R[0], source = cpu->R[1], bytes = cpu->R[2]; byte* block = (byte*)Kernel.AllocateKernelMemory(bytes == 0 ? 1U : bytes, 16);
              if (block == null) return false; bool ok = ReadBytes(cpu, source, block, bytes) && WriteBytes(cpu, destination, block, bytes); Kernel.FreeKernelMemory(block); if (!ok) return false; result = destination; break; }
            case DefenderWin32Api.StrLen:
            { byte* text = stackalloc byte[512]; int length = ReadString(cpu, cpu->R[0], text, 512); if (length < 0) return false; result = (uint)length; break; }
            default: return false;
        }
        cpu->R[0] = result; SetPc(cpu, cpu->R[14]); return true;
    }

    private static void SetPc(DefenderArm32Cpu* cpu, uint address)
    { cpu->Thumb = (byte)((address & 1U) != 0 ? 1 : 0); cpu->R[15] = address & ~1U; }
    private static uint Shift(uint value, int type, int amount)
    { if (amount == 0) return value; if (type == 0) return value << amount; if (type == 1) return value >> amount;
      if (type == 2) return unchecked((uint)((int)value >> amount)); return (value >> amount) | (value << (32 - amount)); }
    private static bool Condition(DefenderArm32Cpu* cpu, int condition)
    {
        bool n = (cpu->Cpsr & FlagN) != 0, z = (cpu->Cpsr & FlagZ) != 0, c = (cpu->Cpsr & FlagC) != 0, v = (cpu->Cpsr & FlagV) != 0;
        if (condition == 0) return z; if (condition == 1) return !z; if (condition == 2) return c; if (condition == 3) return !c;
        if (condition == 4) return n; if (condition == 5) return !n; if (condition == 6) return v; if (condition == 7) return !v;
        if (condition == 8) return c && !z; if (condition == 9) return !c || z; if (condition == 10) return n == v;
        if (condition == 11) return n != v; if (condition == 12) return !z && n == v; if (condition == 13) return z || n != v;
        return condition == 14;
    }
    private static void SetNz(DefenderArm32Cpu* cpu, uint value)
    { cpu->Cpsr &= ~(FlagN | FlagZ); if (value == 0) cpu->Cpsr |= FlagZ; if ((value & 0x80000000U) != 0) cpu->Cpsr |= FlagN; }
    private static void AddFlags(DefenderArm32Cpu* cpu, uint left, uint right, uint result)
    { SetNz(cpu, result); cpu->Cpsr &= ~(FlagC | FlagV); if ((ulong)left + right > uint.MaxValue) cpu->Cpsr |= FlagC;
      if ((((left ^ result) & (right ^ result)) & 0x80000000U) != 0) cpu->Cpsr |= FlagV; }
    private static void SubFlags(DefenderArm32Cpu* cpu, uint left, uint right, uint result)
    { SetNz(cpu, result); cpu->Cpsr &= ~(FlagC | FlagV); if (left >= right) cpu->Cpsr |= FlagC;
      if ((((left ^ right) & (left ^ result)) & 0x80000000U) != 0) cpu->Cpsr |= FlagV; }
    private static int SignExtend(int value, int bits) { int shift = 32 - bits; return (value << shift) >> shift; }
    private static bool Read8(DefenderArm32Cpu* cpu, uint address, byte* value) => ReadBytes(cpu, address, value, 1);
    private static bool Write8(DefenderArm32Cpu* cpu, uint address, byte value) => WriteBytes(cpu, address, &value, 1);
    private static bool Read16(DefenderArm32Cpu* cpu, uint address, ushort* value)
    { byte* bytes = stackalloc byte[2]; if (!ReadBytes(cpu, address, bytes, 2)) return false; *value = DefenderPortablePeRuntime.Read16(bytes); return true; }
    private static bool Write16(DefenderArm32Cpu* cpu, uint address, ushort value)
    { byte* bytes = stackalloc byte[2]; DefenderPortablePeRuntime.Write16(bytes, value); return WriteBytes(cpu, address, bytes, 2); }
    private static bool Read32(DefenderArm32Cpu* cpu, uint address, uint* value)
    { byte* bytes = stackalloc byte[4]; if (!ReadBytes(cpu, address, bytes, 4)) return false; *value = DefenderPortablePeRuntime.Read32(bytes); return true; }
    private static bool Write32(DefenderArm32Cpu* cpu, uint address, uint value)
    { byte* bytes = stackalloc byte[4]; DefenderPortablePeRuntime.Write32(bytes, value); return WriteBytes(cpu, address, bytes, 4); }
    private static bool ReadBytes(DefenderArm32Cpu* cpu, uint address, byte* destination, uint bytes)
    { byte* source = Translate(cpu, address, bytes); if (source == null) return false; for (uint index = 0; index < bytes; index++) destination[index] = source[index]; return true; }
    private static bool WriteBytes(DefenderArm32Cpu* cpu, uint address, byte* source, uint bytes)
    { byte* destination = Translate(cpu, address, bytes); if (destination == null) return false; for (uint index = 0; index < bytes; index++) destination[index] = source[index]; return true; }
    private static byte* Translate(DefenderArm32Cpu* cpu, uint address, uint bytes)
    { if (address >= cpu->ImageBase && address - cpu->ImageBase <= cpu->ImageBytes && bytes <= cpu->ImageBytes - (address - cpu->ImageBase)) return cpu->Image + (address - cpu->ImageBase);
      if (address >= cpu->StackBase && address - cpu->StackBase <= cpu->StackBytes && bytes <= cpu->StackBytes - (address - cpu->StackBase)) return cpu->Stack + (address - cpu->StackBase); return null; }
    private static int ReadString(DefenderArm32Cpu* cpu, uint address, byte* destination, int capacity)
    { for (int index = 0; index < capacity - 1; index++) { if (!Read8(cpu, address + (uint)index, &destination[index])) return -1; if (destination[index] == 0) return index; }
      destination[capacity - 1] = 0; return capacity - 1; }
    private static bool LoadFile(byte* path, int pathLength, out byte* file, out int fileBytes, out DefenderPortablePeImage image)
    { file = null; fileBytes = 0; image = default; DefenderPortablePeImage inspectedImage = default; uint size, cluster; byte attributes;
      if (!StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) || (attributes & 0x10) != 0 ||
          size < 256 || size > DefenderPortablePeRuntime.MaximumImageBytes) return false;
      file = (byte*)Kernel.AllocateKernelMemory(size, 16); if (file == null) return false; int read;
      if (!StorageStack.ReadFile(path, pathLength, file, (int)size, out read) || read != (int)size ||
          !DefenderPortablePeRuntime.Inspect(file, (int)size, &inspectedImage)) { Kernel.FreeKernelMemory(file); file = null; return false; }
      image = inspectedImage; fileBytes = (int)size; return true; }
}
