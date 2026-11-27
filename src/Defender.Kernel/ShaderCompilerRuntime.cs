using System.Runtime.InteropServices;

internal enum DefenderShaderStage : byte
{
    Vertex = 1,
    Fragment = 2
}

internal enum DefenderShaderOpcode : byte
{
    LoadAttribute0 = 1,
    LoadAttribute1 = 2,
    LoadConstantColor = 3,
    StorePosition = 4,
    StoreVarying0 = 5,
    LoadVarying0 = 6,
    MultiplyColor = 7,
    StoreColor = 8,
    End = 255
}

internal enum DefenderShaderCompileStatus : byte
{
    Success = 0,
    InvalidArgument = 1,
    SourceTooLarge = 2,
    ForbiddenFeature = 3,
    MissingMain = 4,
    MissingPosition = 5,
    MissingColorOutput = 6,
    UnsupportedExpression = 7,
    OutputTooSmall = 8
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderShaderModule
{
    internal uint Handle;
    internal DefenderShaderStage Stage;
    internal DefenderShaderCompileStatus Status;
    internal ushort InstructionCount;
    internal uint SourceHash;
    internal uint Flags;
    internal fixed byte Bytecode[64];
}

internal static unsafe class DefenderShaderCompiler
{
    internal const int MaximumSourceBytes = 4096;
    internal const int MaximumInstructions = 64;
    private const uint FlagPositionWritten = 1U << 0;
    private const uint FlagColorWritten = 1U << 1;
    private const uint FlagVaryingUsed = 1U << 2;

    internal static DefenderShaderCompileStatus Compile(byte* source, int length,
        DefenderShaderStage stage, DefenderShaderModule* module)
    {
        if (source == null || module == null || length <= 0)
            return DefenderShaderCompileStatus.InvalidArgument;
        *module = default;
        module->Stage = stage;
        if (length > MaximumSourceBytes)
        {
            module->Status = DefenderShaderCompileStatus.SourceTooLarge;
            return module->Status;
        }
        if (!Contains(source, length, "void") || !Contains(source, length, "main"))
        {
            module->Status = DefenderShaderCompileStatus.MissingMain;
            return module->Status;
        }
        if (ContainsForbidden(source, length))
        {
            module->Status = DefenderShaderCompileStatus.ForbiddenFeature;
            return module->Status;
        }

        byte* code = module->Bytecode;
        int cursor = 0;
        if (stage == DefenderShaderStage.Vertex)
        {
            if (!Contains(source, length, "gl_Position"))
            {
                module->Status = DefenderShaderCompileStatus.MissingPosition;
                return module->Status;
            }
            if (Contains(source, length, "a_position"))
            {
                if (!Emit(code, ref cursor, DefenderShaderOpcode.LoadAttribute0) ||
                    !Emit(code, ref cursor, DefenderShaderOpcode.StorePosition))
                    return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
                module->Flags |= FlagPositionWritten;
            }
            else
            {
                return Fail(module, DefenderShaderCompileStatus.UnsupportedExpression);
            }
            if (Contains(source, length, "v_color") && Contains(source, length, "a_color"))
            {
                if (!Emit(code, ref cursor, DefenderShaderOpcode.LoadAttribute1) ||
                    !Emit(code, ref cursor, DefenderShaderOpcode.StoreVarying0))
                    return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
                module->Flags |= FlagVaryingUsed;
            }
        }
        else if (stage == DefenderShaderStage.Fragment)
        {
            if (!Contains(source, length, "gl_FragColor"))
            {
                module->Status = DefenderShaderCompileStatus.MissingColorOutput;
                return module->Status;
            }
            if (Contains(source, length, "v_color"))
            {
                if (!Emit(code, ref cursor, DefenderShaderOpcode.LoadVarying0))
                    return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
                module->Flags |= FlagVaryingUsed;
            }
            else if (Contains(source, length, "vec4"))
            {
                if (!Emit(code, ref cursor, DefenderShaderOpcode.LoadConstantColor))
                    return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
            }
            else
            {
                return Fail(module, DefenderShaderCompileStatus.UnsupportedExpression);
            }
            if (!Emit(code, ref cursor, DefenderShaderOpcode.StoreColor))
                return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
            module->Flags |= FlagColorWritten;
        }
        else
        {
            return Fail(module, DefenderShaderCompileStatus.InvalidArgument);
        }
        if (!Emit(code, ref cursor, DefenderShaderOpcode.End))
            return Fail(module, DefenderShaderCompileStatus.OutputTooSmall);
        module->InstructionCount = (ushort)cursor;
        module->SourceHash = Hash(source, length);
        module->Status = DefenderShaderCompileStatus.Success;
        return module->Status;
    }

    private static DefenderShaderCompileStatus Fail(DefenderShaderModule* module,
        DefenderShaderCompileStatus status)
    {
        module->Status = status;
        return status;
    }

    private static bool Emit(byte* code, ref int cursor, DefenderShaderOpcode opcode)
    {
        if (code == null || cursor < 0 || cursor >= MaximumInstructions) return false;
        code[cursor++] = (byte)opcode;
        return true;
    }

    private static bool ContainsForbidden(byte* source, int length)
    {
        return Contains(source, length, "while") || Contains(source, length, "for(") ||
            Contains(source, length, "for (") || Contains(source, length, "discard") ||
            Contains(source, length, "sampler") || Contains(source, length, "image") ||
            Contains(source, length, "atomic") || Contains(source, length, "buffer") ||
            Contains(source, length, "layout") || Contains(source, length, "#include") ||
            Contains(source, length, "#extension") || Contains(source, length, "gl_FragDepth");
    }

    private static bool Contains(byte* source, int length, string token)
    {
        if (source == null || token == null || length <= 0) return false;
        fixed (char* characters = token)
        {
            int tokenLength = token.Length;
            if (tokenLength <= 0 || tokenLength > length) return false;
            for (int start = 0; start <= length - tokenLength; start++)
            {
                bool match = true;
                for (int index = 0; index < tokenLength; index++)
                {
                    byte left = source[start + index];
                    byte right = (byte)characters[index];
                    if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                    if (right >= (byte)'A' && right <= (byte)'Z') right = (byte)(right + 32);
                    if (left != right) { match = false; break; }
                }
                if (match) return true;
            }
        }
        return false;
    }

    private static uint Hash(byte* source, int length)
    {
        uint hash = 2166136261U;
        for (int index = 0; index < length; index++)
        {
            hash ^= source[index];
            hash *= 16777619U;
        }
        return hash == 0 ? 1U : hash;
    }

    private static int WriteAscii(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length > capacity) length = capacity;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            return length;
        }
    }
}
