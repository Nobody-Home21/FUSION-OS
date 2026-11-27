using System;
using System.Runtime.InteropServices;

internal enum ChromiumPlatformEventType : uint
{
    None = 0,
    MouseMove = 1,
    MouseDown = 2,
    MouseUp = 3,
    MouseWheel = 4,
    KeyDown = 5,
    KeyUp = 6,
    Text = 7,
    Focus = 8,
    Close = 9,
    Resize = 10
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct ChromiumPlatformEvent
{
    internal uint Type;
    internal uint Modifiers;
    internal int Widget;
    internal int X;
    internal int Y;
    internal int DeltaX;
    internal int DeltaY;
    internal uint KeyCode;
    internal uint ScanCode;
    internal uint UnicodeCodePoint;
    internal uint Buttons;
    internal ulong TimestampMicroseconds;
    internal uint Width;
    internal uint Height;
}

internal static unsafe class ChromiumPlatformBroker
{
    private const int EventCapacity = 256;
    private const int ClipboardCapacity = 64 * 1024;
    private const int TitleCapacity = 256;
    private static ChromiumPlatformEvent* s_events;
    private static byte* s_clipboard;
    private static char* s_title;
    private static int s_head;
    private static int s_tail;
    private static int s_count;
    private static int s_clipboardLength;
    private static int s_titleLength;
    private static int s_cursorX;
    private static int s_cursorY;
    private static int s_confineX;
    private static int s_confineY;
    private static int s_confineWidth;
    private static int s_confineHeight;
    private static uint s_cursorType;
    private static uint s_generation;

    internal static uint Generation => s_generation;
    internal static int PendingEventCount => s_count;

    private static bool EnsureStorage()
    {
        if (s_events != null && s_clipboard != null && s_title != null) return true;
        if (s_events == null)
            s_events = (ChromiumPlatformEvent*)Kernel.AllocateKernelMemory(
                (nuint)(EventCapacity * sizeof(ChromiumPlatformEvent)), 16);
        if (s_clipboard == null)
            s_clipboard = (byte*)Kernel.AllocateKernelMemory((nuint)ClipboardCapacity, 16);
        if (s_title == null)
            s_title = (char*)Kernel.AllocateKernelMemory((nuint)(TitleCapacity * sizeof(char)), 16);
        return s_events != null && s_clipboard != null && s_title != null;
    }

    internal static void Reset()
    {
        s_head = s_tail = s_count = 0;
        s_clipboardLength = 0;
        s_titleLength = 0;
        s_cursorType = 0;
        s_generation++;
    }

    internal static bool Enqueue(ChromiumPlatformEventType type, int x, int y,
        int deltaX, int deltaY, uint keyCode, uint unicodeCodePoint,
        uint buttons, uint modifiers, int widget = 0, uint width = 0, uint height = 0)
    {
        if (type == ChromiumPlatformEventType.None) return false;
        if (ChromiumContentShellRuntime.PayloadPresent &&
            ChromiumContentShellRuntime.EnqueueEvent(type, x, y, deltaX, deltaY,
                keyCode, unicodeCodePoint, buttons, modifiers, width, height))
            return true;
        if (!EnsureStorage()) return false;
        if (s_count >= EventCapacity)
        {
            // Mouse motion is lossy by design. Preserve key/button/close/resize events.
            if (type == ChromiumPlatformEventType.MouseMove)
            {
                int previous = s_tail == 0 ? EventCapacity - 1 : s_tail - 1;
                if (s_count != 0 && s_events[previous].Type == (uint)ChromiumPlatformEventType.MouseMove)
                {
                    s_events[previous].X = x;
                    s_events[previous].Y = y;
                    s_events[previous].TimestampMicroseconds = Kernel.ClockTicks * 10000UL;
                    return true;
                }
            }
            return false;
        }
        ChromiumPlatformEvent* entry = &s_events[s_tail];
        *entry = default;
        entry->Type = (uint)type;
        entry->Modifiers = modifiers;
        entry->Widget = widget;
        entry->X = x;
        entry->Y = y;
        entry->DeltaX = deltaX;
        entry->DeltaY = deltaY;
        entry->KeyCode = keyCode;
        entry->UnicodeCodePoint = unicodeCodePoint;
        entry->Buttons = buttons;
        entry->TimestampMicroseconds = Kernel.ClockTicks * 10000UL;
        entry->Width = width;
        entry->Height = height;
        s_tail = (s_tail + 1) % EventCapacity;
        s_count++;
        s_generation++;
        return true;
    }

    internal static long Poll(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0 || capacity < (ulong)sizeof(ChromiumPlatformEvent)) return -22;
        if (!CanUseBrowserPlatform(process)) return -13;
        if (!EnsureStorage()) return -12;
        if (s_count == 0) return 0;
        ChromiumPlatformEvent value = s_events[s_head];
        if (!UserMemoryAccess.CopyToUser(process, destination, &value,
            (nuint)sizeof(ChromiumPlatformEvent))) return -14;
        s_events[s_head] = default;
        s_head = (s_head + 1) % EventCapacity;
        s_count--;
        return sizeof(ChromiumPlatformEvent);
    }

    internal static long SetCursor(UserProcess* process, ulong cursorType)
    {
        if (!CanUseBrowserPlatform(process) || cursorType > 64) return -13;
        s_cursorType = (uint)cursorType;
        s_generation++;
        return 0;
    }

    internal static long MoveCursor(UserProcess* process, ulong x, ulong y)
    {
        if (!CanUseBrowserPlatform(process)) return -13;
        int nextX = (int)(long)x;
        int nextY = (int)(long)y;
        if (s_confineWidth > 0 && s_confineHeight > 0)
        {
            if (nextX < s_confineX) nextX = s_confineX;
            if (nextY < s_confineY) nextY = s_confineY;
            int right = s_confineX + s_confineWidth - 1;
            int bottom = s_confineY + s_confineHeight - 1;
            if (nextX > right) nextX = right;
            if (nextY > bottom) nextY = bottom;
        }
        s_cursorX = nextX;
        s_cursorY = nextY;
        return 0;
    }

    internal static long ConfineCursor(UserProcess* process, ulong source, ulong capacity)
    {
        if (!CanUseBrowserPlatform(process) || source == 0 || capacity < 16) return -13;
        int* bounds = stackalloc int[4];
        if (!UserMemoryAccess.CopyFromUser(process, bounds, source, 16)) return -14;
        if (bounds[2] < 0 || bounds[3] < 0 || bounds[2] > 16384 || bounds[3] > 16384) return -22;
        s_confineX = bounds[0]; s_confineY = bounds[1];
        s_confineWidth = bounds[2]; s_confineHeight = bounds[3];
        return 0;
    }

    internal static long ReadClipboard(UserProcess* process, ulong destination, ulong capacity)
    {
        if (!CanUseClipboard(process) || destination == 0 || capacity == 0) return -13;
        if (!EnsureStorage()) return -12;
        int copy = s_clipboardLength;
        if ((ulong)copy > capacity) copy = (int)capacity;
        return UserMemoryAccess.CopyToUser(process, destination, s_clipboard, (nuint)copy) ? copy : -14;
    }

    internal static long WriteClipboard(UserProcess* process, ulong source, ulong length)
    {
        if (!CanUseClipboard(process) || source == 0 || length > ClipboardCapacity) return -13;
        if (!EnsureStorage()) return -12;
        if (!UserMemoryAccess.CopyFromUser(process, s_clipboard, source, (nuint)length)) return -14;
        s_clipboardLength = (int)length;
        s_generation++;
        return s_clipboardLength;
    }

    internal static long WindowCommand(UserProcess* process, ulong command, ulong widget,
        ulong source, ulong length)
    {
        _ = widget;
        if (!CanUseBrowserPlatform(process)) return -13;
        if (command != 1 || source == 0 || length > TitleCapacity - 1) return -22;
        if (!EnsureStorage()) return -12;
        nuint bytes = (nuint)(length * sizeof(char));
        if (!UserMemoryAccess.CopyFromUser(process, s_title, source, bytes)) return -14;
        s_title[(int)length] = '\0';
        s_titleLength = (int)length;
        s_generation++;
        return s_titleLength;
    }

    private static bool CanUseBrowserPlatform(UserProcess* process)
    {
        if (process == null || (process->Capabilities & (ulong)ProcessCapability.Graphics) == 0) return false;
        return process->SandboxRole == ChromiumProcessRole.Browser ||
            process->SandboxRole == ChromiumProcessRole.Renderer ||
            process->SandboxRole == ChromiumProcessRole.Gpu ||
            process->SandboxRole == ChromiumProcessRole.LinuxApplication ||
            process->SandboxRole == ChromiumProcessRole.CompatibilityService ||
            process->SandboxRole == ChromiumProcessRole.NativeApplication;
    }

    private static bool CanUseClipboard(UserProcess* process)
    {
        return process != null &&
            (process->SandboxRole == ChromiumProcessRole.Browser ||
             process->SandboxRole == ChromiumProcessRole.LinuxApplication ||
             process->SandboxRole == ChromiumProcessRole.CompatibilityService ||
             process->SandboxRole == ChromiumProcessRole.NativeApplication) &&
            (process->Capabilities & (ulong)ProcessCapability.Ipc) != 0;
    }
}
