using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderUiRect
{
    internal int X;
    internal int Y;
    internal int Width;
    internal int Height;

    internal DefenderUiRect(int x, int y, int width, int height)
    {
        X = x;
        Y = y;
        Width = width;
        Height = height;
    }
}

internal enum DefenderUiRole : byte
{
    None,
    Desktop,
    Window,
    TitleBar,
    Button,
    TextField,
    Label,
    Menu,
    MenuItem,
    Taskbar,
    Tab,
    Toolbar,
    Document,
    Image,
    Status,
    Dialog,
    List,
    ListItem,
    Slider,
    CheckBox
}

internal enum DefenderUiEventType : byte
{
    None,
    PointerMove,
    PointerDown,
    PointerUp,
    Click,
    DoubleClick,
    KeyDown,
    TextInput,
    Focus,
    Blur,
    Command
}

internal enum DefenderUiScaleProfile : byte
{
    Percent100,
    Percent125,
    Percent150,
    Percent200
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderUiStatusInfo
{
    internal uint Version;
    internal uint NodeCount;
    internal uint FocusedNodeId;
    internal uint HoveredNodeId;
    internal uint CapturedNodeId;
    internal uint DamageRegionCount;
    internal uint DpiPercent;
    internal uint Flags;
    internal ulong FramesPublished;
    internal ulong FullFramesPublished;
    internal ulong DamagedPixelsPublished;
    internal ulong ScreenPixelsPublished;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderAccessibilityExportNode
{
    internal uint Id;
    internal uint ParentId;
    internal DefenderUiRole Role;
    internal byte State;
    internal ushort Reserved;
    internal DefenderUiRect Bounds;
    internal fixed byte Name[64];
    internal fixed byte Value[64];
}

internal static unsafe partial class Kernel
{
    private const ushort UiFlagVisible = 1 << 0;
    private const ushort UiFlagEnabled = 1 << 1;
    private const ushort UiFlagFocusable = 1 << 2;
    private const ushort UiFlagFocused = 1 << 3;
    private const ushort UiFlagHovered = 1 << 4;
    private const ushort UiFlagPressed = 1 << 5;
    private const ushort UiFlagChecked = 1 << 6;
    private const ushort UiFlagSelected = 1 << 7;
    private const ushort UiFlagModal = 1 << 8;
    private const ushort UiFlagPassword = 1 << 9;

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private unsafe struct DefenderUiNode
    {
        internal uint Id;
        internal uint ParentId;
        internal int ZOrder;
        internal DefenderUiRole Role;
        internal byte GenerationSeen;
        internal ushort Flags;
        internal DefenderUiRect Bounds;
        internal fixed byte Name[64];
        internal fixed byte Value[64];
    }

    private static class DefenderDpiRuntime
    {
        private static DefenderUiScaleProfile s_profile;
        private static uint s_generation;

        internal static void Initialize()
        {
            int configured = DesktopSettings.DpiPercent;
            s_profile = configured >= 200 ? DefenderUiScaleProfile.Percent200 :
                configured >= 150 ? DefenderUiScaleProfile.Percent150 :
                configured >= 125 ? DefenderUiScaleProfile.Percent125 : DefenderUiScaleProfile.Percent100;
            s_generation = 1;
        }

        internal static int Percent => s_profile == DefenderUiScaleProfile.Percent200 ? 200 :
            s_profile == DefenderUiScaleProfile.Percent150 ? 150 :
            s_profile == DefenderUiScaleProfile.Percent125 ? 125 : 100;
        internal static uint Generation => s_generation;
        internal static DefenderUiScaleProfile Profile => s_profile;
        internal static int AppliedPercent
        {
            get
            {
                int percent = Percent;
                // A 200% logical profile cannot fit the setup dialog or Start surface
                // on the 800x600 validated display mode. Preserve the selected profile
                // but apply a bounded responsive scale until a larger mode is active.
                if ((FramebufferConsole.Width < 900 || FramebufferConsole.Height < 680) && percent > 150) percent = 150;
                if ((FramebufferConsole.Width < 700 || FramebufferConsole.Height < 520) && percent > 125) percent = 125;
                return percent;
            }
        }

        internal static int Scale(int value)
        {
            if (value <= 0) return value;
            return (value * AppliedPercent + 50) / 100;
        }

        internal static int Unscale(int value)
        {
            if (value <= 0) return value;
            return (value * 100 + AppliedPercent / 2) / AppliedPercent;
        }

        internal static void Cycle()
        {
            s_profile = s_profile == DefenderUiScaleProfile.Percent100 ? DefenderUiScaleProfile.Percent125 :
                s_profile == DefenderUiScaleProfile.Percent125 ? DefenderUiScaleProfile.Percent150 :
                s_profile == DefenderUiScaleProfile.Percent150 ? DefenderUiScaleProfile.Percent200 :
                DefenderUiScaleProfile.Percent100;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
            DesktopSettings.SetDpiPercent(Percent);
            DefenderAdaptiveLayout.Recalculate(FramebufferConsole.Width, FramebufferConsole.Height);
            DefenderDamageCompositor.InvalidateFull();
            DefenderNotificationService.Post("DISPLAY", "UI SCALE UPDATED", ScaleName(),
                DefenderNotificationSeverity.Information);
        }

        internal static string ScaleName()
        {
            if (Percent != AppliedPercent)
                return Percent == 200 ? "200 SELECTED / 150 APPLIED" : "150 SELECTED / 125 APPLIED";
            if (Percent == 200) return "200 PERCENT";
            if (Percent == 150) return "150 PERCENT";
            if (Percent == 125) return "125 PERCENT";
            return "100 PERCENT";
        }
    }

    private static unsafe class DefenderTypographyRuntime
    {
        private static bool s_ready;
        private static uint s_generation;
        private static uint s_invalidUtf8;

        internal static void Initialize()
        {
            s_ready = true;
            s_generation = 1;
            s_invalidUtf8 = 0;
        }

        internal static bool Ready => s_ready;
        internal static uint Generation => s_generation;
        internal static uint InvalidUtf8Count => s_invalidUtf8;
        internal static int GlyphAdvance => DefenderDpiRuntime.Scale(6);
        internal static int LineHeight => DefenderDpiRuntime.Scale(10);
        internal static int Ascent => DefenderDpiRuntime.Scale(8);
        internal static int Descent => LineHeight - Ascent;
        internal static int Baseline => Ascent;

        internal static int MeasureAscii(int characters)
        {
            if (characters <= 0) return 0;
            return characters * GlyphAdvance;
        }

        internal static int DecodeUtf8(byte* text, int length, ref int position, out uint codePoint)
        {
            codePoint = 0xFFFDU;
            if (text == null || position < 0 || position >= length) return 0;
            byte first = text[position++];
            if (first < 0x80)
            {
                codePoint = first;
                return 1;
            }
            int continuation;
            uint value;
            uint minimum;
            if ((first & 0xE0) == 0xC0) { continuation = 1; value = (uint)(first & 0x1F); minimum = 0x80; }
            else if ((first & 0xF0) == 0xE0) { continuation = 2; value = (uint)(first & 0x0F); minimum = 0x800; }
            else if ((first & 0xF8) == 0xF0) { continuation = 3; value = (uint)(first & 0x07); minimum = 0x10000; }
            else { s_invalidUtf8++; return 1; }
            if (position + continuation > length) { position = length; s_invalidUtf8++; return 1; }
            for (int index = 0; index < continuation; index++)
            {
                byte next = text[position];
                if ((next & 0xC0) != 0x80) { s_invalidUtf8++; return 1; }
                position++;
                value = (value << 6) | (uint)(next & 0x3F);
            }
            if (value < minimum || value > 0x10FFFFU || (value >= 0xD800U && value <= 0xDFFFU))
            {
                s_invalidUtf8++;
                return 1 + continuation;
            }
            codePoint = value;
            return 1 + continuation;
        }

        internal static byte EmergencyGlyph(uint codePoint)
        {
            if (codePoint >= 0x20 && codePoint <= 0x7E) return (byte)codePoint;
            if (codePoint == 0x00A0) return (byte)' ';
            if (codePoint == 0x2022) return (byte)'*';
            if (codePoint == 0x2013 || codePoint == 0x2014) return (byte)'-';
            if (codePoint == 0x2018 || codePoint == 0x2019) return (byte)'\'';
            if (codePoint == 0x201C || codePoint == 0x201D) return (byte)'"';
            return (byte)'?';
        }
    }

    private static unsafe class DefenderDamageCompositor
    {
        private const int MaximumRegions = 32;
        private static DefenderUiRect* s_regions;
        private static int s_regionCount;
        private static int s_width;
        private static int s_height;
        private static bool s_full;
        private static ulong s_frames;
        private static ulong s_fullFrames;
        private static ulong s_damagedPixels;
        private static ulong s_screenPixels;
        private static uint s_generation;

        internal static bool Initialize(int width, int height)
        {
            if (s_regions == null)
                s_regions = (DefenderUiRect*)AllocateKernelMemory((nuint)(sizeof(DefenderUiRect) * MaximumRegions), 16);
            if (s_regions == null) return false;
            s_width = width;
            s_height = height;
            s_regionCount = 0;
            s_full = true;
            s_generation = 1;
            return true;
        }

        internal static int RegionCount => s_full ? 1 : s_regionCount;
        internal static bool Full => s_full;
        internal static uint Generation => s_generation;
        internal static ulong FramesPublished => s_frames;
        internal static ulong FullFramesPublished => s_fullFrames;
        internal static ulong DamagedPixelsPublished => s_damagedPixels;
        internal static ulong ScreenPixelsPublished => s_screenPixels;

        internal static void Resize(int width, int height)
        {
            s_width = width;
            s_height = height;
            InvalidateFull();
        }

        internal static void Reset()
        {
            s_regionCount = 0;
            s_full = false;
        }

        internal static void InvalidateFull()
        {
            s_full = true;
            s_regionCount = 0;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }

        internal static void Invalidate(int x, int y, int width, int height)
        {
            if (s_full || width <= 0 || height <= 0 || s_width <= 0 || s_height <= 0) return;
            if (x < 0) { width += x; x = 0; }
            if (y < 0) { height += y; y = 0; }
            if (x + width > s_width) width = s_width - x;
            if (y + height > s_height) height = s_height - y;
            if (width <= 0 || height <= 0) return;
            DefenderUiRect candidate = new DefenderUiRect(x, y, width, height);
            for (int index = 0; index < s_regionCount; index++)
            {
                if (!TouchesOrOverlaps(s_regions[index], candidate)) continue;
                s_regions[index] = Union(s_regions[index], candidate);
                MergeForward(index);
                s_generation++;
                if (s_generation == 0) s_generation = 1;
                return;
            }
            if (s_regionCount >= MaximumRegions)
            {
                InvalidateFull();
                return;
            }
            s_regions[s_regionCount++] = candidate;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }

        internal static void PublishFrame()
        {
            if (!FramebufferConsole.IsFrameActive) return;
            if (s_full)
            {
                DefenderUiRect full = new DefenderUiRect(0, 0, s_width, s_height);
                FramebufferConsole.EndFrameDamage(&full, 1, true);
                s_frames++;
                s_fullFrames++;
                ulong pixels = (ulong)(uint)s_width * (ulong)(uint)s_height;
                s_damagedPixels += pixels;
                s_screenPixels += pixels;
            }
            else
            {
                FramebufferConsole.EndFrameDamage(s_regions, s_regionCount, false);
                s_frames++;
                ulong damaged = 0;
                for (int index = 0; index < s_regionCount; index++)
                    damaged += (ulong)(uint)s_regions[index].Width * (ulong)(uint)s_regions[index].Height;
                s_damagedPixels += damaged;
                s_screenPixels += (ulong)(uint)s_width * (ulong)(uint)s_height;
            }
            Reset();
        }

        private static void MergeForward(int baseIndex)
        {
            int index = 0;
            while (index < s_regionCount)
            {
                if (index == baseIndex || !TouchesOrOverlaps(s_regions[baseIndex], s_regions[index]))
                {
                    index++;
                    continue;
                }
                s_regions[baseIndex] = Union(s_regions[baseIndex], s_regions[index]);
                int last = s_regionCount - 1;
                s_regions[index] = s_regions[last];
                s_regionCount--;
                if (baseIndex == last) baseIndex = index;
            }
        }

        private static bool TouchesOrOverlaps(DefenderUiRect first, DefenderUiRect second)
        {
            return first.X <= second.X + second.Width + 2 && second.X <= first.X + first.Width + 2 &&
                first.Y <= second.Y + second.Height + 2 && second.Y <= first.Y + first.Height + 2;
        }

        private static DefenderUiRect Union(DefenderUiRect first, DefenderUiRect second)
        {
            int left = first.X < second.X ? first.X : second.X;
            int top = first.Y < second.Y ? first.Y : second.Y;
            int rightFirst = first.X + first.Width;
            int rightSecond = second.X + second.Width;
            int bottomFirst = first.Y + first.Height;
            int bottomSecond = second.Y + second.Height;
            int right = rightFirst > rightSecond ? rightFirst : rightSecond;
            int bottom = bottomFirst > bottomSecond ? bottomFirst : bottomSecond;
            return new DefenderUiRect(left, top, right - left, bottom - top);
        }
    }

    private static unsafe class DefenderRetainedUiRuntime
    {
        private const int MaximumNodes = 512;
        private static DefenderUiNode* s_nodes;
        private static int s_count;
        private static byte s_buildGeneration;
        private static uint s_generation;
        private static uint s_focused;
        private static uint s_hovered;
        private static uint s_captured;
        private static uint s_modalRoot;
        private static int s_displayWidth;
        private static int s_displayHeight;

        internal static bool Initialize(int width, int height)
        {
            if (s_nodes == null)
                s_nodes = (DefenderUiNode*)AllocateKernelMemory((nuint)(sizeof(DefenderUiNode) * MaximumNodes), 16);
            if (s_nodes == null || !DefenderDamageCompositor.Initialize(width, height)) return false;
            for (int index = 0; index < MaximumNodes; index++) s_nodes[index] = default;
            s_count = 0;
            s_buildGeneration = 1;
            s_generation = 1;
            s_focused = 0;
            s_hovered = 0;
            s_captured = 0;
            s_modalRoot = 0;
            s_displayWidth = width;
            s_displayHeight = height;
            DefenderTypographyRuntime.Initialize();
            return true;
        }

        internal static bool Ready => s_nodes != null;
        internal static int NodeCount => s_count;
        internal static uint Generation => s_generation;
        internal static uint FocusedNodeId => s_focused;
        internal static uint HoveredNodeId => s_hovered;
        internal static uint CapturedNodeId => s_captured;

        internal static void BeginBuild()
        {
            s_buildGeneration++;
            if (s_buildGeneration == 0) s_buildGeneration = 1;
        }

        internal static void EndBuild()
        {
            int index = 0;
            while (index < s_count)
            {
                DefenderUiNode* node = &s_nodes[index];
                if (node->GenerationSeen == s_buildGeneration) { index++; continue; }
                uint removed = node->Id;
                int last = s_count - 1;
                s_nodes[index] = s_nodes[last];
                s_nodes[last] = default;
                s_count--;
                if (s_focused == removed) s_focused = 0;
                if (s_hovered == removed) s_hovered = 0;
                if (s_captured == removed) s_captured = 0;
                if (s_modalRoot == removed) s_modalRoot = 0;
            }
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }

        internal static bool EnsureNode(uint id, uint parentId, DefenderUiRole role, int zOrder,
            DefenderUiRect bounds, ushort flags, string name, string value = null)
        {
            if (id == 0 || s_nodes == null) return false;
            DefenderUiNode* node = Find(id);
            if (node == null)
            {
                if (s_count >= MaximumNodes) return false;
                node = &s_nodes[s_count++];
                *node = default;
                node->Id = id;
            }
            node->ParentId = parentId;
            node->Role = role;
            node->ZOrder = zOrder;
            node->Bounds = Clip(bounds);
            node->Flags = flags;
            if (s_focused == id) node->Flags |= UiFlagFocused;
            if (s_hovered == id) node->Flags |= UiFlagHovered;
            node->GenerationSeen = s_buildGeneration;
            CopyText(node->Name, 64, name);
            CopyText(node->Value, 64, value);
            return true;
        }

        internal static void SetModalRoot(uint id) => s_modalRoot = id;

        internal static uint HitTest(int x, int y)
        {
            DefenderUiNode* best = null;
            for (int index = 0; index < s_count; index++)
            {
                DefenderUiNode* node = &s_nodes[index];
                if ((node->Flags & UiFlagVisible) == 0 || (node->Flags & UiFlagEnabled) == 0) continue;
                if (s_modalRoot != 0 && node->Id != s_modalRoot && !IsDescendant(node->Id, s_modalRoot)) continue;
                DefenderUiRect bounds = node->Bounds;
                if (x < bounds.X || y < bounds.Y || x >= bounds.X + bounds.Width || y >= bounds.Y + bounds.Height) continue;
                if (best == null || node->ZOrder >= best->ZOrder) best = node;
            }
            return best == null ? 0U : best->Id;
        }

        internal static void UpdatePointer(int x, int y, bool pressed, bool released)
        {
            uint hit = s_captured != 0 ? s_captured : HitTest(x, y);
            if (hit != s_hovered)
            {
                DefenderUiNode* old = Find(s_hovered);
                DefenderUiNode* next = Find(hit);
                if (old != null) { old->Flags &= unchecked((ushort)~UiFlagHovered); DefenderDamageCompositor.Invalidate(old->Bounds.X, old->Bounds.Y, old->Bounds.Width, old->Bounds.Height); }
                if (next != null) { next->Flags |= UiFlagHovered; DefenderDamageCompositor.Invalidate(next->Bounds.X, next->Bounds.Y, next->Bounds.Width, next->Bounds.Height); }
                s_hovered = hit;
            }
            if (pressed && hit != 0)
            {
                DefenderUiNode* node = Find(hit);
                if (node != null)
                {
                    node->Flags |= UiFlagPressed;
                    if ((node->Flags & UiFlagFocusable) != 0) Focus(hit);
                    s_captured = hit;
                }
            }
            if (released && s_captured != 0)
            {
                DefenderUiNode* node = Find(s_captured);
                if (node != null)
                {
                    node->Flags &= unchecked((ushort)~UiFlagPressed);
                    DefenderDamageCompositor.Invalidate(node->Bounds.X, node->Bounds.Y, node->Bounds.Width, node->Bounds.Height);
                }
                s_captured = 0;
            }
        }

        internal static bool Focus(uint id)
        {
            DefenderUiNode* next = Find(id);
            if (next == null || (next->Flags & UiFlagFocusable) == 0 || (next->Flags & UiFlagEnabled) == 0) return false;
            DefenderUiNode* previous = Find(s_focused);
            if (previous != null)
            {
                previous->Flags &= unchecked((ushort)~UiFlagFocused);
                DefenderDamageCompositor.Invalidate(previous->Bounds.X, previous->Bounds.Y,
                    previous->Bounds.Width, previous->Bounds.Height);
            }
            s_focused = id;
            next->Flags |= UiFlagFocused;
            DefenderDamageCompositor.Invalidate(next->Bounds.X, next->Bounds.Y, next->Bounds.Width, next->Bounds.Height);
            return true;
        }

        internal static uint FocusNext(bool reverse)
        {
            DefenderUiNode* selected = null;
            int selectedOrder = reverse ? int.MinValue : int.MaxValue;
            DefenderUiNode* wrap = null;
            int wrapOrder = reverse ? int.MinValue : int.MaxValue;
            DefenderUiNode* current = Find(s_focused);
            int currentOrder = current == null ? (reverse ? int.MaxValue : int.MinValue) : current->ZOrder;
            for (int index = 0; index < s_count; index++)
            {
                DefenderUiNode* node = &s_nodes[index];
                if ((node->Flags & (UiFlagVisible | UiFlagEnabled | UiFlagFocusable)) !=
                    (UiFlagVisible | UiFlagEnabled | UiFlagFocusable)) continue;
                if (s_modalRoot != 0 && node->Id != s_modalRoot && !IsDescendant(node->Id, s_modalRoot)) continue;
                int order = node->ZOrder;
                if (!reverse)
                {
                    if (order > currentOrder && order < selectedOrder) { selected = node; selectedOrder = order; }
                    if (wrap == null || order < wrapOrder) { wrap = node; wrapOrder = order; }
                }
                else
                {
                    if (order < currentOrder && order > selectedOrder) { selected = node; selectedOrder = order; }
                    if (wrap == null || order > wrapOrder) { wrap = node; wrapOrder = order; }
                }
            }
            if (selected == null) selected = wrap;
            if (selected == null) return 0;
            Focus(selected->Id);
            return selected->Id;
        }

        internal static int ExportAccessibility(DefenderAccessibilityExportNode* destination, int capacity)
        {
            if (destination == null || capacity <= 0) return 0;
            int count = s_count < capacity ? s_count : capacity;
            for (int index = 0; index < count; index++)
            {
                DefenderUiNode* source = &s_nodes[index];
                DefenderAccessibilityExportNode* target = &destination[index];
                *target = default;
                target->Id = source->Id;
                target->ParentId = source->ParentId;
                target->Role = source->Role;
                target->State = (byte)(source->Flags & 0xFF);
                target->Bounds = source->Bounds;
                CopyBytes(target->Name, source->Name, 64);
                CopyBytes(target->Value, source->Value, 64);
            }
            return count;
        }

        internal static void Resize(int width, int height)
        {
            s_displayWidth = width;
            s_displayHeight = height;
            DefenderDamageCompositor.Resize(width, height);
        }

        private static DefenderUiRect Clip(DefenderUiRect source)
        {
            int x = source.X;
            int y = source.Y;
            int width = source.Width;
            int height = source.Height;
            if (x < 0) { width += x; x = 0; }
            if (y < 0) { height += y; y = 0; }
            if (x + width > s_displayWidth) width = s_displayWidth - x;
            if (y + height > s_displayHeight) height = s_displayHeight - y;
            if (width < 0) width = 0;
            if (height < 0) height = 0;
            return new DefenderUiRect(x, y, width, height);
        }

        private static DefenderUiNode* Find(uint id)
        {
            if (id == 0 || s_nodes == null) return null;
            for (int index = 0; index < s_count; index++) if (s_nodes[index].Id == id) return &s_nodes[index];
            return null;
        }

        private static bool IsDescendant(uint id, uint ancestor)
        {
            uint cursor = id;
            for (int depth = 0; depth < 16 && cursor != 0; depth++)
            {
                DefenderUiNode* node = Find(cursor);
                if (node == null) return false;
                if (node->ParentId == ancestor) return true;
                cursor = node->ParentId;
            }
            return false;
        }

        private static void CopyText(byte* destination, int capacity, string value)
        {
            if (destination == null || capacity <= 0) return;
            int position = 0;
            if (value != null)
            {
                fixed (char* characters = value)
                {
                    int length = value.Length;
                    if (length < 0) length = 0;
                    for (int index = 0; index < length && position < capacity - 1; index++)
                    {
                        char character = characters[index];
                        destination[position++] = character <= 0x7E ? (byte)character : (byte)'?';
                    }
                }
            }
            destination[position] = 0;
            for (int index = position + 1; index < capacity; index++) destination[index] = 0;
        }

        private static void CopyBytes(byte* destination, byte* source, int length)
        {
            for (int index = 0; index < length; index++) destination[index] = source[index];
        }
    }

    private static long QueryRetainedUiStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || capacity < (ulong)sizeof(DefenderUiStatusInfo)) return -28;
        DefenderUiStatusInfo status = default;
        status.Version = 1;
        status.NodeCount = (uint)DefenderRetainedUiRuntime.NodeCount;
        status.FocusedNodeId = DefenderRetainedUiRuntime.FocusedNodeId;
        status.HoveredNodeId = DefenderRetainedUiRuntime.HoveredNodeId;
        status.CapturedNodeId = DefenderRetainedUiRuntime.CapturedNodeId;
        status.DamageRegionCount = (uint)DefenderDamageCompositor.RegionCount;
        status.DpiPercent = (uint)DefenderDpiRuntime.AppliedPercent;
        status.Flags = (DefenderRetainedUiRuntime.Ready ? 1U : 0U) |
            (DefenderTypographyRuntime.Ready ? 2U : 0U) |
            (DefenderAccessibilityRuntime.HighContrast ? 4U : 0U) |
            (DefenderAccessibilityRuntime.ReducedMotion ? 8U : 0U) |
            (DefenderAccessibilityRuntime.LargePointer ? 16U : 0U) |
            (DefenderAccessibilityRuntime.StickyKeys ? 32U : 0U) |
            (DefenderDpiRuntime.Percent != DefenderDpiRuntime.AppliedPercent ? 64U : 0U);
        status.FramesPublished = DefenderDamageCompositor.FramesPublished;
        status.FullFramesPublished = DefenderDamageCompositor.FullFramesPublished;
        status.DamagedPixelsPublished = DefenderDamageCompositor.DamagedPixelsPublished;
        status.ScreenPixelsPublished = DefenderDamageCompositor.ScreenPixelsPublished;
        return UserMemoryAccess.CopyToUser(process, destination, &status, (nuint)sizeof(DefenderUiStatusInfo))
            ? sizeof(DefenderUiStatusInfo) : -14;
    }

    private static long ExportAccessibilityTree(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || capacity < (ulong)sizeof(DefenderAccessibilityExportNode)) return -28;
        int maximum = (int)(capacity / (ulong)sizeof(DefenderAccessibilityExportNode));
        if (maximum > 128) maximum = 128;
        DefenderAccessibilityExportNode* nodes = stackalloc DefenderAccessibilityExportNode[128];
        int count = DefenderRetainedUiRuntime.ExportAccessibility(nodes, maximum);
        nuint bytes = (nuint)(count * sizeof(DefenderAccessibilityExportNode));
        return UserMemoryAccess.CopyToUser(process, destination, nodes, bytes) ? (long)bytes : -14;
    }
}
