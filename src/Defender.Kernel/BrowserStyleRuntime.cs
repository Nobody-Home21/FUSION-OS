using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct BrowserComputedStyle
{
    internal uint Foreground;
    internal uint Background;
    internal BrowserDocumentRunFlags Flags;
    internal byte Hidden;
    internal byte Indent;
    internal byte ForegroundSet;
    internal byte BackgroundSet;
    internal ushort Width;
    internal ushort Height;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BrowserCssRule
{
    internal byte Used;
    internal byte Hidden;
    internal byte Indent;
    internal byte ForegroundSet;
    internal byte BackgroundSet;
    internal byte Reserved;
    internal ushort Width;
    internal ushort Height;
    internal uint Foreground;
    internal uint Background;
    internal BrowserDocumentRunFlags AddFlags;
    internal fixed byte Selector[64];
    internal int SelectorLength;
}

internal static unsafe class BrowserStyleRuntime
{
    private const int MaximumRules = 128;
    private static BrowserCssRule* s_rules;
    private static int s_ruleCount;
    private static bool s_initialized;

    internal static BrowserComputedStyle DefaultStyle
    {
        get
        {
            BrowserComputedStyle style = default;
            style.Foreground = 0x00181818U;
            style.Background = 0x00FFFFFFU;
            return style;
        }
    }

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_rules = (BrowserCssRule*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumRules * sizeof(BrowserCssRule)), 16);
        if (s_rules == null) return false;
        s_initialized = true;
        Reset();
        return true;
    }

    internal static void Reset()
    {
        s_ruleCount = 0;
        if (s_rules == null) return;
        byte* bytes = (byte*)s_rules;
        int length = MaximumRules * sizeof(BrowserCssRule);
        for (int index = 0; index < length; index++) bytes[index] = 0;
    }

    internal static void ParseDocumentStyles(byte* html, int length)
    {
        if ((!s_initialized && !Initialize()) || html == null || length <= 0) return;
        Reset();
        int index = 0;
        while (index + 7 < length && s_ruleCount < MaximumRules)
        {
            int styleStart = FindInsensitive(html, length, index, "<style");
            if (styleStart < 0) break;
            int openEnd = styleStart + 6;
            while (openEnd < length && html[openEnd] != (byte)'>') openEnd++;
            if (openEnd >= length) break;
            int close = FindInsensitive(html, length, openEnd + 1, "</style");
            if (close < 0) break;
            ParseStyleSheet(html + openEnd + 1, close - openEnd - 1);
            index = close + 7;
        }
    }

    internal static BrowserComputedStyle Compute(byte* tagName, int tagNameLength,
        byte* tag, int tagLength, BrowserComputedStyle inherited)
    {
        BrowserComputedStyle result = inherited;
        if (tagName == null || tagNameLength <= 0 || tag == null || tagLength <= 0) return result;
        for (int index = 0; index < s_ruleCount; index++)
        {
            BrowserCssRule* rule = &s_rules[index];
            if (rule->Used == 0 || !Matches(rule, tagName, tagNameLength, tag, tagLength)) continue;
            ApplyRule(rule, ref result);
        }
        int styleLength;
        int styleOffset = FindAttributeValue(tag, tagLength, "style", out styleLength);
        if (styleOffset >= 0 && styleLength > 0)
            ParseDeclarations(tag + styleOffset, styleLength, ref result);
        return result;
    }

    private static void ParseStyleSheet(byte* css, int length)
    {
        int cursor = 0;
        while (cursor < length && s_ruleCount < MaximumRules)
        {
            SkipWhitespaceAndComments(css, length, ref cursor);
            int selectorStart = cursor;
            while (cursor < length && css[cursor] != (byte)'{') cursor++;
            if (cursor >= length) break;
            int selectorEnd = cursor++;
            int declarationStart = cursor;
            int depth = 1;
            while (cursor < length && depth > 0)
            {
                if (css[cursor] == (byte)'{') depth++;
                else if (css[cursor] == (byte)'}') depth--;
                cursor++;
            }
            if (depth != 0) break;
            int declarationLength = cursor - 1 - declarationStart;
            int segment = selectorStart;
            while (segment < selectorEnd && s_ruleCount < MaximumRules)
            {
                int comma = segment;
                while (comma < selectorEnd && css[comma] != (byte)',') comma++;
                AddRule(css + segment, comma - segment, css + declarationStart, declarationLength);
                segment = comma + 1;
            }
        }
    }

    private static void AddRule(byte* selector, int selectorLength, byte* declarations, int declarationLength)
    {
        Trim(selector, ref selectorLength, out int selectorOffset);
        selector += selectorOffset;
        if (selectorLength <= 0 || selectorLength >= 64 || selector[0] == (byte)'@') return;
        int lastSpace = -1;
        for (int index = 0; index < selectorLength; index++)
            if (IsWhitespace(selector[index]) || selector[index] == (byte)'>') lastSpace = index;
        if (lastSpace >= 0)
        {
            selector += lastSpace + 1;
            selectorLength -= lastSpace + 1;
            Trim(selector, ref selectorLength, out selectorOffset);
            selector += selectorOffset;
        }
        if (selectorLength <= 0 || selectorLength >= 64) return;

        BrowserCssRule* rule = &s_rules[s_ruleCount];
        *rule = default;
        byte* target = rule->Selector;
        for (int index = 0; index < selectorLength; index++) target[index] = ToLower(selector[index]);
        target[selectorLength] = 0;
        rule->SelectorLength = selectorLength;
        BrowserComputedStyle style = default;
        ParseDeclarations(declarations, declarationLength, ref style);
        rule->Foreground = style.Foreground;
        rule->Background = style.Background;
        rule->ForegroundSet = style.ForegroundSet;
        rule->BackgroundSet = style.BackgroundSet;
        rule->AddFlags = style.Flags;
        rule->Hidden = style.Hidden;
        rule->Indent = style.Indent;
        rule->Width = style.Width;
        rule->Height = style.Height;
        rule->Used = 1;
        s_ruleCount++;
    }

    private static void ApplyRule(BrowserCssRule* rule, ref BrowserComputedStyle style)
    {
        if (rule->ForegroundSet != 0) { style.Foreground = rule->Foreground; style.ForegroundSet = 1; }
        if (rule->BackgroundSet != 0) { style.Background = rule->Background; style.BackgroundSet = 1; }
        style.Flags |= rule->AddFlags;
        if (rule->Hidden != 0) style.Hidden = 1;
        if (rule->Indent != 0) style.Indent = rule->Indent;
        if (rule->Width != 0) style.Width = rule->Width;
        if (rule->Height != 0) style.Height = rule->Height;
    }

    private static bool Matches(BrowserCssRule* rule, byte* tagName, int tagNameLength,
        byte* tag, int tagLength)
    {
        byte* selector = rule->Selector;
        int length = rule->SelectorLength;
        if (length <= 0) return false;
        int hash = -1;
        int dot = -1;
        for (int index = 0; index < length; index++)
        {
            if (selector[index] == (byte)'#' && hash < 0) hash = index;
            else if (selector[index] == (byte)'.' && dot < 0) dot = index;
        }
        int tagPartLength = length;
        if (hash >= 0 && hash < tagPartLength) tagPartLength = hash;
        if (dot >= 0 && dot < tagPartLength) tagPartLength = dot;
        if (tagPartLength > 0 && !(tagPartLength == 1 && selector[0] == (byte)'*'))
        {
            if (tagPartLength != tagNameLength) return false;
            for (int index = 0; index < tagPartLength; index++)
                if (selector[index] != ToLower(tagName[index])) return false;
        }
        if (hash >= 0)
        {
            int end = dot > hash ? dot : length;
            if (!AttributeEquals(tag, tagLength, "id", selector + hash + 1, end - hash - 1)) return false;
        }
        if (dot >= 0)
        {
            int end = hash > dot ? hash : length;
            if (!AttributeContainsToken(tag, tagLength, "class", selector + dot + 1, end - dot - 1)) return false;
        }
        return true;
    }

    private static void ParseDeclarations(byte* declarations, int length, ref BrowserComputedStyle style)
    {
        if (declarations == null || length <= 0) return;
        int cursor = 0;
        while (cursor < length)
        {
            while (cursor < length && (IsWhitespace(declarations[cursor]) || declarations[cursor] == (byte)';')) cursor++;
            int nameStart = cursor;
            while (cursor < length && declarations[cursor] != (byte)':' && declarations[cursor] != (byte)';') cursor++;
            if (cursor >= length || declarations[cursor] != (byte)':') { cursor++; continue; }
            int nameLength = cursor - nameStart;
            cursor++;
            int valueStart = cursor;
            while (cursor < length && declarations[cursor] != (byte)';' && declarations[cursor] != (byte)'}') cursor++;
            int valueLength = cursor - valueStart;
            Trim(declarations + nameStart, ref nameLength, out int nameOffset);
            Trim(declarations + valueStart, ref valueLength, out int valueOffset);
            byte* name = declarations + nameStart + nameOffset;
            byte* value = declarations + valueStart + valueOffset;
            if (EqualsInsensitive(name, nameLength, "color"))
            {
                uint color = ParseColor(value, valueLength);
                if (color != 0) { style.Foreground = color; style.ForegroundSet = 1; }
            }
            else if (EqualsInsensitive(name, nameLength, "background") ||
                EqualsInsensitive(name, nameLength, "background-color"))
            {
                uint color = ParseColor(value, valueLength);
                if (color != 0) { style.Background = color; style.BackgroundSet = 1; }
            }
            else if (EqualsInsensitive(name, nameLength, "font-weight") &&
                (ContainsInsensitive(value, valueLength, "bold") || ParsePositive(value, valueLength) >= 600))
                style.Flags |= BrowserDocumentRunFlags.Bold;
            else if (EqualsInsensitive(name, nameLength, "font-style") && ContainsInsensitive(value, valueLength, "italic"))
                style.Flags |= BrowserDocumentRunFlags.Italic;
            else if (EqualsInsensitive(name, nameLength, "text-decoration") && ContainsInsensitive(value, valueLength, "underline"))
                style.Flags |= BrowserDocumentRunFlags.Underline;
            else if (EqualsInsensitive(name, nameLength, "white-space") &&
                (ContainsInsensitive(value, valueLength, "pre") || ContainsInsensitive(value, valueLength, "break-spaces")))
                style.Flags |= BrowserDocumentRunFlags.Preformatted;
            else if ((EqualsInsensitive(name, nameLength, "display") && ContainsInsensitive(value, valueLength, "none")) ||
                (EqualsInsensitive(name, nameLength, "visibility") && ContainsInsensitive(value, valueLength, "hidden")))
                style.Hidden = 1;
            else if (EqualsInsensitive(name, nameLength, "margin-left") || EqualsInsensitive(name, nameLength, "padding-left"))
            {
                int pixels = ParsePositive(value, valueLength);
                int indent = pixels / 14;
                if (indent > 12) indent = 12;
                if (indent > style.Indent) style.Indent = (byte)indent;
            }
            else if (EqualsInsensitive(name, nameLength, "width"))
            {
                int pixels = ParsePositive(value, valueLength);
                if (pixels > 0 && pixels < 4096) style.Width = (ushort)pixels;
            }
            else if (EqualsInsensitive(name, nameLength, "height"))
            {
                int pixels = ParsePositive(value, valueLength);
                if (pixels > 0 && pixels < 4096) style.Height = (ushort)pixels;
            }
            if (cursor < length) cursor++;
        }
    }

    private static uint ParseColor(byte* value, int length)
    {
        if (value == null || length <= 0) return 0;
        if (value[0] == (byte)'#')
        {
            if (length == 4)
            {
                int r = Hex(value[1]); int g = Hex(value[2]); int b = Hex(value[3]);
                if (r < 0 || g < 0 || b < 0) return 0;
                return (uint)((r * 17) << 16 | (g * 17) << 8 | b * 17);
            }
            if (length >= 7)
            {
                int r1 = Hex(value[1]); int r2 = Hex(value[2]); int g1 = Hex(value[3]);
                int g2 = Hex(value[4]); int b1 = Hex(value[5]); int b2 = Hex(value[6]);
                if (r1 < 0 || r2 < 0 || g1 < 0 || g2 < 0 || b1 < 0 || b2 < 0) return 0;
                return (uint)(((r1 << 4 | r2) << 16) | ((g1 << 4 | g2) << 8) | (b1 << 4 | b2));
            }
        }
        if (EqualsInsensitive(value, length, "black")) return 0x00010101U;
        if (EqualsInsensitive(value, length, "white")) return 0x00FFFFFFU;
        if (EqualsInsensitive(value, length, "red")) return 0x00FF0000U;
        if (EqualsInsensitive(value, length, "green")) return 0x00008000U;
        if (EqualsInsensitive(value, length, "blue")) return 0x000000FFU;
        if (EqualsInsensitive(value, length, "gray") || EqualsInsensitive(value, length, "grey")) return 0x00808080U;
        if (EqualsInsensitive(value, length, "navy")) return 0x00000080U;
        if (EqualsInsensitive(value, length, "teal")) return 0x00008080U;
        if (EqualsInsensitive(value, length, "maroon")) return 0x00800000U;
        if (EqualsInsensitive(value, length, "yellow")) return 0x00FFFF00U;
        return 0;
    }

    private static bool AttributeEquals(byte* tag, int tagLength, string name, byte* expected, int expectedLength)
    {
        int length;
        int offset = FindAttributeValue(tag, tagLength, name, out length);
        if (offset < 0 || length != expectedLength) return false;
        for (int index = 0; index < length; index++)
            if (ToLower(tag[offset + index]) != ToLower(expected[index])) return false;
        return true;
    }

    private static bool AttributeContainsToken(byte* tag, int tagLength, string name, byte* expected, int expectedLength)
    {
        int length;
        int offset = FindAttributeValue(tag, tagLength, name, out length);
        if (offset < 0 || expectedLength <= 0) return false;
        int cursor = 0;
        while (cursor < length)
        {
            while (cursor < length && IsWhitespace(tag[offset + cursor])) cursor++;
            int start = cursor;
            while (cursor < length && !IsWhitespace(tag[offset + cursor])) cursor++;
            if (cursor - start == expectedLength)
            {
                bool equal = true;
                for (int index = 0; index < expectedLength; index++)
                    if (ToLower(tag[offset + start + index]) != ToLower(expected[index])) { equal = false; break; }
                if (equal) return true;
            }
        }
        return false;
    }

    private static int FindAttributeValue(byte* tag, int length, string name, out int valueLength)
    {
        valueLength = 0;
        if (tag == null || name == null) return -1;
        int cursor = 0;
        while (cursor < length)
        {
            while (cursor < length && IsWhitespace(tag[cursor])) cursor++;
            int keyStart = cursor;
            while (cursor < length && IsName(tag[cursor])) cursor++;
            int keyLength = cursor - keyStart;
            while (cursor < length && IsWhitespace(tag[cursor])) cursor++;
            if (cursor >= length || tag[cursor] != (byte)'=') { while (cursor < length && !IsWhitespace(tag[cursor])) cursor++; continue; }
            cursor++;
            while (cursor < length && IsWhitespace(tag[cursor])) cursor++;
            byte quote = 0;
            if (cursor < length && (tag[cursor] == (byte)'\'' || tag[cursor] == (byte)'\"')) quote = tag[cursor++];
            int valueStart = cursor;
            if (quote != 0) while (cursor < length && tag[cursor] != quote) cursor++;
            else while (cursor < length && !IsWhitespace(tag[cursor]) && tag[cursor] != (byte)'>') cursor++;
            int foundLength = cursor - valueStart;
            if (EqualsInsensitive(tag + keyStart, keyLength, name)) { valueLength = foundLength; return valueStart; }
            if (quote != 0 && cursor < length) cursor++;
        }
        return -1;
    }

    private static int FindInsensitive(byte* data, int length, int start, string literal)
    {
        for (int index = start; index + literal.Length <= length; index++)
            if (StartsInsensitive(data + index, length - index, literal)) return index;
        return -1;
    }

    private static bool StartsInsensitive(byte* data, int length, string literal)
    {
        if (data == null || literal == null || length < literal.Length) return false;
        fixed (char* chars = literal)
            for (int index = 0; index < literal.Length; index++)
                if (ToLower(data[index]) != ToLower((byte)chars[index])) return false;
        return true;
    }

    private static bool EqualsInsensitive(byte* data, int length, string literal) =>
        literal != null && length == literal.Length && StartsInsensitive(data, length, literal);

    private static bool ContainsInsensitive(byte* data, int length, string literal) =>
        FindInsensitive(data, length, 0, literal) >= 0;

    private static void SkipWhitespaceAndComments(byte* data, int length, ref int cursor)
    {
        while (cursor < length)
        {
            while (cursor < length && IsWhitespace(data[cursor])) cursor++;
            if (cursor + 3 < length && data[cursor] == (byte)'/' && data[cursor + 1] == (byte)'*')
            {
                cursor += 2;
                while (cursor + 1 < length && !(data[cursor] == (byte)'*' && data[cursor + 1] == (byte)'/')) cursor++;
                if (cursor + 1 < length) cursor += 2;
                continue;
            }
            break;
        }
    }

    private static void Trim(byte* data, ref int length, out int offset)
    {
        offset = 0;
        while (offset < length && IsWhitespace(data[offset])) offset++;
        while (length > offset && IsWhitespace(data[length - 1])) length--;
        length -= offset;
    }

    private static int ParsePositive(byte* value, int length)
    {
        int result = 0;
        int digits = 0;
        for (int index = 0; index < length; index++)
        {
            byte ch = value[index];
            if (ch >= (byte)'0' && ch <= (byte)'9')
            {
                if (result > 100000) return result;
                result = result * 10 + ch - (byte)'0';
                digits++;
            }
            else if (digits > 0) break;
        }
        return digits == 0 ? 0 : result;
    }

    private static int Hex(byte value)
    {
        if (value >= (byte)'0' && value <= (byte)'9') return value - (byte)'0';
        value = ToLower(value);
        if (value >= (byte)'a' && value <= (byte)'f') return value - (byte)'a' + 10;
        return -1;
    }

    private static byte ToLower(byte value) =>
        value >= (byte)'A' && value <= (byte)'Z' ? (byte)(value + 32) : value;

    private static bool IsWhitespace(byte value) =>
        value == (byte)' ' || value == (byte)'\t' || value == (byte)'\r' || value == (byte)'\n' || value == (byte)'\f';

    private static bool IsName(byte value) =>
        (value >= (byte)'a' && value <= (byte)'z') || (value >= (byte)'A' && value <= (byte)'Z') ||
        (value >= (byte)'0' && value <= (byte)'9') || value == (byte)'-' || value == (byte)'_' ||
        value == (byte)':' || value == (byte)'.';
}
