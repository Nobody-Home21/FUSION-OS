using System;
using System.Runtime.InteropServices;

internal enum BrowserDocumentRunKind : byte
{
    Text = 0,
    Heading1 = 1,
    Heading2 = 2,
    Heading3 = 3,
    Link = 4,
    ListItem = 5,
    Quote = 6,
    Code = 7,
    Rule = 8,
    Image = 9,
    Input = 10,
    Button = 11,
    Break = 12
}

[Flags]
internal enum BrowserDocumentRunFlags : byte
{
    None = 0,
    Bold = 1,
    Italic = 2,
    Underline = 4,
    Preformatted = 8
}

[StructLayout(LayoutKind.Sequential)]
internal struct BrowserDocumentRun
{
    internal int TextOffset;
    internal int TextLength;
    internal int HrefOffset;
    internal int HrefLength;
    internal BrowserDocumentRunKind Kind;
    internal BrowserDocumentRunFlags Flags;
    internal byte Indent;
    internal byte Reserved;
    internal ushort Width;
    internal ushort Height;
    internal uint Foreground;
    internal uint Background;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BrowserDocumentLinkHit
{
    internal int X;
    internal int Y;
    internal int Width;
    internal int Height;
    internal int HrefOffset;
    internal int HrefLength;
}

internal static unsafe class BrowserDocumentRuntime
{
    private const int TextArenaCapacity = 128 * 1024;
    private const int HrefArenaCapacity = 24 * 1024;
    private const int MaximumRuns = 1536;
    private const int MaximumLinkHits = 192;
    private const int MaximumTagScan = 4096;
    private const int MaximumStyleDepth = 64;

    private static byte* s_textArena;
    private static byte* s_hrefArena;
    private static BrowserDocumentRun* s_runs;
    private static BrowserDocumentLinkHit* s_linkHits;
    private static BrowserComputedStyle* s_styleStack;
    private static int s_textUsed;
    private static int s_hrefUsed;
    private static int s_runCount;
    private static int s_linkHitCount;
    private static bool s_initialized;

    private static int s_currentStart;
    private static int s_currentLength;
    private static BrowserDocumentRunKind s_currentKind;
    private static BrowserDocumentRunFlags s_currentFlags;
    private static byte s_currentIndent;
    private static int s_currentHrefOffset;
    private static int s_currentHrefLength;
    private static bool s_pendingSpace;
    private static bool s_preformatted;
    private static int s_boldDepth;
    private static int s_italicDepth;
    private static int s_quoteDepth;
    private static int s_listDepth;
    private static int s_headingLevel;
    private static int s_linkDepth;
    private static int s_buttonDepth;
    private static int s_codeDepth;
    private static int s_listItemDepth;
    private static int s_imageOrdinal;
    private static int s_styleDepth;

    internal static int RunCount => s_runCount;
    internal static bool HasDocument => s_runCount > 0;

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_textArena = (byte*)Kernel.AllocateKernelMemory(TextArenaCapacity, 16);
        s_hrefArena = (byte*)Kernel.AllocateKernelMemory(HrefArenaCapacity, 16);
        s_runs = (BrowserDocumentRun*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumRuns * sizeof(BrowserDocumentRun)), 16);
        s_linkHits = (BrowserDocumentLinkHit*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumLinkHits * sizeof(BrowserDocumentLinkHit)), 16);
        s_styleStack = (BrowserComputedStyle*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumStyleDepth * sizeof(BrowserComputedStyle)), 16);
        if (s_textArena == null || s_hrefArena == null || s_runs == null || s_linkHits == null ||
            s_styleStack == null || !BrowserStyleRuntime.Initialize()) return false;
        s_initialized = true;
        Reset();
        return true;
    }

    internal static void Reset()
    {
        s_textUsed = 0;
        s_hrefUsed = 0;
        s_runCount = 0;
        s_linkHitCount = 0;
        s_currentStart = 0;
        s_currentLength = 0;
        s_currentKind = BrowserDocumentRunKind.Text;
        s_currentFlags = BrowserDocumentRunFlags.None;
        s_currentIndent = 0;
        s_currentHrefOffset = 0;
        s_currentHrefLength = 0;
        s_pendingSpace = false;
        s_preformatted = false;
        s_boldDepth = 0;
        s_italicDepth = 0;
        s_quoteDepth = 0;
        s_listDepth = 0;
        s_headingLevel = 0;
        s_linkDepth = 0;
        s_buttonDepth = 0;
        s_codeDepth = 0;
        s_listItemDepth = 0;
        s_imageOrdinal = 0;
        s_styleDepth = 0;
        BrowserStyleRuntime.Reset();
        if (s_styleStack != null) s_styleStack[0] = BrowserStyleRuntime.DefaultStyle;
        if (s_textArena != null) s_textArena[0] = 0;
        if (s_hrefArena != null) s_hrefArena[0] = 0;
    }

    internal static bool Parse(byte* html, int length)
    {
        if (!s_initialized && !Initialize()) return false;
        Reset();
        if (html == null || length <= 0) return false;
        BrowserStyleRuntime.ParseDocumentStyles(html, length);
        if (s_styleStack != null) s_styleStack[0] = BrowserStyleRuntime.DefaultStyle;

        int index = 0;
        while (index < length && s_runCount < MaximumRuns)
        {
            byte value = html[index];
            if (value == (byte)'<')
            {
                if (StartsWithInsensitive(html + index, length - index, "<!--"))
                {
                    int commentEnd = FindLiteralInsensitive(html, length, index + 4, "-->");
                    index = commentEnd < 0 ? length : commentEnd + 3;
                    continue;
                }

                int tagEnd = index + 1;
                int scanLimit = index + MaximumTagScan;
                if (scanLimit > length) scanLimit = length;
                while (tagEnd < scanLimit && html[tagEnd] != (byte)'>') tagEnd++;
                if (tagEnd >= length || html[tagEnd] != (byte)'>')
                {
                    AppendVisibleByte((byte)'<');
                    index++;
                    continue;
                }

                int cursor = index + 1;
                while (cursor < tagEnd && IsWhitespace(html[cursor])) cursor++;
                bool closing = cursor < tagEnd && html[cursor] == (byte)'/';
                if (closing) cursor++;
                while (cursor < tagEnd && IsWhitespace(html[cursor])) cursor++;
                int nameStart = cursor;
                while (cursor < tagEnd && IsTagNameByte(html[cursor])) cursor++;
                int nameLength = cursor - nameStart;
                if (nameLength <= 0)
                {
                    index = tagEnd + 1;
                    continue;
                }

                if (!closing && IsHiddenElement(html + index + 1, tagEnd - index - 1))
                {
                    FlushCurrent();
                    if (IsVoidTag(html + nameStart, nameLength))
                    {
                        index = tagEnd + 1;
                        continue;
                    }
                    int hiddenClose = FindClosingTag(html, length, tagEnd + 1, html + nameStart, nameLength);
                    if (hiddenClose < 0) { index = tagEnd + 1; continue; }
                    int hiddenEnd = hiddenClose;
                    while (hiddenEnd < length && html[hiddenEnd] != (byte)'>') hiddenEnd++;
                    index = hiddenEnd < length ? hiddenEnd + 1 : length;
                    continue;
                }

                if (!closing && (TagEquals(html + nameStart, nameLength, "script") ||
                    TagEquals(html + nameStart, nameLength, "style") ||
                    TagEquals(html + nameStart, nameLength, "template") ||
                    TagEquals(html + nameStart, nameLength, "noscript") ||
                    TagEquals(html + nameStart, nameLength, "svg") ||
                    TagEquals(html + nameStart, nameLength, "canvas")))
                {
                    FlushCurrent();
                    int closeStart = FindClosingTag(html, length, tagEnd + 1, html + nameStart, nameLength);
                    if (closeStart < 0) { index = length; continue; }
                    int closeEnd = closeStart;
                    while (closeEnd < length && html[closeEnd] != (byte)'>') closeEnd++;
                    index = closeEnd < length ? closeEnd + 1 : length;
                    continue;
                }

                if (!closing && TagEquals(html + nameStart, nameLength, "head"))
                {
                    FlushCurrent();
                    int closeStart = FindLiteralInsensitive(html, length, tagEnd + 1, "</head");
                    if (closeStart < 0) { index = tagEnd + 1; continue; }
                    int closeEnd = closeStart;
                    while (closeEnd < length && html[closeEnd] != (byte)'>') closeEnd++;
                    index = closeEnd < length ? closeEnd + 1 : length;
                    continue;
                }

                FlushCurrent();
                bool voidTag = IsVoidTag(html + nameStart, nameLength);
                if (!closing)
                {
                    BrowserComputedStyle computed = BrowserStyleRuntime.Compute(html + nameStart,
                        nameLength, html + index + 1, tagEnd - index - 1, CurrentStyle());
                    if (computed.Hidden != 0)
                    {
                        FlushCurrent();
                        if (voidTag) { index = tagEnd + 1; continue; }
                        int hiddenClose = FindClosingTag(html, length, tagEnd + 1,
                            html + nameStart, nameLength);
                        if (hiddenClose < 0) { index = tagEnd + 1; continue; }
                        int hiddenEnd = hiddenClose;
                        while (hiddenEnd < length && html[hiddenEnd] != (byte)'>') hiddenEnd++;
                        index = hiddenEnd < length ? hiddenEnd + 1 : length;
                        continue;
                    }
                    PushStyle(computed);
                }

                HandleTag(html, index, tagEnd, html + nameStart, nameLength, closing);
                if (closing || voidTag)
                {
                    PopStyle();
                    BeginCurrent();
                }
                index = tagEnd + 1;
                continue;
            }

            if (value == (byte)'&')
            {
                int consumed;
                uint decoded;
                if (TryDecodeEntity(html + index, length - index, out consumed, out decoded))
                {
                    AppendCodePoint(decoded);
                    index += consumed;
                    continue;
                }
            }

            if (value < 0x80)
            {
                AppendVisibleByte(value);
                index++;
                continue;
            }

            int utf8Consumed;
            uint codePoint;
            if (TryDecodeUtf8(html + index, length - index, out utf8Consumed, out codePoint))
            {
                AppendCodePoint(codePoint);
                index += utf8Consumed;
            }
            else
            {
                AppendVisibleByte((byte)'?');
                index++;
            }
        }

        FlushCurrent();
        TrimTrailingBreaks();
        return s_runCount > 0;
    }

    internal static bool TryGetRun(int index, out BrowserDocumentRun run)
    {
        run = default;
        if (s_runs == null || index < 0 || index >= s_runCount) return false;
        run = s_runs[index];
        return true;
    }

    internal static byte* GetTextPointer(int offset)
    {
        if (s_textArena == null || offset < 0 || offset >= s_textUsed) return null;
        return s_textArena + offset;
    }

    internal static byte* GetHrefPointer(int offset)
    {
        if (s_hrefArena == null || offset < 0 || offset >= s_hrefUsed) return null;
        return s_hrefArena + offset;
    }

    internal static void ResetLinkHitMap() => s_linkHitCount = 0;

    internal static void RegisterLinkHit(int x, int y, int width, int height, int hrefOffset, int hrefLength)
    {
        if (s_linkHits == null || s_linkHitCount >= MaximumLinkHits || width <= 0 || height <= 0 ||
            hrefLength <= 0 || hrefOffset < 0 || hrefOffset + hrefLength > s_hrefUsed) return;
        BrowserDocumentLinkHit* hit = &s_linkHits[s_linkHitCount++];
        hit->X = x;
        hit->Y = y;
        hit->Width = width;
        hit->Height = height;
        hit->HrefOffset = hrefOffset;
        hit->HrefLength = hrefLength;
    }

    internal static bool TryHitTestLink(int x, int y, out byte* href, out int hrefLength)
    {
        href = null;
        hrefLength = 0;
        if (s_linkHits == null) return false;
        for (int index = s_linkHitCount - 1; index >= 0; index--)
        {
            BrowserDocumentLinkHit* hit = &s_linkHits[index];
            if (x < hit->X || y < hit->Y || x >= hit->X + hit->Width || y >= hit->Y + hit->Height)
                continue;
            href = GetHrefPointer(hit->HrefOffset);
            hrefLength = hit->HrefLength;
            return href != null && hrefLength > 0;
        }
        return false;
    }

    private static void HandleTag(byte* html, int tagStart, int tagEnd, byte* name, int nameLength, bool closing)
    {
        if (TagEquals(name, nameLength, "br"))
        {
            FlushCurrent();
            AddBreak(1);
            return;
        }
        if (TagEquals(name, nameLength, "hr"))
        {
            FlushCurrent();
            AddRun(BrowserDocumentRunKind.Rule, BrowserDocumentRunFlags.None, 0, 0, 0, 0, 0);
            return;
        }

        if (TagEquals(name, nameLength, "b") || TagEquals(name, nameLength, "strong"))
        {
            FlushCurrent();
            if (closing) { if (s_boldDepth > 0) s_boldDepth--; }
            else s_boldDepth++;
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "i") || TagEquals(name, nameLength, "em"))
        {
            FlushCurrent();
            if (closing) { if (s_italicDepth > 0) s_italicDepth--; }
            else s_italicDepth++;
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "pre"))
        {
            FlushCurrent();
            s_preformatted = !closing;
            if (!closing) AddBreak(1);
            else AddBreak(1);
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "code"))
        {
            FlushCurrent();
            if (closing) { if (s_codeDepth > 0) s_codeDepth--; }
            else s_codeDepth++;
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "blockquote"))
        {
            FlushCurrent();
            if (closing) { if (s_quoteDepth > 0) s_quoteDepth--; AddBreak(1); }
            else { AddBreak(1); s_quoteDepth++; }
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "ul") || TagEquals(name, nameLength, "ol"))
        {
            FlushCurrent();
            if (closing) { if (s_listDepth > 0) s_listDepth--; AddBreak(1); }
            else { if (s_listDepth < 8) s_listDepth++; AddBreak(1); }
            BeginCurrent();
            return;
        }
        if (TagEquals(name, nameLength, "li"))
        {
            FlushCurrent();
            if (closing)
            {
                if (s_listItemDepth > 0) s_listItemDepth--;
                AddBreak(1);
            }
            else
            {
                AddBreak(1);
                s_listItemDepth++;
            }
            BeginCurrent();
            return;
        }

        if (IsHeadingTag(name, nameLength, out int headingLevel))
        {
            FlushCurrent();
            if (!closing) { AddBreak(headingLevel == 1 ? 2 : 1); s_headingLevel = headingLevel; }
            else { s_headingLevel = 0; AddBreak(headingLevel == 1 ? 2 : 1); }
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "a"))
        {
            FlushCurrent();
            if (closing)
            {
                if (s_linkDepth > 0) s_linkDepth--;
                s_currentHrefOffset = 0;
                s_currentHrefLength = 0;
            }
            else
            {
                int hrefLength;
                int hrefOffset = FindAttributeValue(html + tagStart + 1, tagEnd - tagStart - 1,
                    "href", out hrefLength);
                if (hrefOffset >= 0 && hrefLength > 0)
                {
                    s_currentHrefOffset = CopyHref(html + tagStart + 1 + hrefOffset, hrefLength);
                    s_currentHrefLength = s_currentHrefOffset >= 0 ? hrefLength : 0;
                    s_linkDepth++;
                }
            }
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "img") && !closing)
        {
            FlushCurrent();
            int altLength;
            int altOffset = FindAttributeValue(html + tagStart + 1, tagEnd - tagStart - 1,
                "alt", out altLength);
            int textOffset;
            int textLength;
            if (altOffset >= 0 && altLength > 0)
            {
                textOffset = CopyTextDecoded(html + tagStart + 1 + altOffset, altLength, out textLength);
            }
            else
            {
                textOffset = CopyLiteralText("IMAGE", out textLength);
            }
            int sourceLength;
            int sourceOffset = FindAttributeValue(html + tagStart + 1, tagEnd - tagStart - 1,
                "src", out sourceLength);
            int hrefOffset = sourceOffset >= 0 && sourceLength > 0
                ? CopyHref(html + tagStart + 1 + sourceOffset, sourceLength) : -1;
            AddRun(BrowserDocumentRunKind.Image, BrowserDocumentRunFlags.None,
                textOffset, textLength, hrefOffset < 0 ? 0 : hrefOffset,
                hrefOffset < 0 ? 0 : sourceLength, CurrentIndent());
            if (s_runCount > 0)
            {
                int ordinal = s_imageOrdinal++;
                s_runs[s_runCount - 1].Reserved = ordinal < 255 ? (byte)ordinal : (byte)255;
            }
            AddBreak(1);
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "input") && !closing)
        {
            FlushCurrent();
            int valueLength;
            int valueOffset = FindAttributeValue(html + tagStart + 1, tagEnd - tagStart - 1,
                "value", out valueLength);
            if (valueOffset < 0 || valueLength <= 0)
                valueOffset = FindAttributeValue(html + tagStart + 1, tagEnd - tagStart - 1,
                    "placeholder", out valueLength);
            int textOffset;
            int textLength;
            if (valueOffset >= 0 && valueLength > 0)
                textOffset = CopyTextDecoded(html + tagStart + 1 + valueOffset, valueLength, out textLength);
            else textOffset = CopyLiteralText("FORM FIELD", out textLength);
            AddRun(BrowserDocumentRunKind.Input, BrowserDocumentRunFlags.None,
                textOffset, textLength, 0, 0, CurrentIndent());
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "button"))
        {
            FlushCurrent();
            if (closing) { if (s_buttonDepth > 0) s_buttonDepth--; AddBreak(1); }
            else { s_buttonDepth++; s_currentKind = BrowserDocumentRunKind.Button; }
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "td") || TagEquals(name, nameLength, "th"))
        {
            FlushCurrent();
            if (closing)
            {
                int offset = CopyLiteralText(" | ", out int copied);
                AddRun(BrowserDocumentRunKind.Text, BrowserDocumentRunFlags.None,
                    offset, copied, 0, 0, CurrentIndent());
            }
            BeginCurrent();
            return;
        }

        if (TagEquals(name, nameLength, "tr"))
        {
            FlushCurrent();
            if (closing) AddBreak(1);
            BeginCurrent();
            return;
        }

        if (IsBlockTag(name, nameLength))
        {
            FlushCurrent();
            AddBreak(TagEquals(name, nameLength, "section") || TagEquals(name, nameLength, "article") ? 2 : 1);
            BeginCurrent();
        }
    }

    private static void BeginCurrent()
    {
        s_currentStart = s_textUsed;
        s_currentLength = 0;
        s_currentKind = CurrentSemanticKind();
        s_currentFlags = CurrentFlags();
        s_currentIndent = CurrentIndent();
        s_pendingSpace = false;
    }

    private static BrowserDocumentRunKind CurrentSemanticKind()
    {
        if (s_buttonDepth > 0) return BrowserDocumentRunKind.Button;
        if (s_linkDepth > 0) return BrowserDocumentRunKind.Link;
        if (s_codeDepth > 0) return BrowserDocumentRunKind.Code;
        if (s_listItemDepth > 0) return BrowserDocumentRunKind.ListItem;
        if (s_headingLevel == 1) return BrowserDocumentRunKind.Heading1;
        if (s_headingLevel == 2) return BrowserDocumentRunKind.Heading2;
        if (s_headingLevel >= 3) return BrowserDocumentRunKind.Heading3;
        if (s_quoteDepth > 0) return BrowserDocumentRunKind.Quote;
        return BrowserDocumentRunKind.Text;
    }

    private static BrowserDocumentRunFlags CurrentFlags()
    {
        BrowserDocumentRunFlags flags = BrowserDocumentRunFlags.None;
        if (s_boldDepth > 0 || s_headingLevel > 0) flags |= BrowserDocumentRunFlags.Bold;
        if (s_italicDepth > 0) flags |= BrowserDocumentRunFlags.Italic;
        if (s_linkDepth > 0) flags |= BrowserDocumentRunFlags.Underline;
        if (s_preformatted) flags |= BrowserDocumentRunFlags.Preformatted;
        flags |= CurrentStyle().Flags;
        return flags;
    }

    private static byte CurrentIndent()
    {
        int indent = s_listDepth + s_quoteDepth + CurrentStyle().Indent;
        if (indent > 12) indent = 12;
        return (byte)indent;
    }

    private static BrowserComputedStyle CurrentStyle()
    {
        if (s_styleStack == null || s_styleDepth < 0 || s_styleDepth >= MaximumStyleDepth)
            return BrowserStyleRuntime.DefaultStyle;
        return s_styleStack[s_styleDepth];
    }

    private static void PushStyle(BrowserComputedStyle style)
    {
        if (s_styleStack == null) return;
        if (s_styleDepth + 1 >= MaximumStyleDepth) return;
        s_styleDepth++;
        s_styleStack[s_styleDepth] = style;
    }

    private static void PopStyle()
    {
        if (s_styleDepth > 0) s_styleDepth--;
    }

    private static void AppendVisibleByte(byte value)
    {
        if (value == 0) return;
        if (!s_preformatted && IsWhitespace(value))
        {
            s_pendingSpace = s_currentLength > 0 || s_runCount > 0;
            return;
        }
        if (s_preformatted && value == (byte)'\r') return;
        if (s_pendingSpace && !s_preformatted)
        {
            if (s_textUsed < TextArenaCapacity - 1)
            {
                s_textArena[s_textUsed++] = (byte)' ';
                s_currentLength++;
            }
            s_pendingSpace = false;
        }
        if (s_textUsed >= TextArenaCapacity - 1) return;
        if (value == (byte)'\t' && s_preformatted)
        {
            for (int count = 0; count < 4 && s_textUsed < TextArenaCapacity - 1; count++)
            {
                s_textArena[s_textUsed++] = (byte)' ';
                s_currentLength++;
            }
            return;
        }
        if (value == (byte)'\n' && !s_preformatted)
        {
            s_pendingSpace = true;
            return;
        }
        s_textArena[s_textUsed++] = value >= 0x20 || value == (byte)'\n' ? value : (byte)' ';
        s_currentLength++;
    }

    private static void AppendCodePoint(uint codePoint)
    {
        if (codePoint == 0x00A0) { AppendVisibleByte((byte)' '); return; }
        if (codePoint == 0x2018 || codePoint == 0x2019) { AppendVisibleByte((byte)'\''); return; }
        if (codePoint == 0x201C || codePoint == 0x201D) { AppendVisibleByte((byte)'"'); return; }
        if (codePoint == 0x2013 || codePoint == 0x2014) { AppendVisibleByte((byte)'-'); return; }
        if (codePoint == 0x2022) { AppendVisibleByte((byte)'*'); return; }
        if (codePoint == 0x00A9) { AppendVisibleByte((byte)'('); AppendVisibleByte((byte)'C'); AppendVisibleByte((byte)')'); return; }
        if (codePoint == 0x00AE) { AppendVisibleByte((byte)'('); AppendVisibleByte((byte)'R'); AppendVisibleByte((byte)')'); return; }
        if (codePoint <= 0x7E) { AppendVisibleByte((byte)codePoint); return; }
        byte transliterated = TransliterateLatin(codePoint);
        AppendVisibleByte(transliterated == 0 ? (byte)'?' : transliterated);
    }

    private static byte TransliterateLatin(uint codePoint)
    {
        if ((codePoint >= 0x00C0 && codePoint <= 0x00C5) || (codePoint >= 0x00E0 && codePoint <= 0x00E5)) return (byte)'A';
        if (codePoint == 0x00C7 || codePoint == 0x00E7) return (byte)'C';
        if ((codePoint >= 0x00C8 && codePoint <= 0x00CB) || (codePoint >= 0x00E8 && codePoint <= 0x00EB)) return (byte)'E';
        if ((codePoint >= 0x00CC && codePoint <= 0x00CF) || (codePoint >= 0x00EC && codePoint <= 0x00EF)) return (byte)'I';
        if (codePoint == 0x00D1 || codePoint == 0x00F1) return (byte)'N';
        if ((codePoint >= 0x00D2 && codePoint <= 0x00D6) || (codePoint >= 0x00F2 && codePoint <= 0x00F6)) return (byte)'O';
        if ((codePoint >= 0x00D9 && codePoint <= 0x00DC) || (codePoint >= 0x00F9 && codePoint <= 0x00FC)) return (byte)'U';
        if (codePoint == 0x00DD || codePoint == 0x00FD || codePoint == 0x00FF) return (byte)'Y';
        return 0;
    }

    private static void FlushCurrent()
    {
        if (s_currentLength <= 0)
        {
            s_currentStart = s_textUsed;
            s_pendingSpace = false;
            return;
        }
        int start = s_currentStart;
        int length = s_currentLength;
        while (length > 0 && s_textArena[start] == (byte)' ') { start++; length--; }
        while (length > 0 && s_textArena[start + length - 1] == (byte)' ') length--;
        if (length > 0)
            AddRun(s_currentKind, s_currentFlags, start, length,
                s_currentHrefOffset, s_currentHrefLength, s_currentIndent);
        s_currentStart = s_textUsed;
        s_currentLength = 0;
        s_pendingSpace = false;
    }

    private static void AddBreak(int size)
    {
        if (size < 1) size = 1;
        if (s_runCount > 0 && s_runs[s_runCount - 1].Kind == BrowserDocumentRunKind.Break)
        {
            if (s_runs[s_runCount - 1].TextLength < size) s_runs[s_runCount - 1].TextLength = size;
            return;
        }
        AddRun(BrowserDocumentRunKind.Break, BrowserDocumentRunFlags.None, 0, size, 0, 0, 0);
    }

    private static void AddRun(BrowserDocumentRunKind kind, BrowserDocumentRunFlags flags,
        int textOffset, int textLength, int hrefOffset, int hrefLength, byte indent)
    {
        if (s_runs == null || s_runCount >= MaximumRuns) return;
        BrowserDocumentRun* run = &s_runs[s_runCount++];
        run->TextOffset = textOffset;
        run->TextLength = textLength;
        run->HrefOffset = hrefOffset;
        run->HrefLength = hrefLength;
        run->Kind = kind;
        run->Flags = flags;
        BrowserComputedStyle style = CurrentStyle();
        run->Indent = indent;
        run->Reserved = 0;
        run->Width = style.Width;
        run->Height = style.Height;
        run->Foreground = style.ForegroundSet != 0 ? style.Foreground : ForegroundFor(kind);
        run->Background = style.BackgroundSet != 0 ? style.Background : BackgroundFor(kind);
    }

    private static uint ForegroundFor(BrowserDocumentRunKind kind)
    {
        if (kind == BrowserDocumentRunKind.Link) return 0x00175AA5U;
        if (kind == BrowserDocumentRunKind.Heading1 || kind == BrowserDocumentRunKind.Heading2 ||
            kind == BrowserDocumentRunKind.Heading3) return 0x00133366U;
        if (kind == BrowserDocumentRunKind.Quote) return 0x004A5568U;
        if (kind == BrowserDocumentRunKind.Code) return 0x00202A36U;
        return 0x00181818U;
    }

    private static uint BackgroundFor(BrowserDocumentRunKind kind)
    {
        if (kind == BrowserDocumentRunKind.Code) return 0x00EDF1F5U;
        if (kind == BrowserDocumentRunKind.Input) return 0x00FFFFFFU;
        if (kind == BrowserDocumentRunKind.Button) return 0x00E8EDF4U;
        if (kind == BrowserDocumentRunKind.Image) return 0x00F3F5F8U;
        return 0x00FFFFFFU;
    }

    private static void TrimTrailingBreaks()
    {
        while (s_runCount > 0 && s_runs[s_runCount - 1].Kind == BrowserDocumentRunKind.Break)
            s_runCount--;
    }

    private static int CopyHref(byte* value, int length)
    {
        if (value == null || length <= 0 || length >= HrefArenaCapacity || s_hrefUsed + length + 1 > HrefArenaCapacity)
            return -1;
        int offset = s_hrefUsed;
        for (int index = 0; index < length; index++) s_hrefArena[s_hrefUsed++] = value[index];
        s_hrefArena[s_hrefUsed++] = 0;
        return offset;
    }

    private static int CopyLiteralText(string value, out int copied)
    {
        int offset = s_textUsed;
        copied = 0;
        fixed (char* characters = value)
        {
            for (int index = 0; index < value.Length && s_textUsed < TextArenaCapacity - 1; index++)
            {
                s_textArena[s_textUsed++] = (byte)characters[index];
                copied++;
            }
        }
        s_textArena[s_textUsed] = 0;
        return offset;
    }

    private static int CopyTextDecoded(byte* value, int length, out int copied)
    {
        int offset = s_textUsed;
        int oldStart = s_currentStart;
        int oldLength = s_currentLength;
        bool oldPending = s_pendingSpace;
        s_currentStart = s_textUsed;
        s_currentLength = 0;
        s_pendingSpace = false;
        for (int index = 0; index < length;)
        {
            if (value[index] == (byte)'&')
            {
                if (TryDecodeEntity(value + index, length - index, out int consumed, out uint decoded))
                {
                    AppendCodePoint(decoded);
                    index += consumed;
                    continue;
                }
            }
            AppendVisibleByte(value[index]);
            index++;
        }
        copied = s_currentLength;
        s_currentStart = oldStart;
        s_currentLength = oldLength;
        s_pendingSpace = oldPending;
        if (s_textUsed < TextArenaCapacity) s_textArena[s_textUsed] = 0;
        return offset;
    }

    private static int FindAttributeValue(byte* tag, int length, string name, out int valueLength)
    {
        valueLength = 0;
        if (tag == null || length <= 0) return -1;
        int index = 0;
        while (index < length)
        {
            while (index < length && (IsWhitespace(tag[index]) || tag[index] == (byte)'/')) index++;
            int attrStart = index;
            while (index < length && IsAttributeNameByte(tag[index])) index++;
            int attrLength = index - attrStart;
            while (index < length && IsWhitespace(tag[index])) index++;
            if (index >= length || tag[index] != (byte)'=')
            {
                while (index < length && !IsWhitespace(tag[index])) index++;
                continue;
            }
            index++;
            while (index < length && IsWhitespace(tag[index])) index++;
            byte quote = 0;
            if (index < length && (tag[index] == (byte)'\'' || tag[index] == (byte)'"')) quote = tag[index++];
            int valueStart = index;
            if (quote != 0)
            {
                while (index < length && tag[index] != quote) index++;
            }
            else
            {
                while (index < length && !IsWhitespace(tag[index]) && tag[index] != (byte)'>') index++;
            }
            int foundLength = index - valueStart;
            if (AsciiEqualsInsensitive(tag + attrStart, attrLength, name))
            {
                valueLength = foundLength;
                return valueStart;
            }
            if (quote != 0 && index < length) index++;
        }
        return -1;
    }

    private static int FindClosingTag(byte* data, int length, int start, byte* name, int nameLength)
    {
        for (int index = start; index + nameLength + 3 < length; index++)
        {
            if (data[index] != (byte)'<' || data[index + 1] != (byte)'/') continue;
            if (AsciiEqualsInsensitive(data + index + 2, nameLength, name, nameLength)) return index;
        }
        return -1;
    }

    private static int FindLiteralInsensitive(byte* data, int length, int start, string literal)
    {
        if (data == null || literal == null || literal.Length == 0) return -1;
        for (int index = start; index + literal.Length <= length; index++)
            if (StartsWithInsensitive(data + index, length - index, literal)) return index;
        return -1;
    }

    private static bool TryDecodeEntity(byte* data, int length, out int consumed, out uint value)
    {
        consumed = 0;
        value = 0;
        if (data == null || length < 3 || data[0] != (byte)'&') return false;
        int end = 1;
        while (end < length && end <= 14 && data[end] != (byte)';' &&
            !IsWhitespace(data[end]) && data[end] != (byte)'<') end++;
        if (end >= length || data[end] != (byte)';') return false;
        int nameLength = end - 1;
        if (nameLength <= 0) return false;
        if (data[1] == (byte)'#')
        {
            bool hex = nameLength > 1 && (data[2] == (byte)'x' || data[2] == (byte)'X');
            int cursor = hex ? 3 : 2;
            uint parsed = 0;
            int digits = 0;
            while (cursor < end)
            {
                int digit;
                byte ch = data[cursor++];
                if (ch >= (byte)'0' && ch <= (byte)'9') digit = ch - (byte)'0';
                else if (hex && ch >= (byte)'a' && ch <= (byte)'f') digit = ch - (byte)'a' + 10;
                else if (hex && ch >= (byte)'A' && ch <= (byte)'F') digit = ch - (byte)'A' + 10;
                else return false;
                parsed = hex ? parsed * 16U + (uint)digit : parsed * 10U + (uint)digit;
                if (parsed > 0x10FFFFU) return false;
                digits++;
            }
            if (digits == 0) return false;
            value = parsed;
        }
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "amp")) value = (uint)'&';
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "lt")) value = (uint)'<';
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "gt")) value = (uint)'>';
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "quot")) value = (uint)'"';
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "apos")) value = (uint)'\'';
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "nbsp")) value = 0x00A0;
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "copy")) value = 0x00A9;
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "reg")) value = 0x00AE;
        else if (AsciiEqualsInsensitive(data + 1, nameLength, "trade")) { value = (uint)'T'; }
        else return false;
        consumed = end + 1;
        return true;
    }

    private static bool TryDecodeUtf8(byte* data, int length, out int consumed, out uint codePoint)
    {
        consumed = 0;
        codePoint = 0;
        if (data == null || length <= 0) return false;
        byte first = data[0];
        if ((first & 0xE0) == 0xC0 && length >= 2 && (data[1] & 0xC0) == 0x80)
        {
            codePoint = (uint)(((first & 0x1F) << 6) | (data[1] & 0x3F));
            consumed = 2;
            return codePoint >= 0x80;
        }
        if ((first & 0xF0) == 0xE0 && length >= 3 && (data[1] & 0xC0) == 0x80 && (data[2] & 0xC0) == 0x80)
        {
            codePoint = (uint)(((first & 0x0F) << 12) | ((data[1] & 0x3F) << 6) | (data[2] & 0x3F));
            consumed = 3;
            return codePoint >= 0x800;
        }
        if ((first & 0xF8) == 0xF0 && length >= 4 && (data[1] & 0xC0) == 0x80 &&
            (data[2] & 0xC0) == 0x80 && (data[3] & 0xC0) == 0x80)
        {
            codePoint = (uint)(((first & 0x07) << 18) | ((data[1] & 0x3F) << 12) |
                ((data[2] & 0x3F) << 6) | (data[3] & 0x3F));
            consumed = 4;
            return codePoint >= 0x10000 && codePoint <= 0x10FFFF;
        }
        return false;
    }

    private static bool IsHeadingTag(byte* name, int length, out int level)
    {
        level = 0;
        if (length != 2 || (name[0] != (byte)'h' && name[0] != (byte)'H') ||
            name[1] < (byte)'1' || name[1] > (byte)'6') return false;
        level = name[1] - (byte)'0';
        return true;
    }

    private static bool IsHiddenElement(byte* tag, int length)
    {
        if (tag == null || length <= 0) return false;
        if (ContainsAttributeName(tag, length, "hidden")) return true;
        int ariaLength;
        int ariaOffset = FindAttributeValue(tag, length, "aria-hidden", out ariaLength);
        if (ariaOffset >= 0 && ariaLength == 4 && StartsWithInsensitive(tag + ariaOffset, ariaLength, "true"))
            return true;
        int typeLength;
        int typeOffset = FindAttributeValue(tag, length, "type", out typeLength);
        if (typeOffset >= 0 && typeLength == 6 && StartsWithInsensitive(tag + typeOffset, typeLength, "hidden"))
            return true;
        int styleLength;
        int styleOffset = FindAttributeValue(tag, length, "style", out styleLength);
        if (styleOffset >= 0 && styleLength > 0)
        {
            byte* style = tag + styleOffset;
            if (ContainsLiteralInsensitive(style, styleLength, "display:none") ||
                ContainsLiteralInsensitive(style, styleLength, "display: none") ||
                ContainsLiteralInsensitive(style, styleLength, "visibility:hidden") ||
                ContainsLiteralInsensitive(style, styleLength, "visibility: hidden")) return true;
        }
        return false;
    }

    private static bool ContainsAttributeName(byte* tag, int length, string name)
    {
        if (tag == null || name == null || name.Length == 0) return false;
        for (int index = 0; index + name.Length <= length; index++)
        {
            if (!StartsWithInsensitive(tag + index, length - index, name)) continue;
            bool before = index == 0 || IsWhitespace(tag[index - 1]) || tag[index - 1] == (byte)'/';
            int afterIndex = index + name.Length;
            bool after = afterIndex >= length || IsWhitespace(tag[afterIndex]) ||
                tag[afterIndex] == (byte)'=' || tag[afterIndex] == (byte)'/' || tag[afterIndex] == (byte)'>';
            if (before && after) return true;
        }
        return false;
    }

    private static bool ContainsLiteralInsensitive(byte* data, int length, string literal)
    {
        return FindLiteralInsensitive(data, length, 0, literal) >= 0;
    }

    private static bool IsVoidTag(byte* name, int length)
    {
        return TagEquals(name, length, "area") || TagEquals(name, length, "base") ||
            TagEquals(name, length, "br") || TagEquals(name, length, "col") ||
            TagEquals(name, length, "embed") || TagEquals(name, length, "hr") ||
            TagEquals(name, length, "img") || TagEquals(name, length, "input") ||
            TagEquals(name, length, "link") || TagEquals(name, length, "meta") ||
            TagEquals(name, length, "param") || TagEquals(name, length, "source") ||
            TagEquals(name, length, "track") || TagEquals(name, length, "wbr");
    }

    private static bool IsBlockTag(byte* name, int length)
    {
        return TagEquals(name, length, "p") || TagEquals(name, length, "div") ||
            TagEquals(name, length, "section") || TagEquals(name, length, "article") ||
            TagEquals(name, length, "main") || TagEquals(name, length, "header") ||
            TagEquals(name, length, "footer") || TagEquals(name, length, "nav") ||
            TagEquals(name, length, "aside") || TagEquals(name, length, "address") ||
            TagEquals(name, length, "form") || TagEquals(name, length, "fieldset") ||
            TagEquals(name, length, "table") || TagEquals(name, length, "dl") ||
            TagEquals(name, length, "dt") || TagEquals(name, length, "dd");
    }

    private static bool TagEquals(byte* name, int length, string literal) =>
        AsciiEqualsInsensitive(name, length, literal);

    private static bool StartsWithInsensitive(byte* data, int length, string literal)
    {
        if (data == null || literal == null || length < literal.Length) return false;
        fixed (char* chars = literal)
        {
            for (int index = 0; index < literal.Length; index++)
            {
                byte left = ToLowerAscii(data[index]);
                byte right = ToLowerAscii((byte)chars[index]);
                if (left != right) return false;
            }
        }
        return true;
    }

    private static bool AsciiEqualsInsensitive(byte* data, int length, string literal)
    {
        if (literal == null || length != literal.Length) return false;
        return StartsWithInsensitive(data, length, literal);
    }

    private static bool AsciiEqualsInsensitive(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++)
            if (ToLowerAscii(left[index]) != ToLowerAscii(right[index])) return false;
        return true;
    }

    private static byte ToLowerAscii(byte value) =>
        value >= (byte)'A' && value <= (byte)'Z' ? (byte)(value + 32) : value;

    private static bool IsWhitespace(byte value) =>
        value == (byte)' ' || value == (byte)'\t' || value == (byte)'\r' || value == (byte)'\n' || value == (byte)'\f';

    private static bool IsTagNameByte(byte value) =>
        (value >= (byte)'a' && value <= (byte)'z') ||
        (value >= (byte)'A' && value <= (byte)'Z') ||
        (value >= (byte)'0' && value <= (byte)'9') || value == (byte)':' || value == (byte)'-';

    private static bool IsAttributeNameByte(byte value) =>
        IsTagNameByte(value) || value == (byte)'_' || value == (byte)'.';
}
