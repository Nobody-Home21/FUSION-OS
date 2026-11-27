using System;
using System.Runtime.InteropServices;

// Live, read-only VFS search (not an indexed daemon). Traverses FAT32 and
// mounted inventory/read-only providers using their native directory paging.
// Bounded total entries, results and depth; truncation is always reported.
internal static unsafe partial class Kernel
{
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct GlobalSearchFrame
    {
        internal int PathLength;
        internal int NextEntry;
        internal fixed byte Path[240];
    }

    private static bool GlobalSearchNameContains(byte* name, int nameLength, byte* text, int textLength)
    {
        if (textLength <= 0 || textLength > nameLength) return false;
        for (int start = 0; start <= nameLength - textLength; start++)
        {
            int index = 0;
            for (; index < textLength; index++)
            {
                byte a = name[start + index];
                byte b = text[index];
                if (a >= 'A' && a <= 'Z') a += 32;
                if (b >= 'A' && b <= 'Z') b += 32;
                if (a != b) break;
            }
            if (index == textLength) return true;
        }
        return false;
    }

    private static void RunGlobalFileSearch(byte* query, int queryLength)
    {
        const int DepthLimit = 32;
        const int PageSize = 24;
        const int ScanLimit = 100000;
        const int MatchLimit = 200;
        if (query == null || queryLength < 1 || queryLength > 48)
        {
            ConsoleWriteLine("usage: findall NAME-SUBSTRING (1..48 ASCII bytes)");
            return;
        }
        if (!StorageStack.IsMounted)
        {
            ConsoleWriteLine("findall: no mounted root filesystem");
            return;
        }
        for (int i = 0; i < queryLength; i++)
            if (query[i] < 32 || query[i] > 126 || query[i] == '/' || query[i] == '\\')
            {
                ConsoleWriteLine("findall: query must be printable ASCII filename text");
                return;
            }
        GlobalSearchFrame* frames = (GlobalSearchFrame*)AllocateKernelMemory(
            (nuint)((DepthLimit + 1) * sizeof(GlobalSearchFrame)), 16);
        StorageDirectoryEntry* page = (StorageDirectoryEntry*)AllocateKernelMemory(
            (nuint)(PageSize * sizeof(StorageDirectoryEntry)), 16);
        if (frames == null || page == null)
        {
            if (frames != null) FreeKernelMemory(frames);
            if (page != null) FreeKernelMemory(page);
            ConsoleWriteLine("findall: insufficient memory");
            return;
        }
        for (int i = 0; i <= DepthLimit; i++) frames[i] = default;
        int depth = 0, scanned = 0, matches = 0, errors = 0;
        bool truncated = false;
        while (depth >= 0 && scanned < ScanLimit && matches < MatchLimit)
        {
            GlobalSearchFrame* frame = &frames[depth];
            int count, total; bool hasMore;
            if (!StorageStack.ListDirectoryPage(frame->Path, frame->PathLength, page,
                PageSize, frame->NextEntry, out count, out total, out hasMore))
            {
                errors++;
                depth--;
                continue;
            }
            if (count == 0)
            {
                if (hasMore) errors++;
                depth--;
                continue;
            }
            bool descend = false;
            for (int index = 0; index < count; index++)
            {
                StorageDirectoryEntry* entry = &page[index];
                frame->NextEntry++;
                scanned++;
                int nameLength = 0;
                while (nameLength < 63 && entry->Name[nameLength] != 0) nameLength++;
                if (nameLength == 0) continue;
                if (nameLength == 1 && entry->Name[0] == '.') continue;
                if (nameLength == 2 && entry->Name[0] == '.' && entry->Name[1] == '.') continue;
                int slash = frame->PathLength != 0 ? 1 : 0;
                int resultLength = frame->PathLength + slash + nameLength;
                if (resultLength >= 240) { truncated = true; continue; }
                if (GlobalSearchNameContains(entry->Name, nameLength, query, queryLength))
                {
                    ConsoleWrite("  /");
                    if (frame->PathLength > 0) { ConsoleWriteAscii(frame->Path, frame->PathLength); ConsoleWrite("/"); }
                    ConsoleWriteAscii(entry->Name, nameLength);
                    if ((entry->Attributes & 0x10) != 0) ConsoleWrite(" [dir]");
                    ConsoleWriteLine("");
                    matches++;
                }
                if ((entry->Attributes & 0x10) != 0)
                {
                    if (depth == DepthLimit) { truncated = true; continue; }
                    GlobalSearchFrame* child = &frames[depth + 1];
                    *child = default;
                    child->PathLength = resultLength;
                    for (int i = 0; i < frame->PathLength; i++) child->Path[i] = frame->Path[i];
                    if (slash != 0) child->Path[frame->PathLength] = (byte)'/';
                    for (int i = 0; i < nameLength; i++)
                        child->Path[frame->PathLength + slash + i] = entry->Name[i];
                    depth++;
                    descend = true;
                    break;
                }
                if (scanned >= ScanLimit || matches >= MatchLimit) break;
            }
            if (!descend && frame->NextEntry >= total) depth--;
        }
        if (depth >= 0) truncated = true;
        ConsoleWrite("findall matches: "); ConsoleWriteUnsigned((ulong)matches);
        ConsoleWrite(" / entries checked: "); ConsoleWriteUnsigned((ulong)scanned);
        ConsoleWrite(" / unreadable directories: "); ConsoleWriteUnsigned((ulong)errors);
        ConsoleWriteLine("");
        if (truncated) ConsoleWriteLine("findall: PARTIAL RESULTS (search safety limit reached)");
        if (errors != 0) ConsoleWriteLine("findall: PARTIAL RESULTS (directory read failures)");
        FreeKernelMemory(page);
        FreeKernelMemory(frames);
    }
}
