using System;
using System.Runtime.InteropServices;

internal enum BrowserDownloadState : byte
{
    Empty = 0,
    Completed = 1,
    Failed = 2,
    Cancelled = 3
}

internal enum BrowserLegacyScriptPolicy : byte
{
    Blocked = 0,
    TrustedLocalOnly = 1
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BrowserTabRecord
{
    internal byte Used;
    internal byte Loading;
    internal byte Crashed;
    internal byte Reserved;
    internal uint Identity;
    internal uint Generation;
    internal int HistoryCount;
    internal int HistoryIndex;
    internal int UrlLength;
    internal int TitleLength;
    internal fixed byte Url[192];
    internal fixed byte Title[64];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BrowserDownloadRecord
{
    internal BrowserDownloadState State;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal int UrlLength;
    internal int PathLength;
    internal ulong Bytes;
    internal fixed byte Url[192];
    internal fixed byte Path[256];
}

internal enum BrowserNavigationOperation : byte
{
    Navigate = 0,
    LoadHistory = 1,
    Reload = 2,
    Activate = 3,
    Blank = 4
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BrowserNavigationJob
{
    internal BrowserNavigationOperation Operation;
    internal byte PushHistory;
    internal ushort Reserved;
    internal uint TabIdentity;
    internal uint Generation;
    internal int UrlLength;
    internal fixed byte Url[BrowserSessionRuntime.UrlCapacity];
}

internal static unsafe class BrowserSessionRuntime
{
    internal const int MaximumTabs = 8;
    internal const int MaximumHistoryEntries = 12;
    internal const int UrlCapacity = 192;
    internal const int TitleCapacity = 64;

    private static BrowserTabRecord* s_tabs;
    private static byte* s_history;
    private static int* s_historyLengths;
    private static int s_tabCount;
    private static int s_activeTab;
    private static bool s_initialized;
    private static SpinLock s_lock;
    private static KernelSemaphore s_jobAvailable;
    private static BrowserNavigationJob s_pendingJob;
    private static int s_jobPending;
    private static int s_workerThread = -1;
    private static uint s_nextTabIdentity = 1;
    private static uint s_nextGeneration = 1;
    private static uint s_displayedTabIdentity;
    private static volatile int s_displayChanged;

    internal static int TabCount => s_tabCount;
    internal static int ActiveTabIndex => s_activeTab;
    internal static bool CanBack => ActiveTab != null && ActiveTab->HistoryIndex > 0;
    internal static bool CanForward => ActiveTab != null && ActiveTab->HistoryIndex + 1 < ActiveTab->HistoryCount;
    internal static BrowserLegacyScriptPolicy VbScriptPolicy => BrowserLegacyScriptPolicy.TrustedLocalOnly;
    internal static bool NodeIntegrationForRemoteContent => false;
    internal static bool WorkerReady => s_workerThread >= 0;
    internal static bool IsLoading => ActiveTab != null && ActiveTab->Loading != 0;
    internal static bool CanDisplayActiveTab => ActiveTab != null && ActiveTab->Loading == 0 &&
        ActiveTabIdentity == s_displayedTabIdentity;

    private static BrowserTabRecord* ActiveTab =>
        s_tabs != null && s_activeTab >= 0 && s_activeTab < s_tabCount ? &s_tabs[s_activeTab] : null;

    private static uint ActiveTabIdentity => ActiveTab == null ? 0U : ReadIdentity(ActiveTab);

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_tabs = (BrowserTabRecord*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumTabs * sizeof(BrowserTabRecord)), 16);
        s_history = (byte*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumTabs * MaximumHistoryEntries * UrlCapacity), 16);
        s_historyLengths = (int*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumTabs * MaximumHistoryEntries * sizeof(int)), 16);
        if (s_tabs == null || s_history == null || s_historyLengths == null) return false;
        Zero((byte*)s_tabs, MaximumTabs * sizeof(BrowserTabRecord));
        Zero(s_history, MaximumTabs * MaximumHistoryEntries * UrlCapacity);
        Zero((byte*)s_historyLengths, MaximumTabs * MaximumHistoryEntries * sizeof(int));
        s_jobAvailable.Initialize(0);
        s_jobPending = 0;
        s_tabCount = 1;
        s_activeTab = 0;
        InitializeTab(0, BrowserEngine.Url, BrowserEngine.UrlLength);
        s_displayedTabIdentity = ActiveTabIdentity;
        s_initialized = true;
        return true;
    }

    internal static bool StartWorker()
    {
        if ((!s_initialized && !Initialize()) || s_workerThread >= 0) return s_initialized;
        int thread = Kernel.CreateKernelWorker(&NavigationWorker, null, 1);
        if (thread < 0) return false;
        s_workerThread = thread;
        return true;
    }

    internal static void SignalDisplayChange() => s_displayChanged = 1;

    internal static bool ConsumeDisplayChange()
    {
        if (s_displayChanged == 0) return false;
        s_displayChanged = 0;
        return true;
    }

    internal static byte* GetActiveUrlPointer()
    {
        BrowserTabRecord* tab = ActiveTab;
        return tab == null ? null : tab->Url;
    }

    internal static int GetActiveUrlLength()
    {
        BrowserTabRecord* tab = ActiveTab;
        return tab == null ? 0 : tab->UrlLength;
    }

    internal static bool CreateTab()
    {
        if (!s_initialized && !Initialize()) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        if (s_tabCount >= MaximumTabs)
        {
            ExitQueueCritical(flags);
            return false;
        }
        int index = s_tabCount++;
        byte* blank = stackalloc byte[16]
        {
            (byte)'a',(byte)'b',(byte)'o',(byte)'u',(byte)'t',(byte)':',(byte)'b',(byte)'l',
            (byte)'a',(byte)'n',(byte)'k',0,0,0,0,0
        };
        InitializeTab(index, blank, 11);
        s_activeTab = index;
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.Blank, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool CloseTab(int index)
    {
        if (!s_initialized) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        if (index < 0 || index >= s_tabCount)
        {
            ExitQueueCritical(flags);
            return false;
        }
        if (s_tabCount == 1)
        {
            byte* blank = stackalloc byte[16]
            {
                (byte)'a',(byte)'b',(byte)'o',(byte)'u',(byte)'t',(byte)':',(byte)'b',(byte)'l',
                (byte)'a',(byte)'n',(byte)'k',0,0,0,0,0
            };
            InitializeTab(0, blank, 11);
            s_activeTab = 0;
            bool blankPrepared = PrepareActiveJob(BrowserNavigationOperation.Blank, false, &job);
            ExitQueueCritical(flags);
            return blankPrepared && SubmitJob(&job);
        }

        bool closingActive = index == s_activeTab;
        for (int tab = index; tab + 1 < s_tabCount; tab++)
        {
            s_tabs[tab] = s_tabs[tab + 1];
            for (int entry = 0; entry < MaximumHistoryEntries; entry++)
            {
                byte* destination = HistorySlot(tab, entry);
                byte* source = HistorySlot(tab + 1, entry);
                for (int offset = 0; offset < UrlCapacity; offset++) destination[offset] = source[offset];
                SetHistoryLength(tab, entry, GetHistoryLength(tab + 1, entry));
            }
        }
        Zero((byte*)&s_tabs[s_tabCount - 1], sizeof(BrowserTabRecord));
        for (int entry = 0; entry < MaximumHistoryEntries; entry++)
        {
            Zero(HistorySlot(s_tabCount - 1, entry), UrlCapacity);
            SetHistoryLength(s_tabCount - 1, entry, 0);
        }
        s_tabCount--;
        if (s_activeTab > index) s_activeTab--;
        else if (s_activeTab >= s_tabCount) s_activeTab = s_tabCount - 1;
        if (!closingActive)
        {
            ExitQueueCritical(flags);
            s_displayChanged = 1;
            return true;
        }
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.Activate, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool ActivateTab(int index)
    {
        if (!s_initialized) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        if (index < 0 || index >= s_tabCount)
        {
            ExitQueueCritical(flags);
            return false;
        }
        BrowserTabRecord* existing = ActiveTab;
        if (index == s_activeTab && existing != null && existing->Loading == 0 &&
            ReadIdentity(existing) == s_displayedTabIdentity)
        {
            ExitQueueCritical(flags);
            return true;
        }
        s_activeTab = index;
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.Activate, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool Navigate(byte* url, int length)
    {
        if ((!s_initialized && !Initialize()) || url == null || length <= 0) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        BrowserTabRecord* tab = ActiveTab;
        if (tab == null)
        {
            ExitQueueCritical(flags);
            return false;
        }
        int copied;
        Copy(tab->Url, UrlCapacity, url, length, out copied);
        if (copied <= 0)
        {
            ExitQueueCritical(flags);
            return false;
        }
        tab->UrlLength = copied;
        SetTitle(tab, tab->Url, copied);
        PushHistory(s_activeTab, tab->Url, copied);
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.Navigate, true, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool Back()
    {
        if (!s_initialized) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        BrowserTabRecord* tab = ActiveTab;
        if (tab == null || tab->HistoryIndex <= 0)
        {
            ExitQueueCritical(flags);
            return false;
        }
        tab->HistoryIndex--;
        LoadHistoryIntoTab(s_activeTab, tab->HistoryIndex);
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.LoadHistory, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool Forward()
    {
        if (!s_initialized) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        BrowserTabRecord* tab = ActiveTab;
        if (tab == null || tab->HistoryIndex + 1 >= tab->HistoryCount)
        {
            ExitQueueCritical(flags);
            return false;
        }
        tab->HistoryIndex++;
        LoadHistoryIntoTab(s_activeTab, tab->HistoryIndex);
        bool prepared = PrepareActiveJob(BrowserNavigationOperation.LoadHistory, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool Reload()
    {
        if (!s_initialized) return false;
        BrowserNavigationJob job = default;
        ulong flags = EnterQueueCritical();
        BrowserTabRecord* tab = ActiveTab;
        bool prepared = tab != null && tab->UrlLength > 0 &&
            PrepareActiveJob(BrowserNavigationOperation.Reload, false, &job);
        ExitQueueCritical(flags);
        return prepared && SubmitJob(&job);
    }

    internal static bool TryGetTab(int index, out BrowserTabRecord record)
    {
        record = default;
        if (!s_initialized || index < 0 || index >= s_tabCount) return false;
        record = s_tabs[index];
        return true;
    }

    internal static byte* GetTabTitlePointer(int index)
    {
        if (!s_initialized || index < 0 || index >= s_tabCount) return null;
        BrowserTabRecord* tab = &s_tabs[index];
        return tab->Title;
    }

    internal static int GetTabTitleLength(int index) =>
        !s_initialized || index < 0 || index >= s_tabCount ? 0 : s_tabs[index].TitleLength;

    internal static byte* GetTabUrlPointer(int index)
    {
        if (!s_initialized || index < 0 || index >= s_tabCount) return null;
        BrowserTabRecord* tab = &s_tabs[index];
        return tab->Url;
    }

    internal static int GetTabUrlLength(int index) =>
        !s_initialized || index < 0 || index >= s_tabCount ? 0 : s_tabs[index].UrlLength;

    private static bool PrepareActiveJob(BrowserNavigationOperation operation,
        bool pushHistory, BrowserNavigationJob* job)
    {
        BrowserTabRecord* tab = ActiveTab;
        if (tab == null || tab->UrlLength <= 0 || job == null) return false;
        uint generation = NextGeneration();
        WriteGeneration(tab, generation);
        tab->Loading = 1;
        tab->Crashed = 0;

        *job = default;
        job->Operation = operation;
        job->PushHistory = pushHistory ? (byte)1 : (byte)0;
        job->TabIdentity = ReadIdentity(tab);
        job->Generation = generation;
        job->UrlLength = tab->UrlLength;
        byte* destination = job->Url;
        for (int index = 0; index < job->UrlLength; index++) destination[index] = tab->Url[index];
        destination[job->UrlLength] = 0;
        return true;
    }

    private static bool SubmitJob(BrowserNavigationJob* job)
    {
        if (job == null || job->UrlLength <= 0) return false;
        if (s_workerThread < 0) return ExecuteSynchronously(job);
        ulong flags = EnterQueueCritical();
        s_pendingJob = *job;
        s_jobPending = 1;
        ExitQueueCritical(flags);
        s_jobAvailable.Signal();
        s_displayChanged = 1;
        return true;
    }

    private static bool ExecuteSynchronously(BrowserNavigationJob* job)
    {
        bool result = ExecuteJob(job);
        CompleteJob(job, result);
        return result;
    }

    [UnmanagedCallersOnly]
    private static void NavigationWorker(void* context)
    {
        _ = context;
        while (true)
        {
            s_jobAvailable.Wait();
            BrowserNavigationJob job = default;
            ulong flags = EnterQueueCritical();
            if (s_jobPending == 0)
            {
                ExitQueueCritical(flags);
                continue;
            }
            job = s_pendingJob;
            s_jobPending = 0;
            ExitQueueCritical(flags);
            bool result = ExecuteJob(&job);
            CompleteJob(&job, result);
        }
    }

    private static bool ExecuteJob(BrowserNavigationJob* job)
    {
        if (job == null || job->UrlLength <= 0) return false;
        byte* url = job->Url;
        return EqualsAscii(url, job->UrlLength, "about:blank")
            ? BrowserEngine.ShowBlankPage()
            : BrowserEngine.Navigate(url, job->UrlLength);
    }

    private static void CompleteJob(BrowserNavigationJob* job, bool result)
    {
        if (job == null) return;
        ulong flags = EnterQueueCritical();
        int tabIndex = FindTabByIdentity(job->TabIdentity);
        if (tabIndex >= 0)
        {
            BrowserTabRecord* tab = &s_tabs[tabIndex];
            if (ReadGeneration(tab) == job->Generation)
            {
                tab->Loading = 0;
                tab->Crashed = result ? (byte)0 : (byte)1;
                byte* finalUrl = ChromiumContentShellRuntime.EffectiveUrlLength > 0
                    ? ChromiumContentShellRuntime.EffectiveUrl : BrowserEngine.Url;
                int finalUrlLength = ChromiumContentShellRuntime.EffectiveUrlLength > 0
                    ? ChromiumContentShellRuntime.EffectiveUrlLength : BrowserEngine.UrlLength;
                if (finalUrl != null && finalUrlLength > 0)
                {
                    int copied;
                    Copy(tab->Url, UrlCapacity, finalUrl, finalUrlLength, out copied);
                    tab->UrlLength = copied;
                    if (ChromiumContentShellRuntime.PageTitleLength > 0)
                    {
                        int titleCopied;
                        Copy(tab->Title, TitleCapacity, ChromiumContentShellRuntime.PageTitle,
                            ChromiumContentShellRuntime.PageTitleLength, out titleCopied);
                        tab->TitleLength = titleCopied;
                    }
                    else SetTitle(tab, tab->Url, copied);
                    ReplaceCurrentHistory(tabIndex, tab->Url, copied);
                }
                if (tabIndex == s_activeTab) s_displayedTabIdentity = job->TabIdentity;
            }
        }
        ExitQueueCritical(flags);
        s_displayChanged = 1;
    }

    private static void LoadHistoryIntoTab(int tabIndex, int entry)
    {
        if (tabIndex < 0 || tabIndex >= s_tabCount || entry < 0 || entry >= MaximumHistoryEntries) return;
        BrowserTabRecord* tab = &s_tabs[tabIndex];
        int length = GetHistoryLength(tabIndex, entry);
        int copied;
        Copy(tab->Url, UrlCapacity, HistorySlot(tabIndex, entry), length, out copied);
        tab->UrlLength = copied;
        SetTitle(tab, tab->Url, copied);
    }

    private static void InitializeTab(int index, byte* url, int length)
    {
        BrowserTabRecord* tab = &s_tabs[index];
        Zero((byte*)tab, sizeof(BrowserTabRecord));
        tab->Used = 1;
        tab->HistoryIndex = -1;
        WriteIdentity(tab, NextTabIdentity());
        WriteGeneration(tab, 0);
        int urlLength;
        Copy(tab->Url, UrlCapacity, url, length, out urlLength);
        tab->UrlLength = urlLength;
        SetTitle(tab, url, length);
        PushHistory(index, url, length);
    }

    private static void PushHistory(int tabIndex, byte* url, int length)
    {
        if (url == null || length <= 0 || tabIndex < 0 || tabIndex >= MaximumTabs) return;
        BrowserTabRecord* tab = &s_tabs[tabIndex];
        if (length >= UrlCapacity) length = UrlCapacity - 1;
        if (tab->HistoryIndex >= 0 && tab->HistoryIndex < tab->HistoryCount)
        {
            byte* current = HistorySlot(tabIndex, tab->HistoryIndex);
            int currentLength = GetHistoryLength(tabIndex, tab->HistoryIndex);
            if (Equal(current, currentLength, url, length)) return;
        }
        if (tab->HistoryIndex + 1 < tab->HistoryCount) tab->HistoryCount = tab->HistoryIndex + 1;
        if (tab->HistoryCount == MaximumHistoryEntries)
        {
            for (int entry = 1; entry < MaximumHistoryEntries; entry++)
            {
                byte* source = HistorySlot(tabIndex, entry);
                byte* destination = HistorySlot(tabIndex, entry - 1);
                for (int offset = 0; offset < UrlCapacity; offset++) destination[offset] = source[offset];
                SetHistoryLength(tabIndex, entry - 1, GetHistoryLength(tabIndex, entry));
            }
            tab->HistoryCount--;
            tab->HistoryIndex--;
        }
        tab->HistoryIndex++;
        byte* slot = HistorySlot(tabIndex, tab->HistoryIndex);
        Zero(slot, UrlCapacity);
        for (int offset = 0; offset < length; offset++) slot[offset] = url[offset];
        SetHistoryLength(tabIndex, tab->HistoryIndex, length);
        tab->HistoryCount = tab->HistoryIndex + 1;
    }

    private static void ReplaceCurrentHistory(int tabIndex, byte* url, int length)
    {
        if (url == null || length <= 0 || tabIndex < 0 || tabIndex >= s_tabCount) return;
        BrowserTabRecord* tab = &s_tabs[tabIndex];
        if (tab->HistoryIndex < 0 || tab->HistoryIndex >= MaximumHistoryEntries) return;
        if (length >= UrlCapacity) length = UrlCapacity - 1;
        byte* slot = HistorySlot(tabIndex, tab->HistoryIndex);
        Zero(slot, UrlCapacity);
        for (int offset = 0; offset < length; offset++) slot[offset] = url[offset];
        SetHistoryLength(tabIndex, tab->HistoryIndex, length);
    }

    private static void SetTitle(BrowserTabRecord* tab, byte* url, int length)
    {
        if (tab == null) return;
        byte* title = tab->Title;
        int position = 0;
        int start = 0;
        if (StartsWith(url, length, "https://")) start = 8;
        else if (StartsWith(url, length, "http://")) start = 7;
        else if (EqualsAscii(url, length, "about:blank"))
        {
            int newTabLength;
            Copy(title, TitleCapacity, "NEW TAB", out newTabLength);
            tab->TitleLength = newTabLength;
            return;
        }
        for (int index = start; index < length && position < TitleCapacity - 1; index++)
        {
            byte value = url[index];
            if (value == (byte)'/' || value == (byte)'?' || value == (byte)'#') break;
            title[position++] = value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
        }
        if (position == 0) Copy(title, TitleCapacity, "FUSION BROWSER", out position);
        title[position] = 0;
        tab->TitleLength = position;
    }

    private static int FindTabByIdentity(uint identity)
    {
        if (identity == 0) return -1;
        for (int index = 0; index < s_tabCount; index++)
            if (ReadIdentity(&s_tabs[index]) == identity) return index;
        return -1;
    }

    private static uint NextTabIdentity()
    {
        uint value = s_nextTabIdentity++;
        if (value == 0) value = s_nextTabIdentity++;
        return value;
    }

    private static uint NextGeneration()
    {
        uint value = s_nextGeneration++;
        if (value == 0) value = s_nextGeneration++;
        return value;
    }

    private static uint ReadIdentity(BrowserTabRecord* tab) => tab == null ? 0U : tab->Identity;
    private static void WriteIdentity(BrowserTabRecord* tab, uint value)
    {
        if (tab != null) tab->Identity = value;
    }

    private static uint ReadGeneration(BrowserTabRecord* tab) => tab == null ? 0U : tab->Generation;
    private static void WriteGeneration(BrowserTabRecord* tab, uint value)
    {
        if (tab != null) tab->Generation = value;
    }

    private static byte* HistorySlot(int tab, int entry) =>
        s_history + ((tab * MaximumHistoryEntries + entry) * UrlCapacity);

    private static int GetHistoryLength(int tab, int entry) =>
        s_historyLengths[tab * MaximumHistoryEntries + entry];

    private static void SetHistoryLength(int tab, int entry, int value) =>
        s_historyLengths[tab * MaximumHistoryEntries + entry] = value;

    private static ulong EnterQueueCritical()
    {
        ulong flags = Kernel.EnterSchedulerCritical();
        s_lock.Enter();
        return flags;
    }

    private static void ExitQueueCritical(ulong flags)
    {
        s_lock.Exit();
        Kernel.ExitSchedulerCritical(flags);
    }

    private static bool Equal(byte* first, int firstLength, byte* second, int secondLength)
    {
        if (first == null || second == null || firstLength != secondLength) return false;
        for (int index = 0; index < firstLength; index++) if (first[index] != second[index]) return false;
        return true;
    }

    private static bool StartsWith(byte* value, int length, string prefix)
    {
        if (value == null || prefix == null) return false;
        fixed (char* characters = prefix)
        {
            int prefixLength = prefix.Length;
            if (prefixLength < 0 || prefixLength > length) return false;
            for (int index = 0; index < prefixLength; index++)
            {
                byte left = value[index];
                char right = characters[index];
                if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                if (right >= 'A' && right <= 'Z') right = (char)(right + 32);
                if (left != (byte)right) return false;
            }
            return true;
        }
    }

    private static bool EqualsAscii(byte* value, int length, string expected)
    {
        if (value == null || expected == null) return false;
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (expectedLength != length) return false;
            for (int index = 0; index < length; index++) if (value[index] != (byte)characters[index]) return false;
            return true;
        }
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length, out int copied)
    {
        copied = 0;
        if (destination == null || source == null || capacity <= 0 || length <= 0) return;
        if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) destination[copied++] = source[index];
        destination[copied] = 0;
    }

    private static void Copy(byte* destination, int capacity, string source, out int copied)
    {
        copied = 0;
        if (destination == null || source == null || capacity <= 0) return;
        fixed (char* characters = source)
        {
            int length = source.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[copied++] = (byte)characters[index];
        }
        destination[copied] = 0;
    }

    private static void Zero(byte* destination, int length)
    {
        if (destination == null || length <= 0) return;
        for (int index = 0; index < length; index++) destination[index] = 0;
    }
}

internal static unsafe class BrowserDownloadRuntime
{
    internal const int MaximumDownloads = 16;
    private static BrowserDownloadRecord* s_downloads;
    private static int s_count;
    private static bool s_initialized;

    internal static int Count => s_count;

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        s_downloads = (BrowserDownloadRecord*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumDownloads * sizeof(BrowserDownloadRecord)), 16);
        if (s_downloads == null) return false;
        byte* bytes = (byte*)s_downloads;
        for (int index = 0; index < MaximumDownloads * sizeof(BrowserDownloadRecord); index++) bytes[index] = 0;
        s_count = 0;
        s_initialized = true;
        return true;
    }

    internal static void Record(BrowserDownloadState state, byte* url, int urlLength,
        byte* path, int pathLength, ulong bytes)
    {
        if ((!s_initialized && !Initialize()) || s_downloads == null) return;
        int index;
        if (s_count < MaximumDownloads)
        {
            index = s_count++;
        }
        else
        {
            for (int item = 1; item < MaximumDownloads; item++) s_downloads[item - 1] = s_downloads[item];
            index = MaximumDownloads - 1;
        }
        BrowserDownloadRecord* record = &s_downloads[index];
        *record = default;
        record->State = state;
        record->Bytes = bytes;
        int copiedUrlLength;
        int copiedPathLength;
        Copy(record->Url, 192, url, urlLength, out copiedUrlLength);
        Copy(record->Path, 256, path, pathLength, out copiedPathLength);
        record->UrlLength = copiedUrlLength;
        record->PathLength = copiedPathLength;
    }

    internal static bool TryGet(int index, out BrowserDownloadRecord record)
    {
        record = default;
        if (!s_initialized || index < 0 || index >= s_count) return false;
        record = s_downloads[index];
        return true;
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length, out int copied)
    {
        copied = 0;
        if (destination == null || source == null || length <= 0 || capacity <= 0) return;
        if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) destination[copied++] = source[index];
        destination[copied] = 0;
    }
}
