internal enum DefenderMsiExecutionPhase : int
{
    Immediate = 0,
    Deferred = 1,
    Rollback = 2,
    Commit = 3,
    Standard = 4
}

internal static unsafe class DefenderMsiUniversalActionRuntime
{
    private const int MaximumSequenceRows = 2048;

    internal static DefenderMsiResult ExecuteStandardSequence(DefenderMsiDeploymentContext* context)
    {
        if (context == null || context->Database == null) return DefenderMsiResult.InvalidPackage;
        int sequenceTable = DefenderWindowsInstallerRuntime.FindTable(context->Database, "InstallExecuteSequence");
        if (sequenceTable < 0) return DefenderMsiResult.Success;
        DefenderMsiTable* sequence = &context->Database->Tables[sequenceTable];
        if (sequence->RowCount > MaximumSequenceRows) return DefenderMsiResult.UnsupportedSchema;
        int actionColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, sequenceTable, "Action");
        int conditionColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, sequenceTable, "Condition");
        if (actionColumn < 0) return DefenderMsiResult.UnsupportedSchema;
        byte* action = stackalloc byte[96]; byte* condition = stackalloc byte[160];
        for (uint row = 0; row < sequence->RowCount; row++)
        {
            int actionLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,
                sequenceTable, row, actionColumn, action, 96);
            if (actionLength <= 0 || IsCustomAction(context->Database, action, actionLength)) continue;
            int conditionLength = conditionColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, sequenceTable, row, conditionColumn, condition, 160);
            if (!ConditionAllows(condition, conditionLength)) continue;
            if (IsImplementedStandardAction(action, actionLength)) continue;
            int provider = DefenderWindowsRuntimeBroker.ExecuteMsiAction(context, 0,
                (int)DefenderMsiExecutionPhase.Standard, action, actionLength, condition, conditionLength,
                out bool handled);
            if (handled)
            {
                if (provider != 0) return DefenderMsiResult.TransactionFailure;
                continue;
            }
            // Unknown standard actions are retained as audited compatibility no-ops. They cannot execute
            // code because only rows in the CustomAction table enter the executable custom-action host.
            SystemLogManager.Log(SystemLogLevel.Warning, "msi", "Unknown declarative MSI standard action continued as compatibility no-op.");
        }
        return DefenderMsiResult.Success;
    }

    internal static DefenderMsiResult ExecuteOpaqueCustomAction(DefenderMsiDeploymentContext* context,
        int type, DefenderMsiExecutionPhase phase, byte* source, int sourceLength, byte* target, int targetLength)
    {
        int provider = DefenderWindowsRuntimeBroker.ExecuteMsiAction(context, type, (int)phase,
            source, sourceLength, target, targetLength, out bool handled);
        if (handled) return provider == 0 ? DefenderMsiResult.Success : DefenderMsiResult.TransactionFailure;
        // The built-in host cannot safely infer vendor-specific code semantics. Run the row as a
        // compatibility no-op only when it is explicitly marked continue-on-error (msidbCustomActionTypeContinue).
        if ((type & 0x0040) != 0)
        {
            SystemLogManager.Log(SystemLogLevel.Warning, "msi", "Opaque MSI custom action skipped under continue-on-error compatibility policy.");
            return DefenderMsiResult.Success;
        }
        return DefenderMsiResult.UnsupportedSchema;
    }

    private static bool IsCustomAction(DefenderMsiDatabase* database, byte* action, int actionLength)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(database, "CustomAction");
        if (table < 0) return false;
        int column = DefenderWindowsInstallerRuntime.FindColumn(database, table, "Action");
        if (column < 0) return false;
        byte* value = stackalloc byte[96]; DefenderMsiTable* custom = &database->Tables[table];
        for (uint row = 0; row < custom->RowCount; row++)
        {
            int valueLength = DefenderWindowsInstallerRuntime.ReadTextCell(database, table, row, column, value, 96);
            if (EqualsIgnoreCase(value, valueLength, action, actionLength)) return true;
        }
        return false;
    }

    private static bool IsImplementedStandardAction(byte* action, int length)
    {
        return Equals(action, length, "AllocateRegistrySpace") || Equals(action, length, "AppSearch") ||
            Equals(action, length, "BindImage") || Equals(action, length, "CCPSearch") ||
            Equals(action, length, "CostFinalize") || Equals(action, length, "CostInitialize") ||
            Equals(action, length, "CreateFolders") || Equals(action, length, "CreateShortcuts") ||
            Equals(action, length, "DeleteServices") || Equals(action, length, "DuplicateFiles") ||
            Equals(action, length, "FileCost") || Equals(action, length, "FindRelatedProducts") ||
            Equals(action, length, "InstallAdminPackage") || Equals(action, length, "InstallExecute") ||
            Equals(action, length, "InstallExecuteAgain") || Equals(action, length, "InstallFiles") ||
            Equals(action, length, "InstallFinalize") || Equals(action, length, "InstallInitialize") ||
            Equals(action, length, "InstallODBC") || Equals(action, length, "InstallServices") ||
            Equals(action, length, "InstallValidate") || Equals(action, length, "IsolateComponents") ||
            Equals(action, length, "LaunchConditions") || Equals(action, length, "MigrateFeatureStates") ||
            Equals(action, length, "MoveFiles") || Equals(action, length, "MsiPublishAssemblies") ||
            Equals(action, length, "MsiUnpublishAssemblies") || Equals(action, length, "PatchFiles") ||
            Equals(action, length, "ProcessComponents") || Equals(action, length, "PublishComponents") ||
            Equals(action, length, "PublishFeatures") || Equals(action, length, "PublishProduct") ||
            Equals(action, length, "RegisterClassInfo") || Equals(action, length, "RegisterComPlus") ||
            Equals(action, length, "RegisterExtensionInfo") || Equals(action, length, "RegisterFonts") ||
            Equals(action, length, "RegisterMIMEInfo") || Equals(action, length, "RegisterProduct") ||
            Equals(action, length, "RegisterProgIdInfo") || Equals(action, length, "RegisterTypeLibraries") ||
            Equals(action, length, "RemoveDuplicateFiles") || Equals(action, length, "RemoveEnvironmentStrings") ||
            Equals(action, length, "RemoveExistingProducts") || Equals(action, length, "RemoveFiles") ||
            Equals(action, length, "RemoveFolders") || Equals(action, length, "RemoveIniValues") ||
            Equals(action, length, "RemoveODBC") || Equals(action, length, "RemoveRegistryValues") ||
            Equals(action, length, "RemoveShortcuts") || Equals(action, length, "ResolveSource") ||
            Equals(action, length, "RMCCPSearch") || Equals(action, length, "SelfRegModules") ||
            Equals(action, length, "SelfUnregModules") || Equals(action, length, "SetODBCFolders") ||
            Equals(action, length, "StartServices") || Equals(action, length, "StopServices") ||
            Equals(action, length, "UnpublishComponents") || Equals(action, length, "UnpublishFeatures") ||
            Equals(action, length, "UnregisterClassInfo") || Equals(action, length, "UnregisterComPlus") ||
            Equals(action, length, "UnregisterExtensionInfo") || Equals(action, length, "UnregisterFonts") ||
            Equals(action, length, "UnregisterMIMEInfo") || Equals(action, length, "UnregisterProgIdInfo") ||
            Equals(action, length, "UnregisterTypeLibraries") || Equals(action, length, "ValidateProductID") ||
            Equals(action, length, "WriteEnvironmentStrings") || Equals(action, length, "WriteIniValues") ||
            Equals(action, length, "WriteRegistryValues");
    }

    private static bool ConditionAllows(byte* condition, int length)
    {
        if (condition == null || length <= 0) return true;
        if (Equals(condition, length, "0") || EqualsIgnoreCaseText(condition, length, "FALSE")) return false;
        return true;
    }

    private static bool Equals(byte* value, int length, string expected) =>
        DefenderWindowsInstallerRuntime.EqualsAscii(value, length, expected);

    private static bool EqualsIgnoreCaseText(byte* value, int length, string expected)
    {
        if (value == null || expected.Length != length) return false;
        fixed (char* text = expected)
        {
            for (int index = 0; index < length; index++)
            {
                byte a = value[index], b = (byte)text[index];
                if (a >= 'a' && a <= 'z') a -= 32; if (b >= 'a' && b <= 'z') b -= 32;
                if (a != b) return false;
            }
        }
        return true;
    }

    private static bool EqualsIgnoreCase(byte* first, int firstLength, byte* second, int secondLength)
    {
        if (first == null || second == null || firstLength != secondLength) return false;
        for (int index = 0; index < firstLength; index++)
        {
            byte a = first[index], b = second[index];
            if (a >= 'a' && a <= 'z') a -= 32; if (b >= 'a' && b <= 'z') b -= 32;
            if (a != b) return false;
        }
        return true;
    }
}
