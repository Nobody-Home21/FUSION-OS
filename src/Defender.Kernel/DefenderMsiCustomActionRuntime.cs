using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiActionSchedule
{
    internal int Sequence;
    internal fixed byte Action[72];
    internal fixed byte Condition[128];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiPropertyOverride
{
    internal byte Used;
    internal fixed byte Name[72];
    internal fixed byte Value[192];
}

internal static unsafe class DefenderMsiCustomActionRuntime
{
    private const int MaximumScheduledActions=512;
    private const int MaximumOverrides=48;
    private static DefenderMsiPropertyOverride* s_overrides;
    private static bool s_active;
    internal static bool IsActive=>s_active;

    internal static DefenderMsiResult ExecuteInstall(DefenderMsiDeploymentContext* context)
    {
        if(context==null||context->Database==null)return DefenderMsiResult.InvalidPackage;ResetOverrides();int customTable=DefenderWindowsInstallerRuntime.FindTable(context->Database,"CustomAction");if(customTable<0)return DefenderMsiResult.Success;int sequenceTable=DefenderWindowsInstallerRuntime.FindTable(context->Database,"InstallExecuteSequence");if(sequenceTable<0)return DefenderMsiResult.UnsupportedSchema;
        DefenderMsiTable* sequence=&context->Database->Tables[sequenceTable];if(sequence->RowCount>MaximumScheduledActions)return DefenderMsiResult.UnsupportedSchema;DefenderMsiActionSchedule* schedule=(DefenderMsiActionSchedule*)Kernel.AllocateKernelMemory((nuint)(sequence->RowCount*sizeof(DefenderMsiActionSchedule)),16);if(schedule==null)return DefenderMsiResult.NoSpace;int count=0;
        int actionCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Action"),conditionCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Condition"),numberCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Sequence");if(actionCol<0||numberCol<0){Kernel.FreeKernelMemory(schedule);return DefenderMsiResult.UnsupportedSchema;}
        byte* text=stackalloc byte[192];for(uint row=0;row<sequence->RowCount;row++){int al=DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,sequenceTable,row,actionCol,text,192);if(al<=0||FindCustomActionRow(context->Database,customTable,text,al)<0)continue;DefenderMsiActionSchedule* item=&schedule[count++];*item=default;Copy(item->Action,72,text,al);int cl=conditionCol<0?0:DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,sequenceTable,row,conditionCol,text,192);Copy(item->Condition,128,text,cl);item->Sequence=DefenderWindowsInstallerRuntime.ReadIntegerCell(context->Database,sequenceTable,row,numberCol,0);}
        Sort(schedule,count);DefenderMsiResult result=DefenderMsiResult.Success;s_active=true;
        for(int pass=0;pass<2&&result==DefenderMsiResult.Success;pass++)for(int i=0;i<count;i++){int row=FindCustomActionRow(context->Database,customTable,schedule[i].Action,Length(schedule[i].Action,72));if(row<0)continue;int type=ReadActionType(context->Database,customTable,(uint)row);bool commit=(type&0x0200)!=0,rollback=(type&0x0100)!=0;if(rollback||commit!=(pass==1))continue;if(!EvaluateCondition(context,schedule[i].Condition,Length(schedule[i].Condition,128)))continue;result=ExecuteOne(context,customTable,(uint)row,type);if(result!=DefenderMsiResult.Success&&(type&0x0040)!=0)result=DefenderMsiResult.Success;}
        s_active=false;Kernel.FreeKernelMemory(schedule);return result;
    }

    internal static void ExecuteRollback(DefenderMsiDeploymentContext* context)
    {
        if(context==null||context->Database==null)return;int customTable=DefenderWindowsInstallerRuntime.FindTable(context->Database,"CustomAction"),sequenceTable=DefenderWindowsInstallerRuntime.FindTable(context->Database,"InstallExecuteSequence");if(customTable<0||sequenceTable<0)return;DefenderMsiTable* sequence=&context->Database->Tables[sequenceTable];if(sequence->RowCount>MaximumScheduledActions)return;DefenderMsiActionSchedule* schedule=(DefenderMsiActionSchedule*)Kernel.AllocateKernelMemory((nuint)(sequence->RowCount*sizeof(DefenderMsiActionSchedule)),16);if(schedule==null)return;int actionCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Action"),conditionCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Condition"),numberCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,sequenceTable,"Sequence");if(actionCol<0||numberCol<0){Kernel.FreeKernelMemory(schedule);return;}int count=0;byte* text=stackalloc byte[192];for(uint row=0;row<sequence->RowCount;row++){int al=DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,sequenceTable,row,actionCol,text,192);int customRow=FindCustomActionRow(context->Database,customTable,text,al);if(al<=0||customRow<0)continue;int type=ReadActionType(context->Database,customTable,(uint)customRow);if((type&0x0100)==0)continue;DefenderMsiActionSchedule* item=&schedule[count++];*item=default;Copy(item->Action,72,text,al);int cl=conditionCol<0?0:DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,sequenceTable,row,conditionCol,text,192);Copy(item->Condition,128,text,cl);item->Sequence=DefenderWindowsInstallerRuntime.ReadIntegerCell(context->Database,sequenceTable,row,numberCol,0);}
        Sort(schedule,count);s_active=true;for(int i=count-1;i>=0;i--){int row=FindCustomActionRow(context->Database,customTable,schedule[i].Action,Length(schedule[i].Action,72));if(row<0||!EvaluateCondition(context,schedule[i].Condition,Length(schedule[i].Condition,128)))continue;int type=ReadActionType(context->Database,customTable,(uint)row);DefenderMsiResult ignored=ExecuteOne(context,customTable,(uint)row,type);_=ignored;}s_active=false;Kernel.FreeKernelMemory(schedule);
    }

    internal static bool TryGetProperty(byte* name,int nameLength,byte* destination,int capacity,out int length)
    {length=0;if(s_overrides==null||name==null)return false;for(int i=0;i<MaximumOverrides;i++){DefenderMsiPropertyOverride* p=&s_overrides[i];if(p->Used!=0&&EqualsIgnoreCase(p->Name,Length(p->Name,72),name,nameLength)){length=CopyOut(destination,capacity,p->Value,Length(p->Value,192));return true;}}return false;}

    internal static bool SetProperty(byte* name,int nameLength,byte* value,int valueLength)
    {if(name==null||nameLength<=0||nameLength>=72||valueLength>=192)return false;EnsureOverrides();for(int i=0;i<MaximumOverrides;i++){DefenderMsiPropertyOverride* p=&s_overrides[i];if(p->Used==0||EqualsIgnoreCase(p->Name,Length(p->Name,72),name,nameLength)){p->Used=1;Copy(p->Name,72,name,nameLength);Copy(p->Value,192,value,valueLength);return true;}}return false;}

    private static DefenderMsiResult ExecuteOne(DefenderMsiDeploymentContext* context,int table,uint row,int type)
    {
        int sourceCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,table,"Source"),targetCol=DefenderWindowsInstallerRuntime.FindColumn(context->Database,table,"Target");byte* source=stackalloc byte[192];byte* target=stackalloc byte[512];int sl=sourceCol<0?0:DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,table,row,sourceCol,source,192);int tl=targetCol<0?0:DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,table,row,targetCol,target,512);int baseType=type&0x003F;
        if(baseType==19)return DefenderMsiResult.UnsafePackage;
        if(baseType==51)return SetProperty(source,sl,target,tl)?DefenderMsiResult.Success:DefenderMsiResult.TransactionFailure;
        if(baseType==35){byte* expanded=stackalloc byte[192];int el=Expand(context,target,tl,expanded,192);return UpdateDirectory(context,source,sl,expanded,el)?DefenderMsiResult.Success:DefenderMsiResult.UnsupportedSchema;}
        if(baseType==2||baseType==1||baseType==5||baseType==6){byte* binary=null;int bytes=0;if(!DefenderMsiDeploymentRuntime.ReadBinaryStream(context->Database,source,sl,&binary,&bytes))return DefenderMsiResult.IoFailure;DefenderMsiResult r=baseType==2?ExecuteBinaryExe(context,source,sl,binary,bytes,target,tl):baseType==1?ExecuteBinaryDll(context,source,sl,binary,bytes,target,tl):DefenderMsiScriptRuntime.Execute(context,binary,bytes,baseType==6);Kernel.FreeKernelMemory(binary);return r;}
        if(baseType==18||baseType==17||baseType==21||baseType==22){byte* path=stackalloc byte[192];int pl;if(!DefenderMsiDeploymentRuntime.TryFindInstalledFile(source,sl,path,192,out pl))return DefenderMsiResult.UnsupportedSchema;if(baseType==18)return LaunchExe(path,pl,target,tl);if(baseType==17)return LaunchDll(path,pl,target,tl);byte* script=null;int bytes=0;if(!ReadStorageFile(path,pl,&script,&bytes))return DefenderMsiResult.IoFailure;DefenderMsiResult r=DefenderMsiScriptRuntime.Execute(context,script,bytes,baseType==22);Kernel.FreeKernelMemory(script);return r;}
        if(baseType==34){byte* directory=stackalloc byte[192];int dl;if(!DefenderMsiDeploymentRuntime.TryResolveDirectory(source,sl,directory,192,out dl))return DefenderMsiResult.UnsupportedSchema;return ExecuteCommandInDirectory(context,directory,dl,target,tl);}
        if(baseType==50){byte* path=stackalloc byte[192];int pl=ResolveProperty(context,source,sl,path,192);return pl>0?LaunchExe(path,pl,target,tl):DefenderMsiResult.UnsupportedSchema;}
        if(baseType==37||baseType==38)return DefenderMsiScriptRuntime.Execute(context,target,tl,baseType==38);
        if(baseType==53||baseType==54){byte* script=stackalloc byte[512];int bytes=ResolveProperty(context,source,sl,script,512);return bytes>0?DefenderMsiScriptRuntime.Execute(context,script,bytes,baseType==54):DefenderMsiResult.UnsupportedSchema;}
        DefenderMsiExecutionPhase phase=(type&0x0100)!=0?DefenderMsiExecutionPhase.Rollback:(type&0x0200)!=0?DefenderMsiExecutionPhase.Commit:(type&0x0400)!=0?DefenderMsiExecutionPhase.Deferred:DefenderMsiExecutionPhase.Immediate;
        return DefenderMsiUniversalActionRuntime.ExecuteOpaqueCustomAction(context,type,phase,source,sl,target,tl);
    }

    private static DefenderMsiResult ExecuteBinaryExe(DefenderMsiDeploymentContext* context,byte* key,int keyLength,byte* data,int bytes,byte* arguments,int argumentLength)
    {byte* path=stackalloc byte[192];int pl=BuildTempPath(context,key,keyLength,".EXE",path,192);if(pl<=0||StorageStack.CreateFile(path,pl,data,bytes,true)!=StorageOperationResult.Success)return DefenderMsiResult.IoFailure;DefenderMsiResult result=LaunchExe(path,pl,arguments,argumentLength);StorageStack.DeletePath(path,pl,false);return result;}
    private static DefenderMsiResult ExecuteBinaryDll(DefenderMsiDeploymentContext* context,byte* key,int keyLength,byte* data,int bytes,byte* target,int targetLength)
    {byte* path=stackalloc byte[192];int pl=BuildTempPath(context,key,keyLength,".DLL",path,192);if(pl<=0||StorageStack.CreateFile(path,pl,data,bytes,true)!=StorageOperationResult.Success)return DefenderMsiResult.IoFailure;DefenderMsiResult result=LaunchDll(path,pl,target,targetLength);StorageStack.DeletePath(path,pl,false);return result;}
    private static DefenderMsiResult LaunchExe(byte* path,int pathLength,byte* arguments,int argumentLength){DefenderCompatibilityLaunchResult r=NativeExecutableCompatibilityRuntime.Launch(path,pathLength,arguments,argumentLength,1);return r==DefenderCompatibilityLaunchResult.Success?DefenderMsiResult.Success:DefenderMsiResult.UnsafePackage;}
    private static DefenderMsiResult LaunchDll(byte* path,int pathLength,byte* target,int targetLength){byte* export=stackalloc byte[96];int el=FirstToken(target,targetLength,export,96);if(el<=0)el=Literal(export,96,"CustomAction");DefenderCompatibilityLaunchResult r=DefenderWin32Loader.LaunchDllExport(path,pathLength,export,el,null,0,1);return r==DefenderCompatibilityLaunchResult.Success?DefenderMsiResult.Success:DefenderMsiResult.UnsafePackage;}
    private static DefenderMsiResult ExecuteCommandInDirectory(DefenderMsiDeploymentContext* context,byte* directory,int directoryLength,byte* command,int commandLength){byte* executable=stackalloc byte[128];int consumed=FirstToken(command,commandLength,executable,128);if(consumed<=0)return DefenderMsiResult.InvalidPackage;byte* path=stackalloc byte[192];int p=CopyOut(path,192,directory,directoryLength);if(p>0&&path[p-1]!='/')path[p++]=(byte)'/';Append(path,192,&p,executable,Length(executable,128));int argStart=consumed;while(argStart<commandLength&&(command[argStart]==' '||command[argStart]=='\t'||command[argStart]=='"'))argStart++;return LaunchExe(path,p,command+argStart,commandLength-argStart);}

    private static bool EvaluateCondition(DefenderMsiDeploymentContext* context,byte* condition,int length){Trim(&condition,&length);if(length==0||EqualsText(condition,length,"1"))return true;if(EqualsText(condition,length,"0")||EqualsTextIgnoreCase(condition,length,"Installed"))return false;if(StartsIgnoreCase(condition,length,"NOT ")){byte* rest=condition+4;int rl=length-4;Trim(&rest,&rl);return !EvaluateCondition(context,rest,rl);}int eq=-1,neq=-1;for(int i=0;i<length;i++){if(condition[i]=='='&&eq<0)eq=i;if(i+1<length&&condition[i]=='<'&&condition[i+1]=='>'&&neq<0)neq=i;}if(eq>0){byte* left=condition;int ll=eq;byte* right=condition+eq+1;int rl=length-eq-1;Trim(&left,&ll);Trim(&right,&rl);StripQuotes(&right,&rl);byte* value=stackalloc byte[192];int vl=ResolveProperty(context,left,ll,value,192);return EqualsIgnoreCase(value,vl,right,rl);}if(neq>0){byte* left=condition;int ll=neq;byte* right=condition+neq+2;int rl=length-neq-2;Trim(&left,&ll);Trim(&right,&rl);StripQuotes(&right,&rl);byte* value=stackalloc byte[192];int vl=ResolveProperty(context,left,ll,value,192);return !EqualsIgnoreCase(value,vl,right,rl);}byte* property=stackalloc byte[192];return ResolveProperty(context,condition,length,property,192)>0;}
    private static int ResolveProperty(DefenderMsiDeploymentContext* context,byte* name,int nameLength,byte* destination,int capacity){int result;if(TryGetProperty(name,nameLength,destination,capacity,out result))return result;if(EqualsTextIgnoreCase(name,nameLength,"INSTALLDIR")||EqualsTextIgnoreCase(name,nameLength,"TARGETDIR"))return CopyOut(destination,capacity,context->ProductRoot,Length(context->ProductRoot,192));string stable=StableProperty(name,nameLength);return stable.Length==0?0:DefenderWindowsInstallerRuntime.ReadProperty(context->Database,stable,destination,capacity);}
    private static string StableProperty(byte* name,int length){if(EqualsTextIgnoreCase(name,length,"ProductName"))return"ProductName";if(EqualsTextIgnoreCase(name,length,"ProductVersion"))return"ProductVersion";if(EqualsTextIgnoreCase(name,length,"ProductCode"))return"ProductCode";if(EqualsTextIgnoreCase(name,length,"Manufacturer"))return"Manufacturer";return"";}
    private static int Expand(DefenderMsiDeploymentContext* context,byte* source,int length,byte* destination,int capacity)
    {
        int o=0;
        byte* value=stackalloc byte[192];
        for(int i=0;i<length&&o<capacity-1;i++)
        {
            if(source[i]=='[')
            {
                int end=i+1;
                while(end<length&&source[end]!=']')end++;
                if(end<length)
                {
                    int vl=ResolveProperty(context,source+i+1,end-i-1,value,192);
                    Append(destination,capacity,&o,value,vl);
                    i=end;
                    continue;
                }
            }
            destination[o++]=source[i];
        }
        destination[o]=0;
        return o;
    }
    private static bool UpdateDirectory(DefenderMsiDeploymentContext* context,byte* key,int keyLength,byte* value,int valueLength){for(int i=0;i<context->DirectoryCount;i++){DefenderMsiDirectoryMapEntry* d=&context->Directories[i];if(EqualsIgnoreCase(d->Key,Length(d->Key,72),key,keyLength)){Copy(d->Path,192,value,valueLength);d->Resolved=1;return true;}}return false;}

    private static int FindCustomActionRow(DefenderMsiDatabase* database,int table,byte* action,int actionLength){int col=DefenderWindowsInstallerRuntime.FindColumn(database,table,"Action");if(col<0)return-1;byte* value=stackalloc byte[96];DefenderMsiTable* t=&database->Tables[table];for(uint row=0;row<t->RowCount;row++){int n=DefenderWindowsInstallerRuntime.ReadTextCell(database,table,row,col,value,96);if(EqualsIgnoreCase(value,n,action,actionLength))return(int)row;}return-1;}
    private static int ReadActionType(DefenderMsiDatabase* database,int table,uint row){int col=DefenderWindowsInstallerRuntime.FindColumn(database,table,"Type");return col<0?0:DefenderWindowsInstallerRuntime.ReadIntegerCell(database,table,row,col,0);}
    private static void Sort(DefenderMsiActionSchedule* items,int count){for(int i=1;i<count;i++){DefenderMsiActionSchedule value=items[i];int j=i-1;while(j>=0&&items[j].Sequence>value.Sequence){items[j+1]=items[j];j--;}items[j+1]=value;}}
    private static int BuildTempPath(DefenderMsiDeploymentContext* context,byte* key,int keyLength,string extension,byte* destination,int capacity){byte* dir=stackalloc byte[96];int dl=Literal(dir,96,"PROGRAMS/COMPAT/WINDOWS/INSTALLER/TEMP");EnsureDirectory(dir,dl);int p=CopyOut(destination,capacity,dir,dl);destination[p++]=(byte)'/';byte* safe=stackalloc byte[96];int sl=Sanitize(key,keyLength,safe,96);Append(destination,capacity,&p,safe,sl);byte* ext=stackalloc byte[8];int el=Literal(ext,8,extension);Append(destination,capacity,&p,ext,el);return p;}
    private static bool ReadStorageFile(byte* path,int pathLength,byte** data,int* bytes){uint size,cluster;byte attr;if(!StorageStack.GetFileInfo(path,pathLength,out size,out cluster,out attr)||size>8U*1024U*1024U)return false;byte* b=(byte*)Kernel.AllocateKernelMemory(size==0?1:size,16);if(b==null)return false;int read;if(!StorageStack.ReadFile(path,pathLength,b,(int)size,out read)||read!=(int)size){Kernel.FreeKernelMemory(b);return false;}*data=b;*bytes=read;return true;}
    private static void EnsureOverrides(){if(s_overrides!=null)return;s_overrides=(DefenderMsiPropertyOverride*)Kernel.AllocateKernelMemory((nuint)(MaximumOverrides*sizeof(DefenderMsiPropertyOverride)),16);if(s_overrides!=null)for(int i=0;i<MaximumOverrides;i++)s_overrides[i]=default;}private static void ResetOverrides(){EnsureOverrides();if(s_overrides!=null)for(int i=0;i<MaximumOverrides;i++)s_overrides[i]=default;}
    private static int FirstToken(byte* source,int length,byte* destination,int capacity){int i=0;while(i<length&&(source[i]==' '||source[i]=='\t'))i++;bool quote=i<length&&source[i]=='"';if(quote)i++;int n=0;while(i<length&&n<capacity-1){if((quote&&source[i]=='"')||(!quote&&(source[i]==' '||source[i]=='\t')))break;destination[n++]=source[i++];}destination[n]=0;return i;}
    private static void Trim(byte** p,int* n){while(*n>0&&(**p==' '||**p=='\t'||**p=='(')){(*p)++;(*n)--;}while(*n>0&&((*p)[*n-1]==' '||(*p)[*n-1]=='\t'||(*p)[*n-1]==')'))(*n)--;}private static void StripQuotes(byte** p,int* n){if(*n>=2&&(**p=='"'||**p=='\'')&&(*p)[*n-1]==**p){(*p)++;*n-=2;}}
    private static bool EnsureDirectory(byte* path,int length){byte* partial=stackalloc byte[192];int p=0;for(int i=0;i<length&&p<191;i++){partial[p++]=path[i];if(path[i]=='/'&&p>1){StorageOperationResult r=StorageStack.CreateDirectory(partial,p-1);if(r!=StorageOperationResult.Success&&r!=StorageOperationResult.DestinationExists)return false;}}StorageOperationResult f=StorageStack.CreateDirectory(partial,p);return f==StorageOperationResult.Success||f==StorageOperationResult.DestinationExists;}
    private static int Sanitize(byte* source,int length,byte* d,int c){int n=0;for(int i=0;i<length&&n<c-1;i++){byte x=source[i];if(x<32||x=='/'||x=='\\'||x==':'||x=='*'||x=='?'||x=='"'||x=='<'||x=='>'||x=='|')x=(byte)'_';d[n++]=x;}d[n]=0;return n;}
    private static bool EqualsText(byte* p,int n,string text)=>DefenderWindowsInstallerRuntime.EqualsAscii(p,n,text);private static bool EqualsTextIgnoreCase(byte* p,int n,string text){if(text.Length!=n)return false;fixed(char* t=text){for(int i=0;i<n;i++){byte a=p[i],b=(byte)t[i];if(a>='a'&&a<='z')a-=32;if(b>='a'&&b<='z')b-=32;if(a!=b)return false;}}return true;}private static bool StartsIgnoreCase(byte* p,int n,string text){if(text.Length>n)return false;fixed(char* t=text){for(int i=0;i<text.Length;i++){byte a=p[i],b=(byte)t[i];if(a>='a'&&a<='z')a-=32;if(b>='a'&&b<='z')b-=32;if(a!=b)return false;}}return true;}private static bool EqualsIgnoreCase(byte* a,int al,byte* b,int bl){if(al!=bl)return false;for(int i=0;i<al;i++){byte x=a[i],y=b[i];if(x>='a'&&x<='z')x-=32;if(y>='a'&&y<='z')y-=32;if(x!=y)return false;}return true;}
    private static int Length(byte* p,int c){int n=0;while(n<c&&p[n]!=0)n++;return n;}private static void Copy(byte* d,int c,byte* s,int n){int m=n<c-1?n:c-1;for(int i=0;i<m;i++)d[i]=s[i];d[m]=0;}private static int CopyOut(byte* d,int c,byte* s,int n){Copy(d,c,s,n);return n<c-1?n:c-1;}private static int Literal(byte* d,int c,string s)=>DefenderWindowsInstallerRuntime.CopyLiteral(d,c,s);private static void Append(byte* d,int c,int* p,byte* s,int n){for(int i=0;i<n&&*p<c-1;i++)d[(*p)++]=s[i];d[*p]=0;}
}

internal static unsafe class DefenderMsiScriptRuntime
{
    internal static DefenderMsiResult Execute(DefenderMsiDeploymentContext* context,byte* script,int bytes,bool visualBasic)
    {
        _=visualBasic;
        if(context==null||script==null||bytes<0||bytes>1024*1024)return DefenderMsiResult.InvalidPackage;

        byte* text=stackalloc byte[256];
        byte* command=stackalloc byte[384];
        byte* executable=stackalloc byte[192];
        byte* key=stackalloc byte[192];
        byte* value=stackalloc byte[192];
        byte* property=stackalloc byte[72];
        int position=0;

        while(position<bytes)
        {
            int start=position;
            while(position<bytes&&script[position]!='\n'&&script[position]!='\r'&&script[position]!=';')position++;
            int length=position-start;
            while(position<bytes&&(script[position]=='\n'||script[position]=='\r'||script[position]==';'))position++;
            byte* line=script+start;
            Trim(&line,&length);
            if(length==0||line[0]=='\''||Starts(line,length,"//"))continue;

            if(Contains(line,length,"WScript.Quit")||Contains(line,length,"Quit("))
            {
                int code=FirstNumber(line,length);
                if(code!=0)return DefenderMsiResult.UnsafePackage;
                continue;
            }

            if(Contains(line,length,"Session.Log")||Contains(line,length,"WScript.Echo"))
            {
                int textLength=FirstQuoted(line,length,text,256);
                if(textLength>0)
                {
                    Kernel.ConsoleWrite("[MSI CUSTOM ACTION] ");
                    Kernel.ConsoleWriteAscii(text,textLength);
                    Kernel.ConsoleWriteLine("");
                }
                continue;
            }

            if(Contains(line,length,".Run(")||Contains(line,length,"Run "))
            {
                int commandLength=FirstQuoted(line,length,command,384);
                if(commandLength<=0)return DefenderMsiResult.UnsafePackage;
                int consumed=Token(command,commandLength,executable,192);
                DefenderCompatibilityLaunchResult launch=NativeExecutableCompatibilityRuntime.Launch(executable,Length(executable,192),command+consumed,commandLength-consumed,1);
                if(launch!=DefenderCompatibilityLaunchResult.Success)return DefenderMsiResult.UnsafePackage;
                continue;
            }

            if(Contains(line,length,"RegWrite"))
            {
                int first=FirstQuotedAt(line,length,0,key,192,out int next);
                int second=FirstQuotedAt(line,length,next,value,192,out next);
                if(first<=0||second<0)return DefenderMsiResult.UnsafePackage;
                int slash=-1;
                for(int i=0;i<first;i++)if(key[i]=='\\')slash=i;
                if(slash<=0||slash>=first-1)return DefenderMsiResult.UnsafePackage;
                byte* name=key+slash+1;
                int nameLength=first-slash-1;
                if(!SystemRegistry.SetValue(key,slash,name,nameLength,RegistryValueType.String,value,second))return DefenderMsiResult.TransactionFailure;
                continue;
            }

            int equals=-1;
            for(int i=0;i<length;i++)if(line[i]=='='){equals=i;break;}
            if(equals>0&&Contains(line,equals,"Session"))
            {
                int propertyLength=PropertyName(line,equals,property,72);
                int valueLength=FirstQuotedAt(line+equals+1,length-equals-1,0,value,192,out int ignored);
                if(propertyLength>0&&valueLength>=0)
                {
                    DefenderMsiCustomActionRuntime.SetProperty(property,propertyLength,value,valueLength);
                    continue;
                }
            }
            return DefenderMsiResult.UnsafePackage;
        }
        return DefenderMsiResult.Success;
    }
    private static int PropertyName(byte* line,int length,byte* d,int c){int open=-1,close=-1;for(int i=0;i<length;i++){if((line[i]=='('||line[i]=='[')&&open<0)open=i;if((line[i]==')'||line[i]==']')&&open>=0){close=i;break;}}if(open<0||close<=open)return 0;byte* content=line+open+1;int n=close-open-1;if(n>=2&&(content[0]=='"'||content[0]=='\'')){content++;n-=2;}int m=n<c-1?n:c-1;for(int i=0;i<m;i++)d[i]=content[i];d[m]=0;return m;}
    private static int FirstQuoted(byte* p,int n,byte* d,int c){return FirstQuotedAt(p,n,0,d,c,out int next);}private static int FirstQuotedAt(byte* p,int n,int start,byte* d,int c,out int next){next=n;int q=-1;byte quote=0;for(int i=start;i<n;i++)if(p[i]=='"'||p[i]=='\''){q=i;quote=p[i];break;}if(q<0)return-1;int o=0,i2=q+1;while(i2<n&&p[i2]!=quote){if(o<c-1)d[o++]=p[i2];i2++;}d[o]=0;next=i2<n?i2+1:n;return o;}
    private static int Token(byte* p,int n,byte* d,int c){int i=0;while(i<n&&p[i]==' ')i++;bool q=i<n&&p[i]=='"';if(q)i++;int o=0;while(i<n&&o<c-1&&((q&&p[i]!='"')||(!q&&p[i]!=' ')))d[o++]=p[i++];d[o]=0;return i;}private static int FirstNumber(byte* p,int n){for(int i=0;i<n;i++)if(p[i]>='0'&&p[i]<='9'){int v=0;while(i<n&&p[i]>='0'&&p[i]<='9')v=v*10+p[i++]-'0';return v;}return 0;}
    private static bool Contains(byte* p,int n,string text){if(text.Length==0)return true;fixed(char* t=text){for(int i=0;i+text.Length<=n;i++){bool ok=true;for(int j=0;j<text.Length;j++){byte a=p[i+j],b=(byte)t[j];if(a>='a'&&a<='z')a-=32;if(b>='a'&&b<='z')b-=32;if(a!=b){ok=false;break;}}if(ok)return true;}}return false;}private static bool Starts(byte* p,int n,string text){if(text.Length>n)return false;fixed(char* t=text){for(int i=0;i<text.Length;i++)if(p[i]!=(byte)t[i])return false;}return true;}private static void Trim(byte** p,int* n){while(*n>0&&(**p==' '||**p=='\t')){(*p)++;(*n)--;}while(*n>0&&((*p)[*n-1]==' '||(*p)[*n-1]=='\t'))(*n)--;}private static int Length(byte* p,int c){int n=0;while(n<c&&p[n]!=0)n++;return n;}
}
