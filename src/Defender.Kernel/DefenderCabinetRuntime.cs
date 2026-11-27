using System.Runtime.InteropServices;

internal enum DefenderCabinetCompression : ushort { None=0, MsZip=1, Quantum=2, Lzx=3 }

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderCabinetFolder
{
    internal uint DataOffset;
    internal ushort BlockCount;
    internal DefenderCabinetCompression Compression;
    internal ushort CompressionParameter;
    internal uint UncompressedBytes;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderCabinetFile
{
    internal uint Bytes;
    internal uint FolderOffset;
    internal ushort FolderIndex;
    internal ushort Date;
    internal ushort Time;
    internal ushort Attributes;
    internal fixed byte Name[160];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderCabinetArchive
{
    internal byte* Image;
    internal int ImageBytes;
    internal DefenderCabinetFolder* Folders;
    internal int FolderCount;
    internal DefenderCabinetFile* Files;
    internal int FileCount;
    internal byte FolderReserveBytes;
    internal byte DataReserveBytes;
}

internal static unsafe class DefenderCabinetRuntime
{
    private const int MaximumFolders=128;
    private const int MaximumFiles=4096;
    private const int MaximumFolderBytes=128*1024*1024;

    internal static bool Open(byte* image,int imageBytes,DefenderCabinetArchive* archive)
    {
        if(image==null||archive==null||imageBytes<36||Read32(image)!=0x4643534DU)return false;
        *archive=default;uint cabinetBytes=Read32(image+8),filesOffset=Read32(image+16);ushort folders=Read16(image+26),files=Read16(image+28),flags=Read16(image+30);
        if(cabinetBytes>(uint)imageBytes||cabinetBytes<36||filesOffset>=cabinetBytes||folders==0||folders>MaximumFolders||files>MaximumFiles)return false;
        int cursor=36;byte folderReserve=0,dataReserve=0;
        if((flags&4)!=0){if(cursor+4>imageBytes)return false;ushort headerReserve=Read16(image+cursor);folderReserve=image[cursor+2];dataReserve=image[cursor+3];cursor+=4;if(cursor+headerReserve>imageBytes)return false;cursor+=headerReserve;}
        if((flags&1)!=0){if(!SkipString(image,imageBytes,&cursor)||!SkipString(image,imageBytes,&cursor))return false;}
        if((flags&2)!=0){if(!SkipString(image,imageBytes,&cursor)||!SkipString(image,imageBytes,&cursor))return false;}
        ulong folderTableBytes=(ulong)folders*(ulong)(8+folderReserve);if(folderTableBytes>(ulong)(imageBytes-cursor))return false;
        DefenderCabinetFolder* folderArray=(DefenderCabinetFolder*)Kernel.AllocateKernelMemory((nuint)(folders*sizeof(DefenderCabinetFolder)),16);if(folderArray==null)return false;
        for(int i=0;i<folders;i++){byte* f=image+cursor+i*(8+folderReserve);uint offset=Read32(f);ushort blocks=Read16(f+4),type=Read16(f+6);if(offset>=cabinetBytes||blocks==0){Kernel.FreeKernelMemory(folderArray);return false;}folderArray[i]=default;folderArray[i].DataOffset=offset;folderArray[i].BlockCount=blocks;folderArray[i].Compression=(DefenderCabinetCompression)(type&0x000F);folderArray[i].CompressionParameter=(ushort)((type>>8)&0x1F);if((ushort)folderArray[i].Compression>(ushort)DefenderCabinetCompression.Lzx){Kernel.FreeKernelMemory(folderArray);return false;}if((folderArray[i].Compression==DefenderCabinetCompression.Lzx&&(folderArray[i].CompressionParameter<15||folderArray[i].CompressionParameter>21))||(folderArray[i].Compression==DefenderCabinetCompression.Quantum&&(folderArray[i].CompressionParameter<10||folderArray[i].CompressionParameter>21))){Kernel.FreeKernelMemory(folderArray);return false;}}
        DefenderCabinetFile* fileArray=(DefenderCabinetFile*)Kernel.AllocateKernelMemory((nuint)(files*sizeof(DefenderCabinetFile)),16);if(fileArray==null){Kernel.FreeKernelMemory(folderArray);return false;}
        cursor=(int)filesOffset;
        for(int i=0;i<files;i++)
        {
            if(cursor+16>imageBytes){CloseArrays(folderArray,fileArray);return false;}DefenderCabinetFile* file=&fileArray[i];*file=default;file->Bytes=Read32(image+cursor);file->FolderOffset=Read32(image+cursor+4);file->FolderIndex=Read16(image+cursor+8);file->Date=Read16(image+cursor+10);file->Time=Read16(image+cursor+12);file->Attributes=Read16(image+cursor+14);cursor+=16;
            if(file->FolderIndex>=folders||!ReadName(image,imageBytes,&cursor,file->Name,160)){CloseArrays(folderArray,fileArray);return false;}
            ulong end=(ulong)file->FolderOffset+file->Bytes;if(end>MaximumFolderBytes){CloseArrays(folderArray,fileArray);return false;}if(end>folderArray[file->FolderIndex].UncompressedBytes)folderArray[file->FolderIndex].UncompressedBytes=(uint)end;
        }
        archive->Image=image;archive->ImageBytes=imageBytes;archive->Folders=folderArray;archive->FolderCount=folders;archive->Files=fileArray;archive->FileCount=files;archive->FolderReserveBytes=folderReserve;archive->DataReserveBytes=dataReserve;return true;
    }

    internal static void Close(DefenderCabinetArchive* archive){if(archive==null)return;if(archive->Folders!=null)Kernel.FreeKernelMemory(archive->Folders);if(archive->Files!=null)Kernel.FreeKernelMemory(archive->Files);*archive=default;}

    internal static int FindFile(DefenderCabinetArchive* archive,byte* name,int nameLength)
    {if(archive==null||name==null||nameLength<=0)return-1;for(int i=0;i<archive->FileCount;i++){int n=Length(archive->Files[i].Name,160);if(PathNameEquals(archive->Files[i].Name,n,name,nameLength))return i;}return-1;}

    internal static bool ExtractFile(DefenderCabinetArchive* archive,int fileIndex,byte** data,int* bytes)
    {
        if(data==null||bytes==null){return false;}*data=null;*bytes=0;if(archive==null||fileIndex<0||fileIndex>=archive->FileCount)return false;DefenderCabinetFile* file=&archive->Files[fileIndex];DefenderCabinetFolder* folder=&archive->Folders[file->FolderIndex];
        if(folder->UncompressedBytes==0||folder->UncompressedBytes>MaximumFolderBytes)return false;byte* expanded=(byte*)Kernel.AllocateKernelMemory(folder->UncompressedBytes,16);if(expanded==null)return false;for(uint i=0;i<folder->UncompressedBytes;i++)expanded[i]=0;
        if(!ExpandFolder(archive,folder,expanded,(int)folder->UncompressedBytes)){Kernel.FreeKernelMemory(expanded);return false;}if((ulong)file->FolderOffset+file->Bytes>folder->UncompressedBytes){Kernel.FreeKernelMemory(expanded);return false;}
        byte* result=(byte*)Kernel.AllocateKernelMemory(file->Bytes==0?1:file->Bytes,16);if(result==null){Kernel.FreeKernelMemory(expanded);return false;}for(uint i=0;i<file->Bytes;i++)result[i]=expanded[file->FolderOffset+i];Kernel.FreeKernelMemory(expanded);*data=result;*bytes=(int)file->Bytes;return true;
    }

    private static bool ExpandFolder(DefenderCabinetArchive* archive,DefenderCabinetFolder* folder,byte* output,int outputCapacity)
    {
        if(folder->Compression==DefenderCabinetCompression.Lzx||folder->Compression==DefenderCabinetCompression.Quantum)
            return ExpandAdvancedFolder(archive,folder,output,outputCapacity);
        int cursor=(int)folder->DataOffset,produced=0;
        for(int block=0;block<folder->BlockCount;block++)
        {
            int header=8+archive->DataReserveBytes;if(cursor<0||cursor+header>archive->ImageBytes)return false;ushort compressed=Read16(archive->Image+cursor+4),uncompressed=Read16(archive->Image+cursor+6);cursor+=header;if(compressed==0||uncompressed==0||cursor+compressed>archive->ImageBytes||produced+uncompressed>outputCapacity)return false;
            byte* source=archive->Image+cursor;bool ok;
            if(folder->Compression==DefenderCabinetCompression.None){if(compressed!=uncompressed)return false;for(int i=0;i<uncompressed;i++)output[produced+i]=source[i];ok=true;}
            else if(folder->Compression==DefenderCabinetCompression.MsZip){ok=compressed>=2&&source[0]=='C'&&source[1]=='K'&&Deflate(source+2,compressed-2,output,outputCapacity,&produced,uncompressed);}
            else return false;
            if(!ok)return false;if(folder->Compression==DefenderCabinetCompression.None)produced+=uncompressed;cursor+=compressed;
        }
        return produced>=outputCapacity;
    }

    private static bool ExpandAdvancedFolder(DefenderCabinetArchive* archive,DefenderCabinetFolder* folder,byte* output,int outputCapacity)
    {
        int cursor=(int)folder->DataOffset,totalCompressed=0,totalUncompressed=0;
        for(int block=0;block<folder->BlockCount;block++)
        {
            int header=8+archive->DataReserveBytes;if(cursor<0||cursor+header>archive->ImageBytes)return false;
            ushort compressed=Read16(archive->Image+cursor+4),uncompressed=Read16(archive->Image+cursor+6);cursor+=header;
            if(compressed==0||uncompressed==0||cursor+compressed>archive->ImageBytes||totalCompressed>MaximumFolderBytes-compressed||totalUncompressed>outputCapacity-uncompressed)return false;
            totalCompressed+=compressed;totalUncompressed+=uncompressed;cursor+=compressed;
        }
        if(totalUncompressed!=outputCapacity)return false;
        byte* stream=(byte*)Kernel.AllocateKernelMemory((nuint)(totalCompressed==0?1:totalCompressed),16);if(stream==null)return false;
        cursor=(int)folder->DataOffset;int position=0;
        for(int block=0;block<folder->BlockCount;block++)
        {
            int header=8+archive->DataReserveBytes;ushort compressed=Read16(archive->Image+cursor+4);cursor+=header;
            for(int index=0;index<compressed;index++)stream[position++]=archive->Image[cursor+index];cursor+=compressed;
        }
        bool decoded=false;
        if(folder->Compression==DefenderCabinetCompression.Lzx)
            decoded=DefenderCabinetAdvancedCodecRuntime.DecodeLzx(folder->CompressionParameter,stream,totalCompressed,output,outputCapacity,totalUncompressed);
        if(!decoded)
        {
            int produced=0;decoded=DefenderWindowsRuntimeBroker.DecodeCabinet(folder->Compression,folder->CompressionParameter,
                stream,totalCompressed,output,outputCapacity,&produced)&&produced==totalUncompressed;
        }
        Kernel.FreeKernelMemory(stream);return decoded;
    }

    private struct BitReader{internal byte* Data;internal int Bytes;internal int Position;internal uint Bits;internal int BitCount;}
    private struct Huffman{internal fixed ushort Code[320];internal fixed byte Lengths[320];internal int Count;internal int MaximumLength;}

    private static bool Deflate(byte* source,int sourceBytes,byte* output,int outputCapacity,int* outputPosition,int expected)
    {
        BitReader r=default;r.Data=source;r.Bytes=sourceBytes;int start=*outputPosition;bool final=false;byte* fixedLiteralLengths=stackalloc byte[288];byte* fixedDistanceLengths=stackalloc byte[32];
        while(!final)
        {
            uint bit;if(!ReadBits(&r,1,&bit))return false;final=bit!=0;uint type;if(!ReadBits(&r,2,&type))return false;
            if(type==0){Align(&r);uint len,nlen;if(!ReadBits(&r,16,&len)||!ReadBits(&r,16,&nlen)||((len^0xFFFFU)&0xFFFFU)!=(nlen&0xFFFFU)||len>(uint)(outputCapacity-*outputPosition))return false;for(uint i=0;i<len;i++){uint value;if(!ReadBits(&r,8,&value))return false;output[(*outputPosition)++]=(byte)value;}}
            else if(type==1||type==2)
            {
                Huffman literal=default,distance=default;if(type==1){for(int i=0;i<288;i++)fixedLiteralLengths[i]=(byte)(i<=143?8:i<=255?9:i<=279?7:8);for(int i=0;i<32;i++)fixedDistanceLengths[i]=5;if(!Build(&literal,fixedLiteralLengths,288)||!Build(&distance,fixedDistanceLengths,32))return false;}
                else if(!ReadDynamic(&r,&literal,&distance))return false;
                while(true){int symbol;if(!Decode(&r,&literal,&symbol))return false;if(symbol<256){if(*outputPosition>=outputCapacity)return false;output[(*outputPosition)++]=(byte)symbol;continue;}if(symbol==256)break;if(symbol<257||symbol>285)return false;int length;uint extra;if(!LengthValue(&r,symbol,&length))return false;int ds;if(!Decode(&r,&distance,&ds)||ds<0||ds>29||!DistanceValue(&r,ds,&extra))return false;int dist=(int)extra;if(dist<=0||dist>*outputPosition||length>outputCapacity-*outputPosition)return false;for(int i=0;i<length;i++){output[*outputPosition]=output[*outputPosition-dist];(*outputPosition)++;}}
            }
            else return false;
        }
        return *outputPosition-start==expected;
    }

    private static bool ReadDynamic(BitReader* r,Huffman* literal,Huffman* distance)
    {
        uint a,b,c;if(!ReadBits(r,5,&a)||!ReadBits(r,5,&b)||!ReadBits(r,4,&c))return false;int hlit=(int)a+257,hdist=(int)b+1,hclen=(int)c+4;if(hlit>286||hdist>32)return false;int* order=stackalloc int[19]{16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};byte* clen=stackalloc byte[19];for(int i=0;i<19;i++)clen[i]=0;for(int i=0;i<hclen;i++){uint v;if(!ReadBits(r,3,&v))return false;clen[order[i]]=(byte)v;}Huffman code=default;if(!Build(&code,clen,19))return false;int total=hlit+hdist,index=0;byte* lengths=stackalloc byte[318];while(index<total){int sym;if(!Decode(r,&code,&sym))return false;if(sym<=15)lengths[index++]=(byte)sym;else if(sym==16){if(index==0)return false;uint n;if(!ReadBits(r,2,&n))return false;int repeat=(int)n+3;if(index+repeat>total)return false;byte v=lengths[index-1];for(int i=0;i<repeat;i++)lengths[index++]=v;}else if(sym==17){uint n;if(!ReadBits(r,3,&n))return false;int repeat=(int)n+3;if(index+repeat>total)return false;for(int i=0;i<repeat;i++)lengths[index++]=0;}else if(sym==18){uint n;if(!ReadBits(r,7,&n))return false;int repeat=(int)n+11;if(index+repeat>total)return false;for(int i=0;i<repeat;i++)lengths[index++]=0;}else return false;}return Build(literal,lengths,hlit)&&Build(distance,lengths+hlit,hdist);
    }

    private static bool Build(Huffman* h,byte* lengths,int count)
    {
        *h=default;h->Count=count;int* counts=stackalloc int[16];int* next=stackalloc int[16];for(int i=0;i<16;i++){counts[i]=0;next[i]=0;}for(int i=0;i<count;i++){int l=lengths[i];if(l<0||l>15)return false;if(l>0){counts[l]++;if(l>h->MaximumLength)h->MaximumLength=l;}}if(h->MaximumLength==0)return false;int code=0;for(int bits=1;bits<=15;bits++){code=(code+counts[bits-1])<<1;next[bits]=code;if(code+counts[bits]>(1<<bits))return false;}for(int symbol=0;symbol<count;symbol++){int len=lengths[symbol];h->Lengths[symbol]=(byte)len;if(len!=0)h->Code[symbol]=(ushort)Reverse((uint)next[len]++,len);}return true;
    }
    private static bool Decode(BitReader* r,Huffman* h,int* symbol){uint code=0;for(int len=1;len<=h->MaximumLength;len++){uint bit;if(!ReadBits(r,1,&bit))return false;code|=bit<<(len-1);for(int i=0;i<h->Count;i++)if(h->Lengths[i]==len&&h->Code[i]==code){*symbol=i;return true;}}return false;}
    private static bool LengthValue(BitReader* r,int symbol,int* length){int* bases=stackalloc int[29]{3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};byte* extras=stackalloc byte[29]{0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};int i=symbol-257;if(i<0||i>=29)return false;uint v=0;if(extras[i]!=0&&!ReadBits(r,extras[i],&v))return false;*length=bases[i]+(int)v;return true;}
    private static bool DistanceValue(BitReader* r,int symbol,uint* distance){int* bases=stackalloc int[30]{1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};byte* extras=stackalloc byte[30]{0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};uint v=0;if(extras[symbol]!=0&&!ReadBits(r,extras[symbol],&v))return false;*distance=(uint)bases[symbol]+v;return true;}
    private static bool ReadBits(BitReader* r,int count,uint* value){while(r->BitCount<count){if(r->Position>=r->Bytes)return false;r->Bits|=(uint)r->Data[r->Position++]<<r->BitCount;r->BitCount+=8;}*value=r->Bits&((1U<<count)-1U);r->Bits>>=count;r->BitCount-=count;return true;}
    private static void Align(BitReader* r){r->Bits=0;r->BitCount=0;}private static uint Reverse(uint value,int bits){uint result=0;for(int i=0;i<bits;i++){result=(result<<1)|(value&1);value>>=1;}return result;}
    private static bool ReadName(byte* image,int bytes,int* cursor,byte* destination,int capacity){int p=*cursor,n=0;while(p<bytes&&image[p]!=0){if(n<capacity-1)destination[n++]=image[p];p++;}if(p>=bytes)return false;destination[n]=0;*cursor=p+1;return n>0;}
    private static bool SkipString(byte* image,int bytes,int* cursor){while(*cursor<bytes&&image[*cursor]!=0)(*cursor)++;if(*cursor>=bytes)return false;(*cursor)++;return true;}
    private static bool PathNameEquals(byte* a,int al,byte* b,int bl){int ai=Base(a,al),bi=Base(b,bl);al-=ai;bl-=bi;if(al!=bl)return false;for(int i=0;i<al;i++){byte x=a[ai+i],y=b[bi+i];if(x>='a'&&x<='z')x-=32;if(y>='a'&&y<='z')y-=32;if(x!=y)return false;}return true;}private static int Base(byte* p,int n){int b=0;for(int i=0;i<n;i++)if(p[i]=='/'||p[i]=='\\')b=i+1;return b;}private static int Length(byte* p,int c){int n=0;while(n<c&&p[n]!=0)n++;return n;}
    private static void CloseArrays(DefenderCabinetFolder* f,DefenderCabinetFile* x){if(f!=null)Kernel.FreeKernelMemory(f);if(x!=null)Kernel.FreeKernelMemory(x);}private static ushort Read16(byte* p)=>(ushort)(p[0]|p[1]<<8);private static uint Read32(byte* p)=>(uint)(p[0]|p[1]<<8|p[2]<<16|p[3]<<24);
}
