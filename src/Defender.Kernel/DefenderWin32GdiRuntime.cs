using System.Runtime.InteropServices;

internal enum DefenderGdiObjectKind : byte { None=0, Brush=1, Pen=2, Font=3, Bitmap=4 }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGdiWindow
{
    internal uint Handle; internal int ProcessId; internal int X; internal int Y; internal int Width; internal int Height;
    internal uint Style; internal byte Visible; internal fixed byte Title[96];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGdiDc
{
    internal uint Handle; internal int ProcessId; internal uint WindowHandle; internal uint BitmapHandle;
    internal uint BrushHandle; internal uint PenHandle; internal uint FontHandle; internal uint TextColor; internal uint BackgroundColor;
    internal int CurrentX; internal int CurrentY;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGdiObject
{
    internal uint Handle; internal int ProcessId; internal DefenderGdiObjectKind Kind; internal byte Reserved0; internal ushort Reserved1;
    internal uint Color; internal int Width; internal int Height; internal byte* Pixels; internal fixed byte Face[40];
}

[StructLayout(LayoutKind.Sequential, Size=64*128)] internal unsafe struct DefenderGdiWindowStorage { internal fixed byte Bytes[64*128]; }
[StructLayout(LayoutKind.Sequential, Size=64*64)] internal unsafe struct DefenderGdiDcStorage { internal fixed byte Bytes[64*64]; }
[StructLayout(LayoutKind.Sequential, Size=128*80)] internal unsafe struct DefenderGdiObjectStorage { internal fixed byte Bytes[128*80]; }

internal static unsafe class DefenderWin32GdiRuntime
{
    private const int MaximumWindows=64,MaximumDcs=64,MaximumObjects=128;
    private const int WindowBytes=128,DcBytes=64,ObjectBytes=80;
    private const uint WindowHandleBase=0xD5000000U,DcHandleBase=0xD5100000U,ObjectHandleBase=0xD5200000U;
    private static DefenderGdiWindowStorage s_windows; private static DefenderGdiDcStorage s_dcs; private static DefenderGdiObjectStorage s_objects;
    private static KernelMutex s_mutex; private static uint s_generation=1;

    internal static long RegisterClass(UserProcess* process,ulong classPointer,bool wide) => process==null||classPointer==0?0:1;

    internal static long CreateWindow(UserProcess* process,ulong titlePointer,bool wide,int x,int y,int width,int height,uint style)
    {
        if(process==null||width<=0||height<=0)return 0;if(width>Kernel.Win32DisplayWidth)width=Kernel.Win32DisplayWidth;if(height>Kernel.Win32DisplayHeight)height=Kernel.Win32DisplayHeight;
        if(x<0)x=(Kernel.Win32DisplayWidth-width)/2;if(y<0)y=(Kernel.Win32DisplayHeight-height)/2;
        s_mutex.Acquire();DefenderGdiWindow* result=null;fixed(byte* bytes=s_windows.Bytes){for(int i=0;i<MaximumWindows;i++){DefenderGdiWindow* w=(DefenderGdiWindow*)(bytes+i*WindowBytes);if(w->Handle!=0)continue;*w=default;w->Handle=WindowHandleBase+(uint)i+1;w->ProcessId=process->ProcessId;w->X=x;w->Y=y;w->Width=width;w->Height=height;w->Style=style;ReadString(process,titlePointer,wide,w->Title,96);result=w;s_generation++;break;}}s_mutex.Release();return result==null?0:result->Handle;
    }

    internal static long DestroyWindow(UserProcess* process,uint handle){DefenderGdiWindow* w=FindWindow(process,handle);if(w==null)return 0;s_mutex.Acquire();*w=default;s_generation++;s_mutex.Release();return 1;}
    internal static long ShowWindow(UserProcess* process,uint handle,int command){DefenderGdiWindow* w=FindWindow(process,handle);if(w==null)return 0;w->Visible=command==0?(byte)0:(byte)1;if(w->Visible!=0)DrawWindow(w);return 1;}
    internal static long UpdateWindow(UserProcess* process,uint handle){DefenderGdiWindow* w=FindWindow(process,handle);if(w==null)return 0;if(w->Visible!=0)DrawWindow(w);return 1;}
    internal static long SetWindowText(UserProcess* process,uint handle,ulong text,bool wide){DefenderGdiWindow* w=FindWindow(process,handle);if(w==null)return 0;ReadString(process,text,wide,w->Title,96);if(w->Visible!=0)DrawWindow(w);return 1;}

    internal static long GetDc(UserProcess* process,uint windowHandle)
    {
        if(process==null)return 0;if(windowHandle!=0&&FindWindow(process,windowHandle)==null)return 0;s_mutex.Acquire();DefenderGdiDc* result=null;fixed(byte* bytes=s_dcs.Bytes){for(int i=0;i<MaximumDcs;i++){DefenderGdiDc* dc=(DefenderGdiDc*)(bytes+i*DcBytes);if(dc->Handle!=0)continue;*dc=default;dc->Handle=DcHandleBase+(uint)i+1;dc->ProcessId=process->ProcessId;dc->WindowHandle=windowHandle;dc->TextColor=0;dc->BackgroundColor=0x00FFFFFFU;result=dc;break;}}s_mutex.Release();return result==null?0:result->Handle;
    }
    internal static long ReleaseDc(UserProcess* process,uint dcHandle){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return 0;s_mutex.Acquire();*dc=default;s_mutex.Release();return 1;}
    internal static long BeginPaint(UserProcess* process,uint windowHandle,ulong paintStruct){long dc=GetDc(process,windowHandle);if(dc==0)return 0;if(paintStruct!=0){byte* data=stackalloc byte[64];for(int i=0;i<64;i++)data[i]=0;DefenderPortablePeRuntime.Write64(data,(ulong)dc);DefenderGdiWindow* w=FindWindow(process,windowHandle);if(w!=null){DefenderPortablePeRuntime.Write32(data+12,(uint)w->Width);DefenderPortablePeRuntime.Write32(data+16,(uint)w->Height);}UserAddressSpaceManager.WriteUserBytes(process,paintStruct,data,64);}return dc;}
    internal static long EndPaint(UserProcess* process,uint windowHandle,ulong paintStruct)=>1;
    internal static long GetClientRect(UserProcess* process,uint windowHandle,ulong rect){DefenderGdiWindow* w=FindWindow(process,windowHandle);if(w==null||rect==0)return 0;byte* data=stackalloc byte[16];for(int i=0;i<16;i++)data[i]=0;DefenderPortablePeRuntime.Write32(data+8,(uint)(w->Width-4));DefenderPortablePeRuntime.Write32(data+12,(uint)(w->Height-26));return UserAddressSpaceManager.WriteUserBytes(process,rect,data,16)?1:0;}

    internal static long CreateBrush(UserProcess* process,uint color)=>CreateObject(process,DefenderGdiObjectKind.Brush,color,1,1,null,0);
    internal static long CreatePen(UserProcess* process,int style,int width,uint color)=>CreateObject(process,DefenderGdiObjectKind.Pen,color,width<=0?1:width,1,null,0);
    internal static long CreateFont(UserProcess* process,int height,ulong facePointer,bool wide){byte* face=stackalloc byte[40];ReadString(process,facePointer,wide,face,40);return CreateObject(process,DefenderGdiObjectKind.Font,0,height,0,face,Length(face,40));}
    internal static long CreateBitmap(UserProcess* process,int width,int height){if(width<=0||height<=0||width>4096||height>4096||(ulong)width*(ulong)height>16UL*1024UL*1024UL)return 0;byte* pixels=(byte*)Kernel.AllocateKernelMemory((nuint)((ulong)width*(ulong)height*4UL),64);if(pixels==null)return 0;for(ulong i=0;i<(ulong)width*(ulong)height*4UL;i++)pixels[i]=0;long handle=CreateObject(process,DefenderGdiObjectKind.Bitmap,0,width,height,null,0);DefenderGdiObject* o=FindObject(process,(uint)handle);if(o==null){Kernel.FreeKernelMemory(pixels);return 0;}o->Pixels=pixels;return handle;}
    internal static long DeleteObject(UserProcess* process,uint handle){DefenderGdiObject* o=FindObject(process,handle);if(o==null)return 0;if(o->Pixels!=null)Kernel.FreeKernelMemory(o->Pixels);s_mutex.Acquire();*o=default;s_mutex.Release();return 1;}
    internal static long SelectObject(UserProcess* process,uint dcHandle,uint objectHandle){DefenderGdiDc* dc=FindDc(process,dcHandle);DefenderGdiObject* o=FindObject(process,objectHandle);if(dc==null||o==null)return 0;uint previous=0;if(o->Kind==DefenderGdiObjectKind.Brush){previous=dc->BrushHandle;dc->BrushHandle=objectHandle;}else if(o->Kind==DefenderGdiObjectKind.Pen){previous=dc->PenHandle;dc->PenHandle=objectHandle;}else if(o->Kind==DefenderGdiObjectKind.Font){previous=dc->FontHandle;dc->FontHandle=objectHandle;}else if(o->Kind==DefenderGdiObjectKind.Bitmap){previous=dc->BitmapHandle;dc->BitmapHandle=objectHandle;}return previous;}
    internal static long DeleteDc(UserProcess* process,uint dc)=>ReleaseDc(process,dc);
    internal static long CreateCompatibleDc(UserProcess* process,uint source)=>GetDc(process,0);

    internal static long SetTextColor(UserProcess* process,uint dcHandle,uint color){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return -1;uint old=dc->TextColor;dc->TextColor=color&0x00FFFFFFU;return old;}
    internal static long SetBackgroundColor(UserProcess* process,uint dcHandle,uint color){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return -1;uint old=dc->BackgroundColor;dc->BackgroundColor=color&0x00FFFFFFU;return old;}
    internal static long MoveTo(UserProcess* process,uint dcHandle,int x,int y,ulong oldPoint){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return 0;if(oldPoint!=0){byte* p=stackalloc byte[8];DefenderPortablePeRuntime.Write32(p,(uint)dc->CurrentX);DefenderPortablePeRuntime.Write32(p+4,(uint)dc->CurrentY);UserAddressSpaceManager.WriteUserBytes(process,oldPoint,p,8);}dc->CurrentX=x;dc->CurrentY=y;return 1;}
    internal static long LineTo(UserProcess* process,uint dcHandle,int x,int y){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return 0;DefenderGdiObject* pen=FindObject(process,dc->PenHandle);uint color=pen==null?0:pen->Color;DrawLine(dc,dc->CurrentX,dc->CurrentY,x,y,color);dc->CurrentX=x;dc->CurrentY=y;return 1;}
    internal static long Rectangle(UserProcess* process,uint dcHandle,int left,int top,int right,int bottom){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null||right<=left||bottom<=top)return 0;DefenderGdiObject* brush=FindObject(process,dc->BrushHandle);DefenderGdiObject* pen=FindObject(process,dc->PenHandle);if(brush!=null)Fill(dc,left,top,right-left,bottom-top,brush->Color);DrawRectangle(dc,left,top,right-left,bottom-top,pen==null?0:pen->Color);return 1;}
    internal static long FillRect(UserProcess* process,uint dcHandle,ulong rectPointer,uint brushHandle){DefenderGdiDc* dc=FindDc(process,dcHandle);DefenderGdiObject* brush=FindObject(process,brushHandle);if(dc==null||brush==null||rectPointer==0)return 0;byte* r=stackalloc byte[16];if(!UserAddressSpaceManager.ReadUserBytes(process,rectPointer,r,16))return 0;int l=(int)DefenderPortablePeRuntime.Read32(r),t=(int)DefenderPortablePeRuntime.Read32(r+4),rr=(int)DefenderPortablePeRuntime.Read32(r+8),b=(int)DefenderPortablePeRuntime.Read32(r+12);Fill(dc,l,t,rr-l,b-t,brush->Color);return 1;}
    internal static long TextOut(UserProcess* process,uint dcHandle,int x,int y,ulong textPointer,int length,bool wide){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null||textPointer==0||length<0)return 0;if(length>512)length=512;byte* text=stackalloc byte[512];int actual=ReadStringLength(process,textPointer,wide,text,512,length);if(actual<0)return 0;DrawText(dc,x,y,text,actual);return 1;}
    internal static long SetPixel(UserProcess* process,uint dcHandle,int x,int y,uint color){DefenderGdiDc* dc=FindDc(process,dcHandle);if(dc==null)return -1;Put(dc,x,y,color);return color;}
    internal static long GetPixel(UserProcess* process,uint dcHandle,int x,int y){DefenderGdiDc* dc=FindDc(process,dcHandle);return dc==null?-1:Get(dc,x,y);}
    internal static long BitBlt(UserProcess* process,uint destHandle,int x,int y,int width,int height,uint sourceHandle,int sx,int sy,uint rop){DefenderGdiDc* dest=FindDc(process,destHandle);DefenderGdiDc* source=FindDc(process,sourceHandle);if(dest==null||source==null||width<=0||height<=0)return 0;bool reverse=dest==source&&y>sy;for(int row=0;row<height;row++){int ry=reverse?height-1-row:row;for(int col=0;col<width;col++){uint pixel=Get(source,sx+col,sy+ry);Put(dest,x+col,y+ry,pixel);}}return 1;}

    internal static void ReleaseProcess(UserProcess* process){if(process==null)return;s_mutex.Acquire();fixed(byte* w=s_windows.Bytes){for(int i=0;i<MaximumWindows;i++){DefenderGdiWindow* item=(DefenderGdiWindow*)(w+i*WindowBytes);if(item->ProcessId==process->ProcessId)*item=default;}}fixed(byte* d=s_dcs.Bytes){for(int i=0;i<MaximumDcs;i++){DefenderGdiDc* item=(DefenderGdiDc*)(d+i*DcBytes);if(item->ProcessId==process->ProcessId)*item=default;}}fixed(byte* o=s_objects.Bytes){for(int i=0;i<MaximumObjects;i++){DefenderGdiObject* item=(DefenderGdiObject*)(o+i*ObjectBytes);if(item->ProcessId==process->ProcessId){if(item->Pixels!=null)Kernel.FreeKernelMemory(item->Pixels);*item=default;}}}s_mutex.Release();}

    private static long CreateObject(UserProcess* process,DefenderGdiObjectKind kind,uint color,int width,int height,byte* face,int faceLength){if(process==null)return 0;s_mutex.Acquire();DefenderGdiObject* result=null;fixed(byte* bytes=s_objects.Bytes){for(int i=0;i<MaximumObjects;i++){DefenderGdiObject* o=(DefenderGdiObject*)(bytes+i*ObjectBytes);if(o->Handle!=0)continue;*o=default;o->Handle=ObjectHandleBase+(uint)i+1;o->ProcessId=process->ProcessId;o->Kind=kind;o->Color=color&0x00FFFFFFU;o->Width=width;o->Height=height;if(face!=null)Copy(o->Face,40,face,faceLength);result=o;break;}}s_mutex.Release();return result==null?0:result->Handle;}
    private static DefenderGdiWindow* FindWindow(UserProcess* process,uint h){if(process==null||h<=WindowHandleBase||h>WindowHandleBase+MaximumWindows)return null;fixed(byte* b=s_windows.Bytes){DefenderGdiWindow* w=(DefenderGdiWindow*)(b+(h-WindowHandleBase-1)*WindowBytes);return w->Handle==h&&w->ProcessId==process->ProcessId?w:null;}}
    private static DefenderGdiDc* FindDc(UserProcess* process,uint h){if(process==null||h<=DcHandleBase||h>DcHandleBase+MaximumDcs)return null;fixed(byte* b=s_dcs.Bytes){DefenderGdiDc* d=(DefenderGdiDc*)(b+(h-DcHandleBase-1)*DcBytes);return d->Handle==h&&d->ProcessId==process->ProcessId?d:null;}}
    private static DefenderGdiObject* FindObject(UserProcess* process,uint h){if(process==null||h<=ObjectHandleBase||h>ObjectHandleBase+MaximumObjects)return null;fixed(byte* b=s_objects.Bytes){DefenderGdiObject* o=(DefenderGdiObject*)(b+(h-ObjectHandleBase-1)*ObjectBytes);return o->Handle==h&&o->ProcessId==process->ProcessId?o:null;}}
    private static void DrawWindow(DefenderGdiWindow* w){Kernel.Win32FillRectangle(w->X,w->Y,w->Width,w->Height,0x00D4D0C8U);Kernel.Win32FillRectangle(w->X+3,w->Y+3,w->Width-6,22,0x000A64ADU);int n=Length(w->Title,96);if(n>0)Kernel.Win32DrawAscii(w->X+8,w->Y+9,w->Title,n,0x00FFFFFFU,0x000A64ADU);Kernel.Win32DrawRectangle(w->X,w->Y,w->Width,w->Height,0x00000000U);Kernel.Win32FillRectangle(w->X+3,w->Y+25,w->Width-6,w->Height-28,0x00FFFFFFU);}
    private static void Origin(DefenderGdiDc* dc,int* x,int* y){DefenderGdiWindow* w=FindWindowByPid(dc->ProcessId,dc->WindowHandle);if(w!=null){*x=w->X+3;*y=w->Y+25;}else{*x=0;*y=0;}}
    private static DefenderGdiWindow* FindWindowByPid(int pid,uint h){if(h==0)return null;fixed(byte* b=s_windows.Bytes){for(int i=0;i<MaximumWindows;i++){DefenderGdiWindow* w=(DefenderGdiWindow*)(b+i*WindowBytes);if(w->Handle==h&&w->ProcessId==pid)return w;}}return null;}
    private static DefenderGdiObject* FindBitmapByPid(int pid,uint h){if(h==0)return null;fixed(byte* b=s_objects.Bytes){for(int i=0;i<MaximumObjects;i++){DefenderGdiObject* o=(DefenderGdiObject*)(b+i*ObjectBytes);if(o->Handle==h&&o->ProcessId==pid&&o->Kind==DefenderGdiObjectKind.Bitmap)return o;}}return null;}
    private static void Put(DefenderGdiDc* dc,int x,int y,uint color){DefenderGdiObject* bitmap=FindBitmapByPid(dc->ProcessId,dc->BitmapHandle);if(bitmap!=null){if((uint)x<(uint)bitmap->Width&&(uint)y<(uint)bitmap->Height)DefenderPortablePeRuntime.Write32(bitmap->Pixels+((nuint)y*(nuint)bitmap->Width+(nuint)x)*4,color);return;}int ox,oy;Origin(dc,&ox,&oy);Kernel.Win32PutPixel(ox+x,oy+y,color);}
    private static uint Get(DefenderGdiDc* dc,int x,int y){DefenderGdiObject* bitmap=FindBitmapByPid(dc->ProcessId,dc->BitmapHandle);if(bitmap!=null)return (uint)x<(uint)bitmap->Width&&(uint)y<(uint)bitmap->Height?DefenderPortablePeRuntime.Read32(bitmap->Pixels+((nuint)y*(nuint)bitmap->Width+(nuint)x)*4):0;int ox,oy;Origin(dc,&ox,&oy);return Kernel.Win32ReadPixel(ox+x,oy+y);}
    private static void Fill(DefenderGdiDc* dc,int x,int y,int w,int h,uint color){for(int py=0;py<h;py++)for(int px=0;px<w;px++)Put(dc,x+px,y+py,color);}
    private static void DrawRectangle(DefenderGdiDc* dc,int x,int y,int w,int h,uint color){for(int px=0;px<w;px++){Put(dc,x+px,y,color);Put(dc,x+px,y+h-1,color);}for(int py=0;py<h;py++){Put(dc,x,y+py,color);Put(dc,x+w-1,y+py,color);}}
    private static void DrawLine(DefenderGdiDc* dc,int x0,int y0,int x1,int y1,uint color){int dx=x1>x0?x1-x0:x0-x1,sx=x0<x1?1:-1,dy=y1>y0?y0-y1:y1-y0,sy=y0<y1?1:-1,err=dx+dy;while(true){Put(dc,x0,y0,color);if(x0==x1&&y0==y1)break;int e2=2*err;if(e2>=dy){err+=dy;x0+=sx;}if(e2<=dx){err+=dx;y0+=sy;}}}
    private static void DrawText(DefenderGdiDc* dc,int x,int y,byte* text,int n){DefenderGdiObject* bitmap=FindBitmapByPid(dc->ProcessId,dc->BitmapHandle);if(bitmap==null){int ox,oy;Origin(dc,&ox,&oy);Kernel.Win32DrawAscii(ox+x,oy+y,text,n,dc->TextColor,dc->BackgroundColor);return;}for(int i=0;i<n;i++){byte c=text[i];for(int gy=0;gy<8;gy++)for(int gx=0;gx<6;gx++){bool on=((c>>(gx&7))^(gy*13))%3==0;Put(dc,x+i*6+gx,y+gy,on?dc->TextColor:dc->BackgroundColor);}}}
    private static int ReadString(UserProcess* p,ulong a,bool wide,byte* d,int cap){if(a==0){d[0]=0;return 0;}byte* b=stackalloc byte[2];for(int i=0;i<cap-1;i++){if(!UserAddressSpaceManager.ReadUserBytes(p,a+(ulong)i*(wide?2UL:1UL),b,wide?(nuint)2:1))return 0;ushort v=wide?DefenderPortablePeRuntime.Read16(b):b[0];d[i]=v<0x80?(byte)v:(byte)'?';if(v==0){d[i]=0;return i;}}d[cap-1]=0;return cap-1;}
    private static int ReadStringLength(UserProcess* p,ulong a,bool wide,byte* d,int cap,int requested){int limit=requested<cap-1?requested:cap-1;byte* b=stackalloc byte[2];for(int i=0;i<limit;i++){if(!UserAddressSpaceManager.ReadUserBytes(p,a+(ulong)i*(wide?2UL:1UL),b,wide?(nuint)2:1))return -1;ushort v=wide?DefenderPortablePeRuntime.Read16(b):b[0];d[i]=v<0x80?(byte)v:(byte)'?';}d[limit]=0;return limit;}
    private static int Length(byte* v,int cap){int n=0;while(n<cap&&v[n]!=0)n++;return n;}private static void Copy(byte* d,int cap,byte* s,int n){int m=n<cap-1?n:cap-1;for(int i=0;i<m;i++)d[i]=s[i];d[m]=0;}
}
