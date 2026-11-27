; DefenderOS freestanding NativeAOT x64 stack-probe helper.
;
; RyuJIT emits a call to RhpStackProbe when a method requires a large stack
; frame. On entry, R11 contains the lowest address of the frame to be
; allocated. The helper must touch one address on each intervening 4 KiB page,
; preserve R11 and RSP, and may clobber RAX.
;
; This is deliberately a leaf routine with no CRT, OS, GC, or unwind-runtime
; dependency. Its register calling convention matches the .NET 7 NativeAOT amd64 helper.

OPTION PROLOGUE:NONE
OPTION EPILOGUE:NONE

_TEXT SEGMENT

PUBLIC RhpStackProbe
RhpStackProbe PROC
    mov     rax, rsp
    and     rax, -1000h

ProbeLoop:
    sub     rax, 1000h
    test    dword ptr [rax], eax
    cmp     rax, r11
    jg      ProbeLoop
    ret
RhpStackProbe ENDP

_TEXT ENDS
END
