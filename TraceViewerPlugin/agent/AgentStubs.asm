; AgentStubs.asm - Low-overhead x64 context switch & native API call trampolines
; Offsets must strictly match tvagent::AgentCpuState in AgentShared.h:
;   +0x000 gprs[16] (RAX,RCX,RDX,RBX,RSP,RBP,RSI,RDI,R8..R15)
;   +0x080 rip
;   +0x088 rflags
;   +0x090 xmm[16][16]

OPTION CASEMAP:NONE

EXTERN AgentMain:PROC

PUBLIC AgentEntry
PUBLIC AgentDoneTrap
PUBLIC RunRelocatedInsn
PUBLIC RunRelocatedInsnReturn
PUBLIC RunRelocatedInsnFaulted
PUBLIC CallNativeApiStub

.DATA
ALIGN 16
g_savedAgentRsp QWORD 0
g_activeCpuPtr  QWORD 0
g_slotTarget    QWORD 0
g_apiTarget     QWORD 0
g_tmpRax        QWORD 0

; Dedicated 128 KB stack for agent C++ code so the debuggee's RSP stays 100% untouched
ALIGN 16
g_agentStack    BYTE 131072 DUP (0)
g_agentStackTop LABEL QWORD

.CODE

AgentEntry PROC
    ; RCX contains hostPid passed via context redirect
    lea rsp, [g_agentStackTop]
    and rsp, -16
    sub rsp, 20h
    call AgentMain
    ; Fall through to AgentDoneTrap cleanly
AgentEntry ENDP

AgentDoneTrap PROC
    nop
    nop
    nop
    jmp AgentDoneTrap
AgentDoneTrap ENDP

; uint32_t RunRelocatedInsn(AgentCpuState* cpu, void* rwxSlot)
; RCX = cpu, RDX = rwxSlot
RunRelocatedInsn PROC
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168

    movdqu xmmword ptr [rsp +   0], xmm6
    movdqu xmmword ptr [rsp +  16], xmm7
    movdqu xmmword ptr [rsp +  32], xmm8
    movdqu xmmword ptr [rsp +  48], xmm9
    movdqu xmmword ptr [rsp +  64], xmm10
    movdqu xmmword ptr [rsp +  80], xmm11
    movdqu xmmword ptr [rsp +  96], xmm12
    movdqu xmmword ptr [rsp + 112], xmm13
    movdqu xmmword ptr [rsp + 128], xmm14
    movdqu xmmword ptr [rsp + 144], xmm15

    mov qword ptr [g_savedAgentRsp], rsp
    mov qword ptr [g_activeCpuPtr], rcx
    mov qword ptr [g_slotTarget], rdx

    movdqu xmm0,  xmmword ptr [rcx + 090h]
    movdqu xmm1,  xmmword ptr [rcx + 0A0h]
    movdqu xmm2,  xmmword ptr [rcx + 0B0h]
    movdqu xmm3,  xmmword ptr [rcx + 0C0h]
    movdqu xmm4,  xmmword ptr [rcx + 0D0h]
    movdqu xmm5,  xmmword ptr [rcx + 0E0h]
    movdqu xmm6,  xmmword ptr [rcx + 0F0h]
    movdqu xmm7,  xmmword ptr [rcx + 100h]
    movdqu xmm8,  xmmword ptr [rcx + 110h]
    movdqu xmm9,  xmmword ptr [rcx + 120h]
    movdqu xmm10, xmmword ptr [rcx + 130h]
    movdqu xmm11, xmmword ptr [rcx + 140h]
    movdqu xmm12, xmmword ptr [rcx + 150h]
    movdqu xmm13, xmmword ptr [rcx + 160h]
    movdqu xmm14, xmmword ptr [rcx + 170h]
    movdqu xmm15, xmmword ptr [rcx + 180h]

    ; Restore target RFLAGS using agent stack BEFORE switching RSP
    push qword ptr [rcx + 088h]
    popfq

    mov rax, qword ptr [rcx + 000h]
    mov rdx, qword ptr [rcx + 010h]
    mov rbx, qword ptr [rcx + 018h]
    mov rsp, qword ptr [rcx + 020h]
    mov rbp, qword ptr [rcx + 028h]
    mov rsi, qword ptr [rcx + 030h]
    mov rdi, qword ptr [rcx + 038h]
    mov r8,  qword ptr [rcx + 040h]
    mov r9,  qword ptr [rcx + 048h]
    mov r10, qword ptr [rcx + 050h]
    mov r11, qword ptr [rcx + 058h]
    mov r12, qword ptr [rcx + 060h]
    mov r13, qword ptr [rcx + 068h]
    mov r14, qword ptr [rcx + 070h]
    mov r15, qword ptr [rcx + 078h]
    mov rcx, qword ptr [rcx + 008h]
    jmp qword ptr [g_slotTarget]
RunRelocatedInsn ENDP

ALIGN 16
RunRelocatedInsnReturn PROC
    mov qword ptr [g_tmpRax], rax
    mov rax, qword ptr [g_activeCpuPtr]
    mov qword ptr [rax + 008h], rcx
    mov qword ptr [rax + 010h], rdx
    mov qword ptr [rax + 018h], rbx
    mov qword ptr [rax + 020h], rsp
    mov qword ptr [rax + 028h], rbp
    mov qword ptr [rax + 030h], rsi
    mov qword ptr [rax + 038h], rdi
    mov qword ptr [rax + 040h], r8
    mov qword ptr [rax + 048h], r9
    mov qword ptr [rax + 050h], r10
    mov qword ptr [rax + 058h], r11
    mov qword ptr [rax + 060h], r12
    mov qword ptr [rax + 068h], r13
    mov qword ptr [rax + 070h], r14
    mov qword ptr [rax + 078h], r15
    mov rcx, qword ptr [g_tmpRax]
    mov qword ptr [rax + 000h], rcx

    mov rsp, qword ptr [g_savedAgentRsp]

    pushfq
    pop qword ptr [rax + 088h]

    movdqu xmmword ptr [rax + 090h], xmm0
    movdqu xmmword ptr [rax + 0A0h], xmm1
    movdqu xmmword ptr [rax + 0B0h], xmm2
    movdqu xmmword ptr [rax + 0C0h], xmm3
    movdqu xmmword ptr [rax + 0D0h], xmm4
    movdqu xmmword ptr [rax + 0E0h], xmm5
    movdqu xmmword ptr [rax + 0F0h], xmm6
    movdqu xmmword ptr [rax + 100h], xmm7
    movdqu xmmword ptr [rax + 110h], xmm8
    movdqu xmmword ptr [rax + 120h], xmm9
    movdqu xmmword ptr [rax + 130h], xmm10
    movdqu xmmword ptr [rax + 140h], xmm11
    movdqu xmmword ptr [rax + 150h], xmm12
    movdqu xmmword ptr [rax + 160h], xmm13
    movdqu xmmword ptr [rax + 170h], xmm14
    movdqu xmmword ptr [rax + 180h], xmm15

    movdqu xmm6,  xmmword ptr [rsp +   0]
    movdqu xmm7,  xmmword ptr [rsp +  16]
    movdqu xmm8,  xmmword ptr [rsp +  32]
    movdqu xmm9,  xmmword ptr [rsp +  48]
    movdqu xmm10, xmmword ptr [rsp +  64]
    movdqu xmm11, xmmword ptr [rsp +  80]
    movdqu xmm12, xmmword ptr [rsp +  96]
    movdqu xmm13, xmmword ptr [rsp + 112]
    movdqu xmm14, xmmword ptr [rsp + 128]
    movdqu xmm15, xmmword ptr [rsp + 144]

    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    mov eax, 1
    ret
RunRelocatedInsnReturn ENDP

ALIGN 16
RunRelocatedInsnFaulted PROC
    mov rsp, qword ptr [g_savedAgentRsp]

    movdqu xmm6,  xmmword ptr [rsp +   0]
    movdqu xmm7,  xmmword ptr [rsp +  16]
    movdqu xmm8,  xmmword ptr [rsp +  32]
    movdqu xmm9,  xmmword ptr [rsp +  48]
    movdqu xmm10, xmmword ptr [rsp +  64]
    movdqu xmm11, xmmword ptr [rsp +  80]
    movdqu xmm12, xmmword ptr [rsp +  96]
    movdqu xmm13, xmmword ptr [rsp + 112]
    movdqu xmm14, xmmword ptr [rsp + 128]
    movdqu xmm15, xmmword ptr [rsp + 144]

    add rsp, 168
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    xor eax, eax
    ret
RunRelocatedInsnFaulted ENDP

; uint32_t CallNativeApiStub(AgentCpuState* cpu, void* apiTarget)
; RCX = cpu, RDX = apiTarget
CallNativeApiStub PROC
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 168

    movdqu xmmword ptr [rsp +   0], xmm6
    movdqu xmmword ptr [rsp +  16], xmm7
    movdqu xmmword ptr [rsp +  32], xmm8
    movdqu xmmword ptr [rsp +  48], xmm9
    movdqu xmmword ptr [rsp +  64], xmm10
    movdqu xmmword ptr [rsp +  80], xmm11
    movdqu xmmword ptr [rsp +  96], xmm12
    movdqu xmmword ptr [rsp + 112], xmm13
    movdqu xmmword ptr [rsp + 128], xmm14
    movdqu xmmword ptr [rsp + 144], xmm15

    mov qword ptr [g_savedAgentRsp], rsp
    mov qword ptr [g_activeCpuPtr], rcx
    mov qword ptr [g_apiTarget], rdx

    movdqu xmm0,  xmmword ptr [rcx + 090h]
    movdqu xmm1,  xmmword ptr [rcx + 0A0h]
    movdqu xmm2,  xmmword ptr [rcx + 0B0h]
    movdqu xmm3,  xmmword ptr [rcx + 0C0h]
    movdqu xmm4,  xmmword ptr [rcx + 0D0h]
    movdqu xmm5,  xmmword ptr [rcx + 0E0h]
    movdqu xmm6,  xmmword ptr [rcx + 0F0h]
    movdqu xmm7,  xmmword ptr [rcx + 100h]
    movdqu xmm8,  xmmword ptr [rcx + 110h]
    movdqu xmm9,  xmmword ptr [rcx + 120h]
    movdqu xmm10, xmmword ptr [rcx + 130h]
    movdqu xmm11, xmmword ptr [rcx + 140h]
    movdqu xmm12, xmmword ptr [rcx + 150h]
    movdqu xmm13, xmmword ptr [rcx + 160h]
    movdqu xmm14, xmmword ptr [rcx + 170h]
    movdqu xmm15, xmmword ptr [rcx + 180h]

    push qword ptr [rcx + 088h]
    popfq

    mov rax, qword ptr [rcx + 000h]
    mov rdx, qword ptr [rcx + 010h]
    mov rbx, qword ptr [rcx + 018h]
    mov rsp, qword ptr [rcx + 020h]
    mov rbp, qword ptr [rcx + 028h]
    mov rsi, qword ptr [rcx + 030h]
    mov rdi, qword ptr [rcx + 038h]
    mov r8,  qword ptr [rcx + 040h]
    mov r9,  qword ptr [rcx + 048h]
    mov r10, qword ptr [rcx + 050h]
    mov r11, qword ptr [rcx + 058h]
    mov r12, qword ptr [rcx + 060h]
    mov r13, qword ptr [rcx + 068h]
    mov r14, qword ptr [rcx + 070h]
    mov r15, qword ptr [rcx + 078h]
    mov rcx, qword ptr [rcx + 008h]

    call qword ptr [g_apiTarget]
    jmp RunRelocatedInsnReturn
CallNativeApiStub ENDP

END
