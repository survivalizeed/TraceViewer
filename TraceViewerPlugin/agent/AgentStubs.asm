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
PUBLIC AgentInitAvxState
PUBLIC AgentFinishAvxState
PUBLIC AgentRecoverAfterFault
PUBLIC g_detachCpu
PUBLIC RunRelocatedInsn
PUBLIC RunRelocatedInsnReturn
PUBLIC RunRelocatedInsnFaulted
PUBLIC CallNativeApiStub

.DATA
ALIGN 16
g_savedAgentRsp   QWORD 0
g_activeCpuPtr    QWORD 0
g_slotTarget      QWORD 0
g_apiTarget       QWORD 0
g_tmpRax          QWORD 0
g_origStackBase   QWORD 0
g_origStackLimit  QWORD 0
g_usingAgentStack QWORD 0
g_hasAvx          QWORD 0
g_targetLastError DWORD 0
g_agentLastError  DWORD 0

ALIGN 16
g_targetYmm       BYTE 512 DUP (0) ; 16 x 32 bytes for full YMM0..YMM15 preservation
g_detachCpu       BYTE 424 DUP (0) ; AgentCpuState snapshot for native detach resume

; Dedicated 128 KB stack for agent C++ code so the debuggee's RSP stays 100% untouched
ALIGN 16
g_agentStack    BYTE 131072 DUP (0)
g_agentStackTop LABEL QWORD

.CODE

; Detect OSXSAVE + AVX + XCR0[2:1] support. Preserves RBX, RCX, RDX.
AgentDetectAvx PROC
    push rbx
    push rcx
    push rdx
    xor ecx, ecx
    mov eax, 1
    cpuid
    and ecx, 18000000h
    cmp ecx, 18000000h
    jne no_avx
    xor ecx, ecx
    xgetbv
    and eax, 6
    cmp eax, 6
    jne no_avx
    mov qword ptr [g_hasAvx], 1
    jmp done_avx
no_avx:
    mov qword ptr [g_hasAvx], 0
done_avx:
    pop rdx
    pop rcx
    pop rbx
    ret
AgentDetectAvx ENDP

; void AgentInitAvxState(const AgentCpuState* cpu)
; RCX = cpu
AgentInitAvxState PROC
    push rbx
    push rdi
    mov rbx, rcx
    call AgentDetectAvx

    cmp qword ptr [g_usingAgentStack], 0
    jne sync_low_128

    mov eax, dword ptr gs:[68h]
    mov dword ptr [g_targetLastError], eax

    lea rdi, [g_targetYmm]
    xor eax, eax
    mov ecx, 64
@@:
    mov qword ptr [rdi], rax
    add rdi, 8
    dec ecx
    jnz @B

sync_low_128:
    ; Sync lower 128 bits of YMM0..YMM15 from cpu->xmm[0..15] (+0x090)
    lea rdi, [g_targetYmm]
    lea rdx, [rbx + 090h]
    xor ecx, ecx
@@:
    movups xmm0, xmmword ptr [rdx]
    movups xmmword ptr [rdi], xmm0
    add rdx, 16
    add rdi, 32
    inc ecx
    cmp ecx, 16
    jb @B

    pop rdi
    pop rbx
    ret
AgentInitAvxState ENDP

; void AgentFinishAvxState()
AgentFinishAvxState PROC
    cld
    mov eax, dword ptr [g_targetLastError]
    mov dword ptr gs:[68h], eax
    ret
AgentFinishAvxState ENDP

; void AgentRecoverAfterFault() - restores agent TEB stack bounds, agent LastError, DF=0, and AVX upper state after an API SEH fault
AgentRecoverAfterFault PROC
    cld
    mov eax, dword ptr gs:[68h]
    mov dword ptr [g_targetLastError], eax
    mov eax, dword ptr [g_agentLastError]
    mov dword ptr gs:[68h], eax

    cmp qword ptr [g_usingAgentStack], 0
    je @F
    lea rax, [g_agentStackTop]
    mov qword ptr gs:[08h], rax
    lea rax, [g_agentStack]
    mov qword ptr gs:[10h], rax
@@:
    cmp qword ptr [g_hasAvx], 0
    je @F
    vzeroupper
@@:
    ret
AgentRecoverAfterFault ENDP

AgentEntry PROC
    ; RCX contains hostPid passed via context redirect
    mov rax, qword ptr gs:[08h]
    mov qword ptr [g_origStackBase], rax
    mov rax, qword ptr gs:[10h]
    mov qword ptr [g_origStackLimit], rax
    mov eax, dword ptr gs:[68h]
    mov dword ptr [g_targetLastError], eax
    mov qword ptr [g_usingAgentStack], 1

    lea rax, [g_agentStackTop]
    mov qword ptr gs:[08h], rax
    lea rax, [g_agentStack]
    mov qword ptr gs:[10h], rax

    lea rsp, [g_agentStackTop]
    and rsp, -16
    sub rsp, 20h

    call AgentDetectAvx
    cmp qword ptr [g_hasAvx], 0
    je @F
    lea rax, [g_targetYmm]
    vmovdqu ymmword ptr [rax +   0], ymm0
    vmovdqu ymmword ptr [rax +  32], ymm1
    vmovdqu ymmword ptr [rax +  64], ymm2
    vmovdqu ymmword ptr [rax +  96], ymm3
    vmovdqu ymmword ptr [rax + 128], ymm4
    vmovdqu ymmword ptr [rax + 160], ymm5
    vmovdqu ymmword ptr [rax + 192], ymm6
    vmovdqu ymmword ptr [rax + 224], ymm7
    vmovdqu ymmword ptr [rax + 256], ymm8
    vmovdqu ymmword ptr [rax + 288], ymm9
    vmovdqu ymmword ptr [rax + 320], ymm10
    vmovdqu ymmword ptr [rax + 352], ymm11
    vmovdqu ymmword ptr [rax + 384], ymm12
    vmovdqu ymmword ptr [rax + 416], ymm13
    vmovdqu ymmword ptr [rax + 448], ymm14
    vmovdqu ymmword ptr [rax + 480], ymm15
    vzeroupper
@@:
    call AgentMain

    ; Preserve AgentMain return code across register/YMM restoration (0=AgentDoneTrap, 1=DetachNative)
    mov r10d, eax
    mov qword ptr [g_usingAgentStack], 0
    mov rax, qword ptr [g_origStackBase]
    mov qword ptr gs:[08h], rax
    mov rax, qword ptr [g_origStackLimit]
    mov qword ptr gs:[10h], rax
    mov eax, dword ptr [g_targetLastError]
    mov dword ptr gs:[68h], eax

    cmp qword ptr [g_hasAvx], 0
    je @F
    lea rax, [g_targetYmm]
    vmovdqu ymm0,  ymmword ptr [rax +   0]
    vmovdqu ymm1,  ymmword ptr [rax +  32]
    vmovdqu ymm2,  ymmword ptr [rax +  64]
    vmovdqu ymm3,  ymmword ptr [rax +  96]
    vmovdqu ymm4,  ymmword ptr [rax + 128]
    vmovdqu ymm5,  ymmword ptr [rax + 160]
    vmovdqu ymm6,  ymmword ptr [rax + 192]
    vmovdqu ymm7,  ymmword ptr [rax + 224]
    vmovdqu ymm8,  ymmword ptr [rax + 256]
    vmovdqu ymm9,  ymmword ptr [rax + 288]
    vmovdqu ymm10, ymmword ptr [rax + 320]
    vmovdqu ymm11, ymmword ptr [rax + 352]
    vmovdqu ymm12, ymmword ptr [rax + 384]
    vmovdqu ymm13, ymmword ptr [rax + 416]
    vmovdqu ymm14, ymmword ptr [rax + 448]
    vmovdqu ymm15, ymmword ptr [rax + 480]
@@:
    ; If AgentMain returned non-zero (StopDetachNative), resume native execution at g_detachCpu.rip!
    test r10d, r10d
    jnz AgentDetachNative
    ; Fall through to AgentDoneTrap cleanly
AgentEntry ENDP

AgentDoneTrap PROC
    nop
    nop
    nop
    int 3
    jmp AgentDoneTrap
AgentDoneTrap ENDP

AgentDetachNative PROC
    lea rax, [g_detachCpu]
    push qword ptr [rax + 088h]
    popfq
    mov rcx, qword ptr [rax + 008h]
    mov rdx, qword ptr [rax + 010h]
    mov rbx, qword ptr [rax + 018h]
    mov rsp, qword ptr [rax + 020h]
    mov rbp, qword ptr [rax + 028h]
    mov rsi, qword ptr [rax + 030h]
    mov rdi, qword ptr [rax + 038h]
    mov r8,  qword ptr [rax + 040h]
    mov r9,  qword ptr [rax + 048h]
    mov r10, qword ptr [rax + 050h]
    mov r11, qword ptr [rax + 058h]
    mov r12, qword ptr [rax + 060h]
    mov r13, qword ptr [rax + 068h]
    mov r14, qword ptr [rax + 070h]
    mov r15, qword ptr [rax + 078h]
    mov rax, qword ptr [rax + 000h]
    jmp qword ptr [g_detachCpu + 080h]
AgentDetachNative ENDP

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

    cmp qword ptr [g_hasAvx], 0
    je run_load_xmm_only
    lea r10, [g_targetYmm]
    vmovdqu ymm0,  ymmword ptr [r10 +   0]
    vmovdqu ymm1,  ymmword ptr [r10 +  32]
    vmovdqu ymm2,  ymmword ptr [r10 +  64]
    vmovdqu ymm3,  ymmword ptr [r10 +  96]
    vmovdqu ymm4,  ymmword ptr [r10 + 128]
    vmovdqu ymm5,  ymmword ptr [r10 + 160]
    vmovdqu ymm6,  ymmword ptr [r10 + 192]
    vmovdqu ymm7,  ymmword ptr [r10 + 224]
    vmovdqu ymm8,  ymmword ptr [r10 + 256]
    vmovdqu ymm9,  ymmword ptr [r10 + 288]
    vmovdqu ymm10, ymmword ptr [r10 + 320]
    vmovdqu ymm11, ymmword ptr [r10 + 352]
    vmovdqu ymm12, ymmword ptr [r10 + 384]
    vmovdqu ymm13, ymmword ptr [r10 + 416]
    vmovdqu ymm14, ymmword ptr [r10 + 448]
    vmovdqu ymm15, ymmword ptr [r10 + 480]
    jmp run_vecs_loaded
run_load_xmm_only:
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
run_vecs_loaded:

    ; Save agent LastErrorValue and restore target LastErrorValue
    mov eax, dword ptr gs:[68h]
    mov dword ptr [g_agentLastError], eax
    mov eax, dword ptr [g_targetLastError]
    mov dword ptr gs:[68h], eax

    ; Restore target thread's real TEB stack bounds before switching RSP to target stack
    cmp qword ptr [g_usingAgentStack], 0
    je @F
    mov rax, qword ptr [g_origStackBase]
    mov qword ptr gs:[08h], rax
    mov rax, qword ptr [g_origStackLimit]
    mov qword ptr gs:[10h], rax
@@:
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
    cld ; Ensure DF=0 before agent C++ code executes

    ; Save target LastErrorValue and restore agent LastErrorValue
    mov ecx, dword ptr gs:[68h]
    mov dword ptr [g_targetLastError], ecx
    mov ecx, dword ptr [g_agentLastError]
    mov dword ptr gs:[68h], ecx

    ; Preserve any target stack growth and restore agent TEB stack bounds
    cmp qword ptr [g_usingAgentStack], 0
    je @F
    mov rcx, qword ptr gs:[08h]
    mov qword ptr [g_origStackBase], rcx
    mov rcx, qword ptr gs:[10h]
    mov qword ptr [g_origStackLimit], rcx
    lea rcx, [g_agentStackTop]
    mov qword ptr gs:[08h], rcx
    lea rcx, [g_agentStack]
    mov qword ptr gs:[10h], rcx
@@:

    cmp qword ptr [g_hasAvx], 0
    je ret_save_xmm_only
    lea rcx, [g_targetYmm]
    vmovdqu ymmword ptr [rcx +   0], ymm0
    vmovdqu ymmword ptr [rcx +  32], ymm1
    vmovdqu ymmword ptr [rcx +  64], ymm2
    vmovdqu ymmword ptr [rcx +  96], ymm3
    vmovdqu ymmword ptr [rcx + 128], ymm4
    vmovdqu ymmword ptr [rcx + 160], ymm5
    vmovdqu ymmword ptr [rcx + 192], ymm6
    vmovdqu ymmword ptr [rcx + 224], ymm7
    vmovdqu ymmword ptr [rcx + 256], ymm8
    vmovdqu ymmword ptr [rcx + 288], ymm9
    vmovdqu ymmword ptr [rcx + 320], ymm10
    vmovdqu ymmword ptr [rcx + 352], ymm11
    vmovdqu ymmword ptr [rcx + 384], ymm12
    vmovdqu ymmword ptr [rcx + 416], ymm13
    vmovdqu ymmword ptr [rcx + 448], ymm14
    vmovdqu ymmword ptr [rcx + 480], ymm15
    vmovdqu xmmword ptr [rax + 090h], xmm0
    vmovdqu xmmword ptr [rax + 0A0h], xmm1
    vmovdqu xmmword ptr [rax + 0B0h], xmm2
    vmovdqu xmmword ptr [rax + 0C0h], xmm3
    vmovdqu xmmword ptr [rax + 0D0h], xmm4
    vmovdqu xmmword ptr [rax + 0E0h], xmm5
    vmovdqu xmmword ptr [rax + 0F0h], xmm6
    vmovdqu xmmword ptr [rax + 100h], xmm7
    vmovdqu xmmword ptr [rax + 110h], xmm8
    vmovdqu xmmword ptr [rax + 120h], xmm9
    vmovdqu xmmword ptr [rax + 130h], xmm10
    vmovdqu xmmword ptr [rax + 140h], xmm11
    vmovdqu xmmword ptr [rax + 150h], xmm12
    vmovdqu xmmword ptr [rax + 160h], xmm13
    vmovdqu xmmword ptr [rax + 170h], xmm14
    vmovdqu xmmword ptr [rax + 180h], xmm15
    vzeroupper
    jmp ret_vecs_saved
ret_save_xmm_only:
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
ret_vecs_saved:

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
    cld

    mov ecx, dword ptr gs:[68h]
    mov dword ptr [g_targetLastError], ecx
    mov ecx, dword ptr [g_agentLastError]
    mov dword ptr gs:[68h], ecx

    cmp qword ptr [g_usingAgentStack], 0
    je @F
    mov rcx, qword ptr gs:[08h]
    mov qword ptr [g_origStackBase], rcx
    mov rcx, qword ptr gs:[10h]
    mov qword ptr [g_origStackLimit], rcx
    lea rcx, [g_agentStackTop]
    mov qword ptr gs:[08h], rcx
    lea rcx, [g_agentStack]
    mov qword ptr gs:[10h], rcx
@@:

    cmp qword ptr [g_hasAvx], 0
    je @F
    vzeroupper
@@:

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

    cmp qword ptr [g_hasAvx], 0
    je api_load_xmm_only
    lea r10, [g_targetYmm]
    vmovdqu ymm0,  ymmword ptr [r10 +   0]
    vmovdqu ymm1,  ymmword ptr [r10 +  32]
    vmovdqu ymm2,  ymmword ptr [r10 +  64]
    vmovdqu ymm3,  ymmword ptr [r10 +  96]
    vmovdqu ymm4,  ymmword ptr [r10 + 128]
    vmovdqu ymm5,  ymmword ptr [r10 + 160]
    vmovdqu ymm6,  ymmword ptr [r10 + 192]
    vmovdqu ymm7,  ymmword ptr [r10 + 224]
    vmovdqu ymm8,  ymmword ptr [r10 + 256]
    vmovdqu ymm9,  ymmword ptr [r10 + 288]
    vmovdqu ymm10, ymmword ptr [r10 + 320]
    vmovdqu ymm11, ymmword ptr [r10 + 352]
    vmovdqu ymm12, ymmword ptr [r10 + 384]
    vmovdqu ymm13, ymmword ptr [r10 + 416]
    vmovdqu ymm14, ymmword ptr [r10 + 448]
    vmovdqu ymm15, ymmword ptr [r10 + 480]
    jmp api_vecs_loaded
api_load_xmm_only:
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
api_vecs_loaded:

    mov eax, dword ptr gs:[68h]
    mov dword ptr [g_agentLastError], eax
    mov eax, dword ptr [g_targetLastError]
    mov dword ptr gs:[68h], eax

    cmp qword ptr [g_usingAgentStack], 0
    je @F
    mov rax, qword ptr [g_origStackBase]
    mov qword ptr gs:[08h], rax
    mov rax, qword ptr [g_origStackLimit]
    mov qword ptr gs:[10h], rax
@@:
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
