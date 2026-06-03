;
; exit_handler.asm - VM-exit dispatch stub
;
; AsmVmExitHandler is the RIP value written into VMCS_HOST_RIP.
; The CPU transfers control here on every VM exit, running at host
; privilege level with RSP = VMCS_HOST_RSP (16-byte aligned).
;
; Stack layout after GPR saves:
;
;   HOST_RSP ──────────────────────────────── (16-byte aligned, entry RSP)
;   HOST_RSP - 0x08 ── R15  (first push)    ─┐
;   HOST_RSP - 0x10 ── R14                   │
;   HOST_RSP - 0x18 ── R13                   │  GUEST_CONTEXT GPR area
;   ...                                        │  (15 × 8 = 0x78 bytes)
;   HOST_RSP - 0x78 ── Rax  (last push=RSP) ─┘  ← GUEST_CONTEXT base  (= RBP)
;
; GUEST_CONTEXT layout in vmcs.h MUST match (R15 first / RAX last):
;   [RBP+0x00] Rax  [RBP+0x08] Rbx  [RBP+0x10] Rcx  [RBP+0x18] Rdx
;   [RBP+0x20] Rsi  [RBP+0x28] Rdi  [RBP+0x30] Rbp
;   [RBP+0x38] R8   [RBP+0x40] R9   [RBP+0x48] R10  [RBP+0x50] R11
;   [RBP+0x58] R12  [RBP+0x60] R13  [RBP+0x68] R14  [RBP+0x70] R15
;
; FxSave area alignment strategy:
;   sub rsp, 512  — make room, pushing RSP ≥ 512 bytes below GUEST_CONTEXT
;   and rsp, -16  — mathematically enforce 16-byte alignment
;   This is OS-independent: no GS-segment access, no pool allocation,
;   no KPCR dependency.  The and instruction is the sole alignment guarantee.
;
; Steps:
;    1. push R15..RAX         — save GPRs; RSP = GUEST_CONTEXT base
;    2. mov rbp, rsp          — pin GUEST_CONTEXT base in RBP
;    3. save IA32_KERNEL_GS_BASE
;    4. sub rsp,512 / and rsp,-16  — carved aligned FxSave area below GUEST_CONTEXT
;    5. fxsave [rsp]          — save XMM0-15, FPU, MXCSR
;    6. mov rcx, rbp / sub rsp,20h / call VmExitDispatcher / add rsp,20h
;    7. restore IA32_KERNEL_GS_BASE
;    8. fxrstor [rsp]         — RSP still at aligned FxSave top (shadow alloc cancelled)
;    9. mov rsp, rbp          — restore RSP to GUEST_CONTEXT base
;   10. pop RAX..R15          — restore all GPRs
;   11. vmresume
;

EXTERN VmExitDispatcher    : PROC
EXTERN g_SavedKernelGsBase : QWORD
EXTERN g_ExitEntryTsc      : QWORD

IA32_KERNEL_GS_BASE EQU 0C0000102h

.CODE

PUBLIC AsmVmExitHandler

AsmVmExitHandler PROC

    ; ── 1. Save all general-purpose registers ────────────────────────────────
    ; Push R15 first (highest address), RAX last (lowest address = new RSP).
    ; RSP after 15 pushes = GUEST_CONTEXT base (0x78 bytes below HOST_RSP).
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rbp
    push rdi
    push rsi
    push rdx
    push rcx
    push rbx
    push rax

    ; ── 2. Pin GUEST_CONTEXT base in RBP ─────────────────────────────────────
    ; RBP will hold this pointer across the fxsave/call/fxrstor sequence.
    ; RBP's original guest value is already saved at [RSP+0x30] on the stack
    ; and will be correctly restored by "pop rbp" in step 10.
    mov  rbp, rsp

    ; Non-volatile register safety: point RSI and R14 at valid kernel memory
    ; so any compiler frame-pointer or callee-save spill in VmExitDispatcher
    ; does not fault on a stale guest-user-mode value in those registers.
    mov  rsi, rbp
    mov  r14, rbp

    ; ── 2.5: Capture hardware entry TSC for TSC-offset correction ───────────
    ; All 15 GPRs are now on the stack inside GUEST_CONTEXT.  RAX, RDX, and
    ; ECX are safe to use as scratch — their guest values are already in the
    ; stack slots and will be restored from there in step 10, not from registers.
    ;
    ; RDTSC fires as close to the true VM-exit moment as possible: after the
    ; mandatory 15-push GPR save but before fxsave (~100-200 cy) and the C
    ; call.  The assembly overhead up to this point is ~20 instructions ≈ 40 cy;
    ; this constant systematic offset is negligible compared to the variable
    ; C-dispatcher cost (typically 500-3000 cy) that we are compensating.
    ;
    ; VmExitDispatcher reads g_ExitEntryTsc[cpu] at its tail, computes:
    ;   overhead = __rdtsc() - entry_tsc
    ; and writes: TSC_OFFSET_new = TSC_OFFSET_old - overhead
    ; making the guest's next RDTSC seamlessly continuous.
    rdtsc                               ; EDX:EAX = TSC  (clobbers RAX, RDX)
    shl   rdx,  32
    or    rax,  rdx                     ; RAX = 64-bit TSC value
    mov   ecx,  DWORD PTR gs:[184h]     ; ECX = KPCR.Prcb.Number (logical CPU index)
    lea   r11,  g_ExitEntryTsc          ; R11 = &g_ExitEntryTsc[0]
    mov   QWORD PTR [r11 + rcx*8], rax  ; g_ExitEntryTsc[cpu] = entry TSC

    ; ── 3. Save IA32_KERNEL_GS_BASE to per-CPU storage ───────────────────────
    ; The VMCS has no host-state field for this MSR; hardware leaves it
    ; unchanged across VM transitions.  Snapshot it so VmExitDispatcher (C++)
    ; cannot corrupt the guest's shadow GS base through any indirect MSR write.
    ;
    ; r10, r11, rax, ecx, rdx are overwritten — all saved in GUEST_CONTEXT.
    mov   r10d, DWORD PTR gs:[184h]      ; r10 = KPCR.Prcb.Number (CPU index)
    lea   r11,  g_SavedKernelGsBase      ; r11 = &g_SavedKernelGsBase[0]
    mov   ecx,  IA32_KERNEL_GS_BASE
    rdmsr                                ; EDX:EAX = IA32_KERNEL_GS_BASE
    shl   rdx, 32
    or    rax, rdx
    mov   QWORD PTR [r11 + r10*8], rax

    ; ── 4. Allocate and align the FxSave area on the stack ───────────────────
    ; sub rsp, 512   pushes RSP at least 512 bytes below the GUEST_CONTEXT frame,
    ;                ensuring no overlap with saved GPRs above.
    ; and rsp, -16   forces RSP to the nearest 16-byte boundary ≤ its current
    ;                value — the only alignment guarantee needed for FXSAVE.
    ; This arithmetic is OS-independent: no GS access, no KPCR, no pool.
    sub  rsp, 512
    and  rsp, 0FFFFFFFFFFFFFFF0h

    ; ── 5. Save FPU / XMM state ──────────────────────────────────────────────
    ; RSP is 16-byte aligned (enforced above).  fxsave stores 512 bytes:
    ; FCW, FSW, FTW, FOP, FIP, FDP, MXCSR, MXCSR_MASK, ST0-ST7, XMM0-XMM15.
    fxsave [rsp]

    ; ── 6. Call VmExitDispatcher(PGUEST_CONTEXT) ─────────────────────────────
    ; RCX = GUEST_CONTEXT pointer (pinned in RBP at step 2).
    ; RSP is 16-byte aligned after step 4.
    ; sub 0x20 (32) → still 16-byte aligned (32 is a multiple of 16).
    ; CALL pushes 8  → callee entry RSP is 8-byte aligned (correct x64 ABI ✓).
    ; add 0x20 after ret → RSP returns to the 16-byte-aligned FxSave top.
    mov  rcx, rbp
    sub  rsp, 20h
    call VmExitDispatcher
    add  rsp, 20h

    ; ── 7. Restore IA32_KERNEL_GS_BASE ───────────────────────────────────────
    mov   r10d, DWORD PTR gs:[184h]
    lea   r11,  g_SavedKernelGsBase
    mov   rax,  QWORD PTR [r11 + r10*8]
    mov   rdx,  rax
    shr   rdx,  32
    mov   ecx,  IA32_KERNEL_GS_BASE
    wrmsr

    ; ── 8. Restore FPU / XMM state ───────────────────────────────────────────
    ; RSP is exactly where it was after the fxsave (add rsp,20h in step 6
    ; cancelled the sub rsp,20h; wrmsr does not touch RSP).
    fxrstor [rsp]

    ; ── 9. Restore RSP to GUEST_CONTEXT base ─────────────────────────────────
    mov  rsp, rbp

    ; ── 10. Restore all general-purpose registers (reverse push order) ────────
    pop  rax
    pop  rbx
    pop  rcx
    pop  rdx
    pop  rsi
    pop  rdi
    pop  rbp
    pop  r8
    pop  r9
    pop  r10
    pop  r11
    pop  r12
    pop  r13
    pop  r14
    pop  r15

    ; ── 11. Re-enter the guest ────────────────────────────────────────────────
    vmresume

    ; VMRESUME failed — #UD makes WinDbg report UNEXPECTED_KERNEL_MODE_TRAP
    ; with P1=6, instantly distinguishable from an unhandled-exit watchdog.
    ud2

AsmVmExitHandler ENDP

; =============================================================================
; AsmReadTr — returns the current Task Register (TR) selector.
;
; extern "C" USHORT AsmReadTr(VOID);
;
; Executes STR AX, zero-extends to RAX, and returns in RAX per x64 ABI.
; Used by InitializeVmcsState to read the per-core TR selector dynamically
; instead of assuming a fixed value (0x40 is not universal on all cores).
; =============================================================================

PUBLIC AsmReadTr

AsmReadTr PROC
    xor   eax, eax
    str   ax
    ret
AsmReadTr ENDP

; =============================================================================
; AsmInvEpt — executes INVEPT to flush EPT-derived translations.
;
; extern "C" VOID AsmInvEpt(ULONG64 Type, PINVEPT_DESCRIPTOR Descriptor);
;
;   RCX = type:
;           1 = single-context  (flush for the EPTP in the descriptor)
;           2 = all-context     (flush all EPT-derived translations)
;   RDX = pointer to 16-byte INVEPT descriptor { EptPointer; Reserved }
; =============================================================================

PUBLIC AsmInvEpt

AsmInvEpt PROC
    invept rcx, oword ptr [rdx]
    ret
AsmInvEpt ENDP

; =============================================================================
; AsmInvlpg — invalidates the TLB entry for a single virtual address.
;
; extern "C" VOID AsmInvlpg(PVOID Va);
;
;   RCX = virtual address whose TLB entry to invalidate.
;
; Required after every PTE modification in the physical scratch-window
; technique so the CPU uses the new physical mapping rather than a stale
; cached translation.  MSVC x64 has no intrinsic for INVLPG.
; =============================================================================

PUBLIC AsmInvlpg

AsmInvlpg PROC
    invlpg [rcx]
    ret
AsmInvlpg ENDP

END
