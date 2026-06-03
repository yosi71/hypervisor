;
; launch.asm - Phase 3 VMLAUNCH self-capturing stub
;
; AsmLaunchVm captures the caller's return address and stack pointer
; directly from the hardware stack, writes them into VMCS_GUEST_RIP /
; VMCS_GUEST_RSP, then executes VMLAUNCH.
;
; At entry (x64 ABI - CALL has already pushed the return address):
;   [rsp]   = return address       -> VMCS_GUEST_RIP
;   rsp + 8 = caller RSP (pre-CALL)-> VMCS_GUEST_RSP (same as after a RET)
;
; Return value (RAX):
;   0        = VMLAUNCH succeeded; processor is now in VMX non-root mode
;   non-zero = VMLAUNCH failed;    value is the VM_INSTRUCTION_ERROR field
;
; The key insight: on success, the guest resumes at [rsp] with
; RSP = rsp + 8, which is identical to AsmLaunchVm having returned 0
; normally.  Windows never knows the processor transitioned to non-root mode.
;

VMCS_GUEST_RSP            EQU 0681Ch
VMCS_GUEST_RIP            EQU 0681Eh
VMCS_VM_INSTRUCTION_ERROR EQU 04400h

.CODE

PUBLIC AsmLaunchVm
PUBLIC AsmGetGdtr

; =============================================================================
; AsmGetGdtr
; =============================================================================
;
; void AsmGetGdtr(void *GdtRegister);
;
; Stores the 10-byte GDTR image at the address passed in RCX.
; __sgdt() is absent in some WDK kernel-mode intrin.h configurations;
; this stub is the portable replacement.
;
AsmGetGdtr PROC
    sgdt [rcx]
    ret
AsmGetGdtr ENDP

AsmLaunchVm PROC

    ; Write VMCS_GUEST_RSP = rsp + 8
    ; (caller RSP as it would be after a normal RET — home space still intact)
    lea  rax, [rsp + 8]
    mov  rcx, VMCS_GUEST_RSP
    vmwrite rcx, rax

    ; Write VMCS_GUEST_RIP = [rsp]
    ; (the return address pushed by CALL = first instruction after the call site)
    mov  rax, [rsp]
    mov  rcx, VMCS_GUEST_RIP
    vmwrite rcx, rax

    ; Zero RAX so the guest sees the function as having returned 0 (success).
    xor  eax, eax

    ; Enter VMX non-root mode.  On success this instruction never "returns";
    ; the CPU jumps the guest to VMCS_GUEST_RIP with RSP = VMCS_GUEST_RSP.
    vmlaunch

    ; VMfail: vmlaunch set ZF (VMfailValid) or CF (VMfailInvalid).
    ; Read VM_INSTRUCTION_ERROR and return it to the C caller.
    mov  rcx, VMCS_VM_INSTRUCTION_ERROR
    vmread rax, rcx

    ret

AsmLaunchVm ENDP

END
