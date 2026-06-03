#include <intrin.h>
#include <ntddk.h>
#include "vmx.h"
#include "vmcs.h"
#include "ept.h"
#include "msr.h"
#include "graphics.h"
#include "../shared.h"

extern "C" VOID   AsmGetGdtr(_Out_ PVOID GdtRegister);
extern "C" USHORT AsmReadTr (VOID);

//
// 10-byte GDTR image as stored by SGDT in 64-bit mode.
//
#pragma pack(push, 1)
typedef struct _SEGMENT_TABLE_REGISTER
{
    USHORT  Limit;
    ULONG64 Base;
} SEGMENT_TABLE_REGISTER;
#pragma pack(pop)

//
// AdjustControlMsr — SDM Vol. 3C Appendix A.3
//
// Reads a VMX capability MSR whose format is:
//   Bits 31:0  — "allowed 0" settings: if a bit is 1 the control MUST be 1.
//   Bits 63:32 — "allowed 1" settings: if a bit is 0 the control MUST be 0.
//
// Returns the smallest legal value that satisfies RequestedValue together
// with all hardware-mandated constraints.
//
ULONG
AdjustControlMsr(
    _In_ ULONG Msr,
    _In_ ULONG RequestedValue)
{
    ULONGLONG capMsr = __readmsr(Msr);
    ULONG     mustBe1 = (ULONG)(capMsr & 0xFFFFFFFFULL);  // low 32:  OR these in
    ULONG     mayBe1  = (ULONG)(capMsr >> 32);             // high 32: AND these in
    return (RequestedValue | mustBe1) & mayBe1;
}

//
// GetSegmentDescriptor
//
// Returns a pointer to the 8-byte GDT entry selected by Selector.
// The null selector (index bits 15:3 == 0) returns NULL.
//
// Selector layout:
//   Bits 15:3 — GDT/LDT index
//   Bit  2    — TI  (0 = GDT, 1 = LDT)
//   Bits 1:0  — RPL
//
// Byte offset into the table = index * 8 = Selector & ~7.
//
PUINT64
GetSegmentDescriptor(
    _In_ PUINT64 GdtBase,
    _In_ USHORT  Selector)
{
    if ((Selector & ~(USHORT)0x7) == 0)
        return NULL;

    return (PUINT64)((PUCHAR)GdtBase + (Selector & ~(USHORT)0x7));
}

//
// GetSegmentAccessRights
//
// Returns the VMX access-rights (AR) word for the segment identified by
// Selector, by extracting the relevant fields directly from the GDT descriptor.
// This is the direct equivalent of the LAR instruction result adjusted for the
// VMCS format (SDM Vol. 3C §24.4.1).
//
// 64-bit GDT descriptor bit fields used:
//   Bits 47:40 — Access byte (P | DPL[1:0] | S | Type[3:0])  -> AR bits  7:0
//   Bits 55:52 — Flags       (G | D/B | L | AVL)             -> AR bits 15:12
//   Bits 51:48 — Limit[19:16]: NOT part of the AR (reserved 0 in VMCS field)
//
// Bit 16 of the returned value is the "Segment Unusable" flag (VMX_SEGMENT_AR_UNUSABLE).
//
ULONG
GetSegmentAccessRights(
    _In_ USHORT Selector)
{
    if (Selector == 0)
        return VMX_SEGMENT_AR_UNUSABLE;

    SEGMENT_TABLE_REGISTER gdtr = { 0 };
    AsmGetGdtr(&gdtr);

    PUINT64 descriptor = GetSegmentDescriptor((PUINT64)gdtr.Base, Selector);
    if (descriptor == NULL)
        return VMX_SEGMENT_AR_UNUSABLE;

    UINT64 desc = *descriptor;

    ULONG ar  =  (ULONG)((desc >> 40) & 0xFF);          // P, DPL, S, Type  -> bits  7:0
    ar        |= (ULONG)(((desc >> 52) & 0xF) << 12);   // G, D/B, L, AVL   -> bits 15:12

    return ar;
}

//
// InitializeVmcsControls
//
// Writes the four VMCS control fields for the current active VMCS using
// AdjustControlMsr to satisfy all hardware must-be-0/must-be-1 constraints.
//
// Called at IPI_LEVEL from VmxOnIpiCallback after VMPTRLD succeeds.
// Must remain non-paged (no alloc_text PAGE entry).
//
NTSTATUS
InitializeVmcsControls()
{
    //
    // IA32_VMX_BASIC[55] = 1: TRUE capability MSRs are available and expose
    // the real minimum constraints without legacy must-be-1 bits.
    //
    ULONGLONG vmxBasic    = __readmsr(IA32_VMX_BASIC_MSR);
    BOOLEAN   useTrueMsrs = (BOOLEAN)((vmxBasic >> 55) & 1);

    ULONG pinMsr   = useTrueMsrs ? IA32_VMX_TRUE_PINBASED_CTLS_MSR  : IA32_VMX_PINBASED_CTLS_MSR;
    ULONG procMsr  = useTrueMsrs ? IA32_VMX_TRUE_PROCBASED_CTLS_MSR : IA32_VMX_PROCBASED_CTLS_MSR;
    ULONG exitMsr  = useTrueMsrs ? IA32_VMX_TRUE_EXIT_CTLS_MSR      : IA32_VMX_EXIT_CTLS_MSR;
    ULONG entryMsr = useTrueMsrs ? IA32_VMX_TRUE_ENTRY_CTLS_MSR     : IA32_VMX_ENTRY_CTLS_MSR;

    //
    // PIN_CTRL_NMI_EXITING:  NMIs that arrive while the guest is running
    //   cause a VM exit (reason 8) rather than being delivered to the guest
    //   IDT directly.  We defer them via the NMI-window mechanism so the
    //   CPU is never caught executing the hypervisor when the NMI fires.
    //
    // PIN_CTRL_VIRTUAL_NMIS:  the hardware tracks NMI blocking state
    //   automatically.  Guest IRET clears the VMCS "blocking-by-NMI" bit,
    //   opening the NMI window without requiring hypervisor IRET tracking.
    //
    ULONG pinControls  = AdjustControlMsr(pinMsr,
                                          PIN_CTRL_NMI_EXITING |
                                          PIN_CTRL_VIRTUAL_NMIS);
    ULONG procControls  = AdjustControlMsr(procMsr, PROC_CTRL_ACTIVATE_SECONDARY_CTRLS
                                                    | PROC_CTRL_USE_MSR_BITMAPS
                                                    | PROC_CTRL_USE_IO_BITMAPS
                                                    | PROC_CTRL_USE_TSC_OFFSETTING);

    //
    // Power-management passthrough: MWAIT (bit 10) and MONITOR (bit 29)
    // are NOT in the requested set above.  On modern CPUs with TRUE
    // capability MSRs (IA32_VMX_BASIC[55]=1), neither bit is in mustBe1,
    // so AdjustControlMsr already leaves them 0 — no MWAIT or MONITOR VM
    // exits will fire, and intelppm.sys manages C-states transparently.
    //
    // On legacy CPUs (IA32_VMX_BASIC[55]=0, non-TRUE procbased MSR), both
    // bits are in mustBe1 and cannot be cleared.  Detect this and emit a
    // diagnostic.  VmExitDispatcher handles reasons 36/39 with a minimal
    // RIP-advance passthrough so power management degrades gracefully
    // rather than triggering WHEA_124 / MCE.
    //
    {
        ULONGLONG rawProcCap  = __readmsr(procMsr);
        ULONG     procMustBe1 = (ULONG)(rawProcCap & 0xFFFFFFFFULL);

        //
        // IRQL SAFETY: HVPRINT/DbgPrint are FORBIDDEN here.
        // InitializeVmcsControls is called from VmxOnIpiCallback at
        // IPI_LEVEL.  DbgPrint acquires a serialisation lock; if any
        // other CPU holds that lock while waiting for the IPI, the
        // machine hard-freezes with no BSOD.
        //
        // Forced-bit detection is recorded silently; the VmExitDispatcher
        // reason-36 and reason-39 handlers cover the legacy CPU case.
        //
        // Forced-bit inventory (none of these are in our RequestedValue):
        //   bit  7  HLT_EXITING         <- handled by reason-12 (emulates __halt)
        //   bit 10  MWAIT_EXITING        <- handled by reason-36
        //   bit 12  RDTSC_EXITING        <- handled by reason-16 (HandleRdtscExit)
        //   bit 15  CR3_LOAD_EXITING     <- handled by reason-28 (CR_ACCESS emulation)
        //   bit 16  CR3_STORE_EXITING    <- handled by reason-28 (CR_ACCESS emulation)
        //   bit 29  MONITOR_EXITING      <- handled by reason-39
        //   bit 30  PAUSE_EXITING        <- handled by reason-40 (advance RIP only)
        //
        // On modern CPUs (TRUE MSRs) none of these are in mustBe1, so
        // AdjustControlMsr already leaves them 0 and the handlers below
        // are never reached.  They exist as a safety net for legacy CPUs.
        (void)procMustBe1;
    }

    //
    // Build the secondary-control request.  XSAVES/XRSTORS is gated on the
    // hardware capability: the "allowed-1" bits live in the high 32 bits of
    // IA32_VMX_PROCBASED_CTLS2.  Request the bit only when the CPU permits it
    // so AdjustControlMsr does not silently discard a forced-1 requirement.
    //
    ULONG proc2Request  = PROC_CTRL2_ENABLE_EPT
                        | PROC_CTRL2_ENABLE_RDTSCP
                        | PROC_CTRL2_ENABLE_INVPCID;

    ULONGLONG ctls2Cap  = __readmsr(IA32_VMX_PROCBASED_CTLS2_MSR);
    if ((ULONG)(ctls2Cap >> 32) & PROC_CTRL2_ENABLE_XSAVES_XRSTORS)
        proc2Request   |= PROC_CTRL2_ENABLE_XSAVES_XRSTORS;

    ULONG proc2Controls = AdjustControlMsr(IA32_VMX_PROCBASED_CTLS2_MSR, proc2Request);
    ULONG exitControls  = AdjustControlMsr(exitMsr,  VMEXIT_CTRL_HOST_ADDR_SPACE_SIZE
                                                    | VMEXIT_CTRL_LOAD_IA32_EFER
                                                    | VMEXIT_CTRL_ACK_INT_ON_EXIT
                                                    | VMEXIT_CTRL_SAVE_DEBUG_CTRLS        // LBR: save guest IA32_DEBUGCTL on exit
                                                    | VMEXIT_CTRL_LOAD_IA32_PERF_GLOBAL_CTRL);  // PMC: load host value (0) on exit
    ULONG entryControls = AdjustControlMsr(entryMsr, VMENTRY_CTRL_IA32E_MODE_GUEST
                                                    | VMENTRY_CTRL_LOAD_IA32_EFER
                                                    | VMENTRY_CTRL_LOAD_DEBUG_CTRLS       // LBR: load guest IA32_DEBUGCTL on entry
                                                    | VMENTRY_CTRL_LOAD_IA32_PERF_GLOBAL_CTRL); // PMC: load guest value on entry

    //
    // __vmx_vmwrite returns 0=success, 1=VMfailValid, 2=VMfailInvalid.
    //
    if (__vmx_vmwrite(VMCS_CTRL_PIN_EXEC,      pinControls)   != 0) return STATUS_UNSUCCESSFUL;
    if (__vmx_vmwrite(VMCS_CTRL_PROC_EXEC,     procControls)  != 0) return STATUS_UNSUCCESSFUL;
    if (__vmx_vmwrite(VMCS_CTRL_PROC_EXEC2,    proc2Controls) != 0) return STATUS_UNSUCCESSFUL;
    if (__vmx_vmwrite(VMCS_CTRL_VMEXIT_CTRLS,  exitControls)  != 0) return STATUS_UNSUCCESSFUL;
    if (__vmx_vmwrite(VMCS_CTRL_VMENTRY_CTRLS, entryControls) != 0) return STATUS_UNSUCCESSFUL;

    //
    // Exception bitmap: explicitly 0.
    //
    // This bitmap selects which hardware exceptions (#PF=bit14, #GP=bit13, …)
    // are vectored to the VMX handler (reason 8) instead of the guest IDT.
    // We want NONE: all exceptions go directly to the guest.
    //
    // NMIs are caught independently via PIN_CTRL_NMI_EXITING (a pin-based
    // control), not via the exception bitmap.
    //
    // Leaving the bitmap at whatever VMCLEAR left it is unsafe — on some
    // CPU implementations the post-VMCLEAR value is non-zero.
    //
    if (__vmx_vmwrite(VMCS_CTRL_EXCEPTION_BITMAP, 0) != 0) return STATUS_UNSUCCESSFUL;

    //
    // SDM §24.6.20: when ENABLE_XSAVES_XRSTORS is active the XSS-exiting
    // bitmap VMCS field must be written.  Zero means no XSAVES/XRSTORS cause
    // a VM exit — the guest manages its own extended state transparently.
    //
    if (proc2Controls & PROC_CTRL2_ENABLE_XSAVES_XRSTORS)
        if (__vmx_vmwrite(VMCS_CTRL_XSS_EXITING_BITMAP, 0) != 0) return STATUS_UNSUCCESSFUL;

    //
    // Initialise the hardware TSC offset to zero.  The guest was running
    // on bare hardware before VMLAUNCH (no prior hypervisor), so offset=0
    // delivers an unchanged TSC value — a seamless transition.
    // VmExitDispatcher will subtract actual root-mode overhead on each
    // exit to keep the guest's view of time continuously advancing.
    //
    if (__vmx_vmwrite(VMCS_CTRL_TSC_OFFSET, 0) != 0) return STATUS_UNSUCCESSFUL;

    return STATUS_SUCCESS;
}

// =============================================================================
// File-scope helpers for InitializeVmcsState
// =============================================================================

//
// Windows x64 kernel GDT selector constants.
//
#define KGDT64_NULL     0x0000u
#define KGDT64_R0_CODE  0x0010u   // Ring-0 64-bit code  (index 2)
#define KGDT64_R0_DATA  0x0018u   // Ring-0 data         (index 3)
#define KGDT64_R3_DATA  0x002Bu   // Ring-3 data / GS    (index 5, RPL=3)
#define KGDT64_SYS_TSS  0x0040u   // 64-bit TSS          (index 8, 16-byte desc)

//
// Extract the full linear base address from a GDT descriptor.
// For 64-bit system descriptors (S=0, e.g. TSS), the upper 32 bits of
// the base live in the second 8-byte slot of the 16-byte entry.
//
// GdtLimit is the value from the GDTR limit field (max valid byte offset).
// We verify that the full 16-byte descriptor lies within the GDT before
// touching desc+8 to prevent an out-of-bounds read.
//
static ULONG64
VmcsGetSegmentBase(_In_ PUINT64 GdtBase, _In_ USHORT GdtLimit, _In_ USHORT Selector)
{
    if (Selector == 0)
        return 0;

    PUINT64 desc = GetSegmentDescriptor(GdtBase, Selector);
    if (!desc)
        return 0;

    UINT64  d    = *desc;
    ULONG64 base = ((d >> 16) & 0xFFFF)           // Base[15:0]
                 | (((d >> 32) & 0xFF) << 16)      // Base[23:16]
                 | (((d >> 56) & 0xFF) << 24);     // Base[31:24]

    if (!((d >> 44) & 1))                          // S=0: system descriptor (16 bytes)
    {
        //
        // A 64-bit system descriptor (e.g. TSS) spans two consecutive 8-byte
        // GDT slots.  The upper 32-bits of the base address live in bits 31:0
        // of the second slot (desc+8).  Guard this access: the second QWORD
        // ends at byte offset (byteOffset + 15) from the GDT base, which must
        // not exceed GdtLimit.
        //
        ULONG_PTR byteOffset = (ULONG_PTR)((PUCHAR)desc - (PUCHAR)GdtBase);
        if (byteOffset + 15 <= GdtLimit)
            base |= (ULONG64)(*(PULONG)((PUCHAR)desc + 8)) << 32;
    }

    return base;
}

//
// Extract the byte-granular segment limit from a GDT descriptor.
// If G=1 the raw 20-bit limit is scaled by 4 KB: actual = (raw << 12) | 0xFFF.
//
static ULONG
VmcsGetSegmentLimit(_In_ PUINT64 GdtBase, _In_ USHORT Selector)
{
    if (Selector == 0)
        return 0;

    PUINT64 desc = GetSegmentDescriptor(GdtBase, Selector);
    if (!desc)
        return 0;

    UINT64 d     = *desc;
    ULONG  limit = (ULONG)(d & 0xFFFF)
                 | (ULONG)(((d >> 48) & 0xF) << 16);  // Limit[15:0] | Limit[19:16]

    if ((d >> 55) & 1)                                 // G=1: 4 KB granularity
        limit = (limit << 12) | 0xFFF;

    return limit;
}

// =============================================================================
// InitializeVmcsState
// =============================================================================

//
// Convenience macro — fails out of the function on any VMWRITE error.
// __vmx_vmwrite returns 0=success, 1=VMfailValid, 2=VMfailInvalid.
//
#define VMWRITE(field, value) \
    do { \
        if (__vmx_vmwrite((field), (ULONG_PTR)(value)) != 0) \
            return STATUS_UNSUCCESSFUL; \
    } while (0)

//
// Populates all mandatory Guest-State and Host-State VMCS fields for the
// current logical processor.
//
// Guest RSP/RIP are left at 0; the Phase 3 launch stub will patch them
// with the actual values just before VMLAUNCH.
//
// Called at IPI_LEVEL — must remain non-paged.
//
NTSTATUS
InitializeVmcsState(_In_ PVMX_PER_PROCESSOR_STATE State)
{
    SEGMENT_TABLE_REGISTER gdtr = { 0 };
    SEGMENT_TABLE_REGISTER idtr = { 0 };
    AsmGetGdtr(&gdtr);
    __sidt(&idtr);
    PUINT64 gdtBase = (PUINT64)gdtr.Base;

    //
    // Read the Task Register dynamically.  Windows assigns a per-core TSS
    // descriptor; the selector is NOT always 0x40 on every logical processor.
    // AsmReadTr() executes the STR instruction (no MSVC intrinsic exists for it)
    // and returns the current TR selector with RPL bits intact.
    //
    USHORT trSelector = AsmReadTr();

    // ── 64-bit controls: EPT Pointer + MSR Bitmap + I/O Bitmaps + TSC Offset ─
    VMWRITE(VMCS_CTRL_EPTP,        State->EptpValue);
    VMWRITE(VMCS_CTRL_MSR_BITMAP,  State->MsrBitmapPhysical);
    VMWRITE(VMCS_CTRL_IO_BITMAP_A, g_IoBitmapAPhysical);
    VMWRITE(VMCS_CTRL_IO_BITMAP_B, g_IoBitmapBPhysical);
    VMWRITE(VMCS_CTRL_TSC_OFFSET,  0ULL);

    // ── Required: VMCS link pointer (no shadow VMCS) ──────────────────────
    VMWRITE(VMCS_GUEST_VMCS_LINK_PTR, ~0ULL);

    // ── Guest: 16-bit Selectors ───────────────────────────────────────────
    VMWRITE(VMCS_GUEST_CS_SELECTOR,   KGDT64_R0_CODE);
    VMWRITE(VMCS_GUEST_SS_SELECTOR,   KGDT64_R0_DATA);
    VMWRITE(VMCS_GUEST_DS_SELECTOR,   KGDT64_R3_DATA);
    VMWRITE(VMCS_GUEST_ES_SELECTOR,   KGDT64_R3_DATA);
    VMWRITE(VMCS_GUEST_FS_SELECTOR,   KGDT64_NULL);
    VMWRITE(VMCS_GUEST_GS_SELECTOR,   KGDT64_R3_DATA);
    VMWRITE(VMCS_GUEST_TR_SELECTOR,   trSelector);
    VMWRITE(VMCS_GUEST_LDTR_SELECTOR, KGDT64_NULL);

    // ── Guest: Segment Bases ──────────────────────────────────────────────
    VMWRITE(VMCS_GUEST_CS_BASE,   0);
    VMWRITE(VMCS_GUEST_SS_BASE,   0);
    VMWRITE(VMCS_GUEST_DS_BASE,   0);
    VMWRITE(VMCS_GUEST_ES_BASE,   0);
    VMWRITE(VMCS_GUEST_FS_BASE,   __readmsr(IA32_FS_BASE_MSR));

    //
    // Use KPCR.Self (GS:[0x18]) rather than __readmsr(IA32_GS_BASE_MSR).
    // Both should be identical in kernel mode, but the segment read is
    // immune to any edge case where the MSR and the live segment base
    // diverge after an unbalanced SWAPGS.  This matches HOST_GS_BASE.
    //
    // IA32_KERNEL_GS_BASE (MSR 0xC0000102) is NOT a VMCS guest-state field
    // and is not loaded by hardware on VM entry.  The CPU retains the
    // hardware MSR value (user-mode TEB pointer for the current thread),
    // which is the correct shadow-GS value for the guest.  exit_handler.asm
    // saves and restores it across every VM exit via RDMSR/WRMSR.
    //
    VMWRITE(VMCS_GUEST_GS_BASE,   __readgsqword(0x18));
    VMWRITE(VMCS_GUEST_TR_BASE,   VmcsGetSegmentBase(gdtBase, gdtr.Limit, trSelector));
    VMWRITE(VMCS_GUEST_LDTR_BASE, 0);
    VMWRITE(VMCS_GUEST_GDTR_BASE, gdtr.Base);
    VMWRITE(VMCS_GUEST_IDTR_BASE, idtr.Base);

    // ── Guest: Segment Limits ─────────────────────────────────────────────
    VMWRITE(VMCS_GUEST_CS_LIMIT,   VmcsGetSegmentLimit(gdtBase, KGDT64_R0_CODE));
    VMWRITE(VMCS_GUEST_SS_LIMIT,   VmcsGetSegmentLimit(gdtBase, KGDT64_R0_DATA));
    VMWRITE(VMCS_GUEST_DS_LIMIT,   VmcsGetSegmentLimit(gdtBase, KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_ES_LIMIT,   VmcsGetSegmentLimit(gdtBase, KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_FS_LIMIT,   0);
    VMWRITE(VMCS_GUEST_GS_LIMIT,   VmcsGetSegmentLimit(gdtBase, KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_TR_LIMIT,   VmcsGetSegmentLimit(gdtBase, trSelector));
    VMWRITE(VMCS_GUEST_LDTR_LIMIT, 0);
    VMWRITE(VMCS_GUEST_GDTR_LIMIT, gdtr.Limit);
    VMWRITE(VMCS_GUEST_IDTR_LIMIT, idtr.Limit);

    // ── Guest: Segment Access Rights ──────────────────────────────────────
    VMWRITE(VMCS_GUEST_CS_AR_BYTES,   GetSegmentAccessRights(KGDT64_R0_CODE));
    VMWRITE(VMCS_GUEST_SS_AR_BYTES,   GetSegmentAccessRights(KGDT64_R0_DATA));
    VMWRITE(VMCS_GUEST_DS_AR_BYTES,   GetSegmentAccessRights(KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_ES_AR_BYTES,   GetSegmentAccessRights(KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_FS_AR_BYTES,   VMX_SEGMENT_AR_UNUSABLE);
    VMWRITE(VMCS_GUEST_GS_AR_BYTES,   GetSegmentAccessRights(KGDT64_R3_DATA));
    VMWRITE(VMCS_GUEST_TR_AR_BYTES,   GetSegmentAccessRights(trSelector));
    VMWRITE(VMCS_GUEST_LDTR_AR_BYTES, VMX_SEGMENT_AR_UNUSABLE);

    // ── Guest: Control Registers ──────────────────────────────────────────
    VMWRITE(VMCS_GUEST_CR0, __readcr0());
    VMWRITE(VMCS_GUEST_CR3, __readcr3());
    VMWRITE(VMCS_GUEST_CR4, __readcr4());
    VMWRITE(VMCS_GUEST_DR7, 0x400);

    // ── Guest: Execution State ────────────────────────────────────────────
    //
    // RFLAGS is captured from the current hardware state via __readeflags().
    // IF (bit 9) is intentionally left as-is (not forced to 1).
    //
    // This code runs inside KeIpiGenericCall at IPI_LEVEL (IRQL 29).  The
    // hardware has already cleared IF to prevent nested interrupt delivery
    // during the IPI.  The guest RFLAGS must reflect the actual hardware state
    // at VMLAUNCH time — forcing IF=1 while the hardware has IF=0 contradicts
    // the CPU state and causes an immediate deadlock the instant VMLAUNCH
    // succeeds.  The Windows kernel restores IF correctly via POPFQ after the
    // first interrupt or scheduler activation.
    //
    // Rules per Intel SDM §26.3.1.2 (Guest RFLAGS checks):
    //   • Bit  1 : reserved, must be 1.
    //   • Bit  9 : IF — inherited from __readeflags(), not modified.
    //   • Bit 17 : VM (virtual-8086 mode) — must be 0 in IA-32e guest mode.
    //   • Bits 63:22 : reserved, must be 0.
    //
    {
        ULONG_PTR rflags = __readeflags();
        rflags |=  (1ULL <<  1);   // bit 1  : always-1 (reserved)
        rflags &= ~(1ULL << 17);   // bit 17 : VM = 0 (IA-32e requirement)
        rflags &= ~(~(ULONG_PTR)0x3FFFFF);  // bits 63:22 = 0
        VMWRITE(VMCS_GUEST_RFLAGS, rflags);
    }
    VMWRITE(VMCS_GUEST_RSP,                     0);   // Phase 3 launch stub sets real value
    VMWRITE(VMCS_GUEST_RIP,                     0);   // Phase 3 launch stub sets real value
    VMWRITE(VMCS_GUEST_PENDING_DBG_EXCEPTIONS,  0);
    VMWRITE(VMCS_GUEST_INTERRUPTIBILITY_STATE,  0);
    VMWRITE(VMCS_GUEST_ACTIVITY_STATE,          0);

    // ── Guest: IA32_EFER ──────────────────────────────────────────────────
    // Must be written explicitly so the CPU knows the guest runs in IA-32e
    // (64-bit) mode.  Without this, a VM exit / entry may fault because the
    // hardware cannot determine the address-space size from the VMCS alone.
    VMWRITE(VMCS_GUEST_EFER, __readmsr(IA32_EFER_MSR));

    // ── Guest: SYSENTER / Debug MSRs ─────────────────────────────────────
    VMWRITE(VMCS_GUEST_SYSENTER_CS,  __readmsr(IA32_SYSENTER_CS_MSR));
    VMWRITE(VMCS_GUEST_SYSENTER_ESP, __readmsr(IA32_SYSENTER_ESP_MSR));
    VMWRITE(VMCS_GUEST_SYSENTER_EIP, __readmsr(IA32_SYSENTER_EIP_MSR));
    VMWRITE(VMCS_GUEST_DEBUGCTL,     __readmsr(IA32_DEBUGCTL_MSR));

    //
    // IA32_PERF_GLOBAL_CTRL (MSR 0x38F) — Performance Monitor Counter state.
    //
    // Guest: captured now so VMENTRY_CTRL_LOAD_IA32_PERF_GLOBAL_CTRL can
    //   restore the correct enable bits on the very first VM entry.  On every
    //   subsequent exit VmExitDispatcher saves the live MSR value back here.
    //
    // Host:  written as 0 — the hypervisor never uses PMCs, so all hardware
    //   counters are disabled while the CPU is in VMX root mode.  This also
    //   prevents guest PMC configuration from leaking into root-mode perf data.
    //
    VMWRITE(VMCS_GUEST_PERF_GLOBAL_CTRL, __readmsr(0x38F));
    VMWRITE(VMCS_HOST_PERF_GLOBAL_CTRL,  0ULL);

    // ── Host: 16-bit Selectors ────────────────────────────────────────────
    // SDM §26.2.3: CS, SS, TR must not be null; DS/ES/FS/GS may be null
    // in 64-bit host mode.
    VMWRITE(VMCS_HOST_CS_SELECTOR, KGDT64_R0_CODE);
    VMWRITE(VMCS_HOST_SS_SELECTOR, KGDT64_R0_DATA);
    VMWRITE(VMCS_HOST_DS_SELECTOR, KGDT64_NULL);
    VMWRITE(VMCS_HOST_ES_SELECTOR, KGDT64_NULL);
    VMWRITE(VMCS_HOST_FS_SELECTOR, KGDT64_NULL);
    VMWRITE(VMCS_HOST_GS_SELECTOR, KGDT64_NULL);
    VMWRITE(VMCS_HOST_TR_SELECTOR, trSelector);

    // ── Host: Control Registers ───────────────────────────────────────────
    VMWRITE(VMCS_HOST_CR0, __readcr0());

    //
    // HOST_CR3 must map all kernel VA including hypervisor code/data on every
    // VM-exit, regardless of which user-mode process was active when this VMCS
    // was initialised.
    //
    // __readcr3() returns the CURRENT CR3 which:
    //   (a) carries process-specific PCID bits in bits [11:0] on PCIDE systems,
    //   (b) is a snapshot of one particular process context at IPI-init time.
    //
    // On KPTI-enabled Windows (10 v1803+) there are two separate physical page
    // table roots per process: the full kernel root (DirectoryTableBase) and the
    // restricted user-shadow root (UserDirectoryTableBase).  If the wrong root
    // is captured, the host cannot translate its own code VA on VM-exit → #PF
    // in host mode → #DF → BSOD 0x7F.
    //
    // Fix: read KPROCESS.DirectoryTableBase (offset 0x28, stable on all
    // Windows 10/11 x64 builds) from PsInitialSystemProcess (the System/PID-4
    // process).  This gives:
    //   • The raw physical address of the full kernel page tables (no PCID bits).
    //   • A CR3 that maps all kernel VA on every logical processor.
    //   • Independence from whichever user process was running during IPI init.
    //
    ULONG_PTR hostCr3 = *(PULONG_PTR)((PUCHAR)PsInitialSystemProcess + 0x28);

    //
    // Intel SDM §26.2.2: HOST_CR3 bits 11:0 must be zero for VM entry to
    // succeed.  DirectoryTableBase is a stored physical address (not the live
    // CR3 register value) and should be page-aligned, but PCIDE-enabled Windows
    // may place PCID bits in the lower 12 bits of the actual CR3.  Mask them
    // out here unconditionally so the VM entry check always passes.
    //
    hostCr3 &= ~(ULONG_PTR)0xFFF;

    VMWRITE(VMCS_HOST_CR3, hostCr3);

    VMWRITE(VMCS_HOST_CR4, __readcr4());

    // ── Host: Segment Bases ───────────────────────────────────────────────
    VMWRITE(VMCS_HOST_FS_BASE,   __readmsr(IA32_FS_BASE_MSR));

    //
    // HOST_GS_BASE must be the per-CPU KPCR address so that GS-relative
    // accesses (gs:[x]) in the VM-exit handler and any kernel code it calls
    // resolve correctly.
    //
    // We read KPCR.Self (offset 0x18 in the KPCR, always valid in kernel mode)
    // directly from the GS segment rather than the IA32_GS_BASE MSR.  The two
    // are normally identical, but the MSR path has a known divergence risk:
    // after a VM exit the CPU loads HOST_GS_BASE into the GS segment-base
    // register WITHOUT updating the IA32_GS_BASE MSR — future MSR reads would
    // return the guest's stale GS base, not the host KPCR.  Reading from
    // GS:[0x18] avoids the MSR entirely and is the canonical way to obtain the
    // current processor's KPCR address.
    //
    // NOTE on IA32_KERNEL_GS_BASE (MSR 0xC0000102):
    //   Intel provides no VMCS host-state field for this MSR.  It is not saved
    //   or restored by VM transitions.  Writing KPCR to it from the exit handler
    //   would corrupt the guest's shadow GS (which holds the user-mode GS base
    //   when the guest kernel is active).  The exit handler saves and restores
    //   it explicitly via g_SavedKernelGsBase indexed by KPCR.Prcb.Number.
    //
    ULONG_PTR kpcrBase = __readgsqword(0x18);   // KPCR.Self — canonical KPCR VA
    State->KernelGsBase = kpcrBase;
    VMWRITE(VMCS_HOST_GS_BASE, kpcrBase);

    VMWRITE(VMCS_HOST_TR_BASE,   VmcsGetSegmentBase(gdtBase, gdtr.Limit, trSelector));
    VMWRITE(VMCS_HOST_GDTR_BASE, gdtr.Base);
    VMWRITE(VMCS_HOST_IDTR_BASE, idtr.Base);

    // ── Host: IA32_EFER ───────────────────────────────────────────────────
    // The host must advertise IA-32e mode so the CPU uses 64-bit RIP on
    // every VM exit.  Match the current hardware EFER value exactly.
    VMWRITE(VMCS_HOST_EFER, __readmsr(IA32_EFER_MSR));

    // ── Host: SYSENTER MSRs ───────────────────────────────────────────────
    VMWRITE(VMCS_HOST_SYSENTER_CS,  __readmsr(IA32_SYSENTER_CS_MSR));
    VMWRITE(VMCS_HOST_SYSENTER_ESP, __readmsr(IA32_SYSENTER_ESP_MSR));
    VMWRITE(VMCS_HOST_SYSENTER_EIP, __readmsr(IA32_SYSENTER_EIP_MSR));

    // ── Guest + Host: IA32_XSS ────────────────────────────────────────────
    // Only written when ENABLE_XSAVES_XRSTORS is actually active in the
    // VMCS secondary controls.  We read the live VMCS field (not the
    // capability MSR) because AdjustControlMsr may have stripped the bit
    // if this CPU does not permit it — writing the XSS fields when the
    // control is not set causes VMfailValid and aborts InitializeVmcsState.
    {
        SIZE_T secControls = 0;
        if (__vmx_vmread(VMCS_CTRL_PROC_EXEC2, &secControls) == 0 &&
            (secControls & PROC_CTRL2_ENABLE_XSAVES_XRSTORS))
        {
            ULONG64 xssValue = __readmsr(IA32_XSS_MSR);
            __vmx_vmwrite(VMCS_GUEST_IA32_XSS, xssValue);   // soft-fail: ignore return
            __vmx_vmwrite(VMCS_HOST_IA32_XSS,  xssValue);
        }
    }

    // ── Host: Stack Top and VM-Exit Entry Point ───────────────────────────
    // Align the host stack top down to 16 bytes regardless of pool alignment.
    // AsmVmExitHandler relies on HOST_RSP being exactly 16-byte aligned.
    //
    // A 256-byte margin from the top of the 128 KB allocation ensures that
    // _chkstk stack probes and the initial VM-exit frame push sequence never
    // touch an unmapped page at the very end of the buffer.
    //
    ULONG_PTR hostRsp = ((ULONG_PTR)State->HostStack + 128 * 1024 - 256) & ~(ULONG_PTR)0xF;
    VMWRITE(VMCS_HOST_RSP, hostRsp);
    VMWRITE(VMCS_HOST_RIP, (ULONG_PTR)AsmVmExitHandler);

#undef VMWRITE

    return STATUS_SUCCESS;
}

// =============================================================================
// FindTargetProcessPhysical
//
// Walks the Windows EPROCESS circular list using ONLY physical memory reads
// via the per-CPU scratch-PTE window.  No kernel API calls are made — the
// hypervisor never appears in OS call stacks, making this invisible to any
// anti-cheat hook on NtQuerySystemInformation, PsLookupProcessByProcessId,
// or any other OS routine.
//
// Offsets come from g_EprocOffsets, populated in DriverEntry by reading
// NtBuildNumber from KUSER_SHARED_DATA+0x260 and selecting the correct
// per-build layout.  Supports Win10 1903 through Win11 24H2 (and future
// builds via the default/fallback path).
//
// Safety: the CR3 read from KPROCESS.DirectoryTableBase is stripped of
// PCID/flag bits and validated (non-zero, page-aligned, < 64 TB physical)
// before the function returns TRUE.  A corrupt or unresolved CR3 causes a
// FALSE return, preventing any downstream write to an unmapped address.
// =============================================================================
static BOOLEAN
FindTargetProcessPhysical(
    _In_  PVMX_PER_PROCESSOR_STATE state,
    _In_  ULONG                    targetPid,
    _Out_ PULONG64                 outCr3,
    _Out_ PULONG64                 outBase,
    _Out_ PULONG64                 outPeb)
{
    *outCr3  = 0;
    *outBase = 0;
    *outPeb  = 0;

    if (!state || !state->PhysScratchPteVa)    return FALSE;
    if (!g_SystemProcessEproc || !g_KernelCr3) return FALSE;
    if (!g_EprocOffsets.UniqueProcessId)       return FALSE;   // DriverEntry not yet run

    const ULONG64 offDtb   = g_EprocOffsets.DirectoryTableBase;
    const ULONG64 offPid   = g_EprocOffsets.UniqueProcessId;
    const ULONG64 offFlink = g_EprocOffsets.ActiveProcessLinks;
    const ULONG64 offBase  = g_EprocOffsets.SectionBaseAddress;
    const ULONG64 offPeb   = g_EprocOffsets.PebBaseAddress;

    ULONG64 curVa = g_SystemProcessEproc;

    for (ULONG n = 0; n < 1024; n++)
    {
        ULONG64 pidPhys = TranslateVirtualToPhysical(state, g_KernelCr3, curVa + offPid);
        if (!pidPhys) break;

        ULONG64 pid = 0;
        PhysReadBytes(state, pidPhys, &pid, sizeof(pid));

        if ((ULONG)pid == targetPid)
        {
            ULONG64 dtbPhys  = TranslateVirtualToPhysical(state, g_KernelCr3, curVa + offDtb);
            ULONG64 basePhys = TranslateVirtualToPhysical(state, g_KernelCr3, curVa + offBase);
            ULONG64 pebPhys  = TranslateVirtualToPhysical(state, g_KernelCr3, curVa + offPeb);

            if (!dtbPhys || !basePhys) return FALSE;

            ULONG64 cr3 = 0, base = 0, peb = 0;
            PhysReadBytes(state, dtbPhys,  &cr3,  sizeof(cr3));
            PhysReadBytes(state, basePhys, &base, sizeof(base));
            if (pebPhys) PhysReadBytes(state, pebPhys, &peb, sizeof(peb));

            //
            // Safety check: strip PCID/flag bits then validate the CR3.
            // A legitimate CR3 is non-zero, page-aligned, and within a
            // physically reasonable range (< 64 TB, i.e. < 0x1_0000_0000_0000).
            // An out-of-range value indicates a silent read failure; allowing
            // it downstream would corrupt physical memory or crash the system.
            //
            cr3 &= 0x000FFFFFFFFFF000ULL;
            if (cr3 == 0 || cr3 >= 0x1000000000000ULL) return FALSE;

            *outCr3  = cr3;
            *outBase = base;
            *outPeb  = peb;
            return TRUE;
        }

        //
        // Advance: Flink points into the ActiveProcessLinks member of the
        // NEXT EPROCESS.  Subtract the field offset to recover the base.
        //
        ULONG64 flinkPhys = TranslateVirtualToPhysical(
                                state, g_KernelCr3, curVa + offFlink);
        if (!flinkPhys) break;

        ULONG64 flink = 0;
        PhysReadBytes(state, flinkPhys, &flink, sizeof(flink));

        if (flink == g_SystemProcessEproc + offFlink) break;   // list wrapped

        curVa = flink - offFlink;
    }

    return FALSE;
}

// =============================================================================
// VmExitDispatcher
// =============================================================================

//
// =============================================================================
// CheckAndDispatchMailbox
//
// Called at the tail of every VM-exit.  Reads Status from the mailbox physical
// page via the per-CPU scratch-PTE window; if GV_MB_PENDING it executes the
// command and writes Result0/Result1 + GV_MB_DONE (or GV_MB_ERROR) back.
// Cost when idle: one 4-byte PhysReadBytes — negligible on top of any exit.
//
// Supported commands:
//   GV_MB_CMD_READ_PHYS  — Arg0=PhysAddr, Arg1=Size(1..16)
//                           Result0=data[7:0], Result1=data[15:8]
//   GV_MB_CMD_WRITE_PHYS — Arg0=PhysAddr, Arg1=Size(1..16),
//                           Arg2=payload[0..7], Arg3=payload[8..15]
//   GV_MB_CMD_GET_PROC   — Arg0=PID
//                           Result0=Cr3, Result1=BaseAddress, Result2=PebBaseAddress
// =============================================================================
static VOID
CheckAndDispatchMailbox()
{
    if (!g_MailboxPhys) return;

    PVMX_PER_PROCESSOR_STATE mbState = GetCurrentProcessorState();
    if (!mbState || !mbState->PhysScratchPteVa) return;

    //
    // Fast-path idle check: read Status field (+0).
    //
    ULONG mbStatus = GV_MB_IDLE;
    PhysReadBytes(mbState,
                  g_MailboxPhys + offsetof(GV_MAILBOX, Status),
                  &mbStatus, sizeof(mbStatus));
    if (mbStatus != GV_MB_PENDING) return;

    //
    // Read Command and input arguments.
    //
    ULONG   cmd  = GV_MB_CMD_NONE;
    ULONG64 arg0 = 0, arg1 = 0, arg2 = 0, arg3 = 0;
    PhysReadBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Command),
                  &cmd,  sizeof(cmd));
    PhysReadBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Arg0),
                  &arg0, sizeof(arg0));
    PhysReadBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Arg1),
                  &arg1, sizeof(arg1));
    PhysReadBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Arg2),
                  &arg2, sizeof(arg2));
    PhysReadBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Arg3),
                  &arg3, sizeof(arg3));

    //
    // In-flight decryption: undo the client-side XOR applied in MbSubmit /
    // MbWritePhys.  Status is intentionally NOT encrypted — it is the
    // synchronisation primitive polled on the fast idle path.
    //
    // CR3 invariant: this function never reads or writes VMCS_GUEST_CR3.
    // All page-table walks use g_KernelCr3 or an explicit target DTB that
    // is independent of the VMCS guest state, so the guest CR3 can never
    // drift as a side-effect of a mailbox operation.
    //
    if (g_XorKey != 0)
    {
        cmd  ^= (ULONG)(g_XorKey);   // low-32 of key matches ULONG Command
        arg0 ^= g_XorKey;
        arg1 ^= g_XorKey;
        arg2 ^= g_XorKey;
        arg3 ^= g_XorKey;
    }

#ifdef _DEBUG
    ULONG_PTR dbgCr3 = 0;
    __vmx_vmread(VMCS_GUEST_CR3, &dbgCr3);   // snapshot for post-dispatch check
#endif

    ULONG64 result0 = 0, result1 = 0, result2 = 0;
    ULONG   newStatus = GV_MB_ERROR;

    if (cmd == GV_MB_CMD_READ_PHYS && arg0 != 0)
    {
        //
        // Physical memory read — up to 16 bytes returned inline in Result0/1.
        // Clamp size to [1, 16].
        //
        ULONG64 size = (arg1 == 0 || arg1 > 16) ? 8ULL : arg1;
        ULONG   lo   = (ULONG)(size > 8 ? 8 : size);
        ULONG   hi   = (ULONG)(size > 8 ? size - 8 : 0);

        PhysReadBytes(mbState, arg0,     &result0, lo);
        if (hi) PhysReadBytes(mbState, arg0 + 8, &result1, hi);
        newStatus = GV_MB_DONE;
    }
    else if (cmd == GV_MB_CMD_WRITE_PHYS && arg0 != 0)
    {
        //
        // Physical memory write — payload arrives in Arg2 (bytes 0-7) and
        // Arg3 (bytes 8-15).  Clamp size to [1, 16].
        //
        // PhysWriteBytes requires the target range to lie within a single
        // 4 KB page.  Reject cross-page requests rather than split them,
        // keeping this hot path allocation-free.
        //
        ULONG64 size = (arg1 == 0 || arg1 > 16) ? 8ULL : arg1;

        if (((arg0 ^ (arg0 + size - 1)) & ~0xFFFULL) != 0)
        {
            newStatus = GV_MB_ERROR;   // cross-page write rejected
        }
        else
        {
            ULONG lo = (ULONG)(size > 8 ? 8 : size);
            ULONG hi = (ULONG)(size > 8 ? size - 8 : 0);

            PhysWriteBytes(mbState, arg0,     &arg2, lo);
            if (hi) PhysWriteBytes(mbState, arg0 + 8, &arg3, hi);
            newStatus = GV_MB_DONE;
        }
    }
    else if (cmd == GV_MB_CMD_HIDE_PID)
    {
        g_TargetPidToHide = (ULONG)arg0;
        newStatus = GV_MB_DONE;
    }
    else if (cmd == GV_MB_CMD_GET_PROC &&
             g_SystemProcessEproc != 0 && g_KernelCr3 != 0)
    {
        ULONG64 foundCr3 = 0, foundBase = 0, foundPeb = 0;
        if (FindTargetProcessPhysical(mbState, (ULONG)arg0,
                                      &foundCr3, &foundBase, &foundPeb))
        {
            result0   = foundCr3;
            result1   = foundBase;
            result2   = foundPeb;
            newStatus = GV_MB_DONE;
        }
    }
    else if (cmd == GV_MB_CMD_GET_OVERLAY_GPA)
    {
        result0   = g_OverlayGpa[0];
        result1   = g_OverlayOffset[0];
        result2   = g_CachedTargetCr3;   // NVIDIA process CR3 for per-row VIRT_TO_PHYS
        newStatus = (g_OverlayGpa[0] != 0) ? GV_MB_DONE : GV_MB_ERROR;
        DbgPrint("[GV] GET_OVERLAY_GPA: GPA=0x%016llX off=0x%llX cr3=0x%llX -> %s\n",
                 result0, result1, result2,
                 (newStatus == GV_MB_DONE) ? "DONE" : "ERROR(GPA==0)");
    }
    else if (cmd == GV_MB_CMD_GET_OVERLAY_VA)
    {
        result0   = g_OverlayVaBase[0];  // NVIDIA process VMA base VA
        newStatus = (result0 != 0) ? GV_MB_DONE : GV_MB_ERROR;
    }
    else if (cmd == GV_MB_CMD_OV_STREAM_ROW)
    {
        //
        // Direct overlay row write.
        //
        // Arg0 = row index (0 .. GV_OV_MENU_H-1)
        // Arg1 = source stream-buffer PA (client VirtualLock page)
        //
        // Uses g_OverlayRowPa[row] pre-computed at scan time so we never
        // need to walk a potentially-paged-out MEM_MAPPED section at
        // write time.  Handles page-boundary crossings in both src and dst.
        //
        ULONG64 row   = arg0;
        ULONG64 srcPa = arg1;

        if (row >= GV_OV_MENU_H || !srcPa || !g_OverlayRowPa[row])
        {
            newStatus = GV_MB_ERROR;
        }
        else
        {
            ULONG64 dstPa = g_OverlayRowPa[row];
            ULONG   total = GV_OV_MENU_W * 4;   // 1040 bytes
            ULONG   done  = 0;
            UCHAR   buf[256];

            while (done < total)
            {
                ULONG chunk = total - done;
                ULONG srcRem = (ULONG)(0x1000ULL - ((srcPa + done) & 0xFFFULL));
                ULONG dstRem = (ULONG)(0x1000ULL - ((dstPa + done) & 0xFFFULL));
                if (chunk > srcRem) chunk = srcRem;
                if (chunk > dstRem) chunk = dstRem;
                if (chunk > sizeof(buf)) chunk = sizeof(buf);

                PhysReadBytes (mbState, srcPa + done, buf, chunk);
                PhysWriteBytes(mbState, dstPa + done, buf, chunk);
                done += chunk;
            }
            newStatus = GV_MB_DONE;
        }
    }
    else if (cmd == GV_MB_CMD_OV_FB_ROW)
    {
        //
        // DWM ghost-write row: copy one menu row from the client's
        // VirtualLock stream buffer into the driver's NonPagedPool OSD
        // framebuffer (g_Fb.BaseVa).  The DPC running at 16 ms intervals
        // then copies g_Fb → DWM VRAM surface without any VMX root calls.
        //
        // Arg0 = row index (0 .. GV_OV_MENU_H-1)
        // Arg1 = source stream-buffer PA (client VirtualLock page)
        //
        ULONG64 row   = arg0;
        ULONG64 srcPa = arg1;

        if (row >= GV_OV_MENU_H || !srcPa || !g_Fb.BaseVa)
        {
            newStatus = GV_MB_ERROR;
        }
        else
        {
            //
            // Destination: g_Fb row at (GV_OV_MENU_X, GV_OV_MENU_Y + row).
            // g_Fb.BaseVa is NonPagedPool — always present, writable in
            // VMX root mode.  Use PhysReadBytes to safely pull from the
            // client's VirtualLock page then RtlCopyMemory to the kernel VA.
            //
            PUCHAR  dst   = (PUCHAR)g_Fb.BaseVa
                          + (ULONG64)row * g_Fb.Stride
                          + (ULONG64)GV_OV_MENU_X * sizeof(ULONG);
            ULONG   total = GV_OV_MENU_W * 4;   // 1040 bytes
            ULONG   done  = 0;
            UCHAR   buf[256];

            while (done < total)
            {
                ULONG chunk = total - done;
                ULONG srcRem = (ULONG)(0x1000ULL - ((srcPa + done) & 0xFFFULL));
                if (chunk > srcRem) chunk = srcRem;
                if (chunk > sizeof(buf)) chunk = sizeof(buf);

                PhysReadBytes(mbState, srcPa + done, buf, chunk);
                RtlCopyMemory(dst + done, buf, chunk);
                done += chunk;
            }
            newStatus = GV_MB_DONE;
        }
    }
    else if (cmd == GV_MB_CMD_RESCAN)
    {
        //
        // Signal the passive-level rescan thread to call GvFindOverlayBuffer
        // again.  We cannot call it here (VMX root, very high IRQL).
        // The thread polls g_RescanRequested every second.
        //
        InterlockedExchange(&g_RescanRequested, 1);
        newStatus = GV_MB_DONE;
        result0   = 1;
        DbgPrint("[GV] RESCAN requested by client.\n");
    }
    else if (cmd == GV_MB_CMD_VIRT_TO_PHYS)
    {
        ULONG64 cr3;
        if (arg0 != 0)
        {
            //
            // Caller supplied an explicit CR3 — strip PCID/flag bits and use it.
            //
            cr3 = arg0 & 0x000FFFFFFFFFF000ULL;
        }
        else
        {
            //
            // No explicit CR3.  Prefer the live VMCS_GUEST_CR3: when the client
            // spins on CPUID to trigger VM-exits, this exit IS fired from the
            // client's vCPU context, so VMCS_GUEST_CR3 is exactly the client's
            // page-table root — more reliable than the snapshot taken at
            // registration time (g_ClientCr3) which could race a context switch.
            //
            ULONG_PTR rawLive = 0;
            __vmx_vmread(VMCS_GUEST_CR3, &rawLive);
            ULONG64 liveCr3 = (ULONG64)rawLive & 0x000FFFFFFFFFF000ULL;
            cr3 = (liveCr3 != 0) ? liveCr3 : g_ClientCr3;
        }

        result0   = TranslateVirtualToPhysical(mbState, cr3, arg1);
        newStatus = (result0 != 0) ? GV_MB_DONE : GV_MB_ERROR;
        if (result0 == 0)
            DbgPrint("[GV] VIRT_TO_PHYS FAIL: CR3=0x%016llX VA=0x%016llX "
                     "(g_ClientCr3=0x%016llX arg0=0x%llX)\n",
                     cr3, arg1, g_ClientCr3, arg0);
    }
    else if (cmd == GV_MB_CMD_WRITE_BULK)
    {
        ULONG64 dstPa = arg0;
        ULONG64 srcPa = arg1;
        ULONG64 total = (arg2 > 4096) ? 4096 : arg2;   // 4 KB cap per dispatch — keeps per-exit budget < ~20 µs
        //
        // PA safety guards — two tiers:
        //
        //   Tier 1 (sub-1 MB): Reject null / BIOS / SMRAM addresses.
        //                      A valid overlay GPA is always well above 1 MB.
        //
        //   Tier 2 (RAM range): Reject any dstPa that lies within Windows
        //                       system RAM.  g_MaxRamPhysAddr is the highest
        //                       physical RAM byte computed in DriverEntry via
        //                       MmGetPhysicalMemoryRanges.  A discrete NVIDIA
        //                       frame buffer lives in device VRAM above this
        //                       ceiling.  Writing into RAM means our GPA
        //                       calculation is wrong — this is exactly what
        //                       caused the 0xF7 BSOD (pixel data in the stack).
        //
        //
        // Skip the RAM guard for writes that land anywhere inside the locked
        // overlay region.  g_LockedGpa is the buffer BASE; the actual pixel
        // destination is (base + offset), so a point-equality check against
        // g_LockedGpa would never fire and would block every write.
        //
        //
        // Allow the locked-dst exception ONLY for device memory overlays.
        // RAM-backed overlays have non-contiguous physical pages — the GPA
        // the client computed via (gpa + offset) arithmetic is likely WRONG
        // and points to unrelated physical memory.  Writing there corrupts
        // kernel data and causes a hard freeze.  The DPC ghost writer uses
        // MmMapLockedPagesSpecifyCache (page-table-correct VA) instead.
        //
        const BOOLEAN isLockedDst = !g_LockedGpaIsRam
                                 && g_LockedGpa != 0
                                 && dstPa >= g_LockedGpa
                                 && dstPa <  g_LockedGpa + g_OverlayRegionSize[0];
        const BOOLEAN dstInRam = !isLockedDst && GvpIsRamPhysAddr(dstPa);
        if (dstPa < 0x100000ULL || srcPa < 0x100000ULL || total == 0 || dstInRam)
        {
            if (dstInRam)
                DbgPrint("[GV] WRITE_BULK BLOCKED: dstPa=0x%016llX is in "
                         "system RAM — GPA miscalculation.\n",
                         dstPa);
            newStatus = GV_MB_ERROR;
        }
        else
        {
            UCHAR   buf[512];
            ULONG64 done  = 0;
            while (done < total)
            {
                ULONG chunk  = (ULONG)(total - done);
                if (chunk > 512) chunk = 512;
                ULONG srcRem = (ULONG)(0x1000ULL - ((srcPa + done) & 0xFFFULL));
                ULONG dstRem = (ULONG)(0x1000ULL - ((dstPa + done) & 0xFFFULL));
                if (chunk > srcRem) chunk = srcRem;
                if (chunk > dstRem) chunk = dstRem;
                PhysReadBytes(mbState, srcPa + done, buf, chunk);
                PhysWriteBytes(mbState, dstPa + done, buf, chunk);
                done += chunk;
            }
            newStatus = GV_MB_DONE;
        }
    }

#ifdef _DEBUG
    {
        ULONG_PTR dbgCr3After = 0;
        __vmx_vmread(VMCS_GUEST_CR3, &dbgCr3After);
        NT_ASSERT(dbgCr3After == dbgCr3);   // CR3-drift invariant: mailbox must never alter guest CR3
    }
#endif

    //
    // Write results then flip Status last (completion signal to the client).
    // On x86 TSO, prior stores are globally visible before the Status write,
    // so the client's spin on Status sees consistent Result* values.
    //
    PhysWriteBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Result0),
                   &result0, sizeof(result0));
    PhysWriteBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Result1),
                   &result1, sizeof(result1));
    PhysWriteBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Result2),
                   &result2, sizeof(result2));
    PhysWriteBytes(mbState, g_MailboxPhys + offsetof(GV_MAILBOX, Status),
                   &newStatus, sizeof(newStatus));
}

//
// CR_ACCESS exit qualification encodes a register operand in bits 11:8.
// Intel SDM Vol. 3C §27.2.1, Table 27-3.  RSP is not in GUEST_CONTEXT
// (it lives in the VMCS), so reads/writes for reg==4 go through VMCS.
//
static __forceinline ULONG64
GetGuestRegByCode(_In_ PGUEST_CONTEXT Context, _In_ ULONG code)
{
    switch (code & 0xF)
    {
    case  0: return Context->Rax;
    case  1: return Context->Rcx;
    case  2: return Context->Rdx;
    case  3: return Context->Rbx;
    case  4: { ULONG_PTR v = 0; __vmx_vmread(VMCS_GUEST_RSP, &v); return v; }
    case  5: return Context->Rbp;
    case  6: return Context->Rsi;
    case  7: return Context->Rdi;
    case  8: return Context->R8;
    case  9: return Context->R9;
    case 10: return Context->R10;
    case 11: return Context->R11;
    case 12: return Context->R12;
    case 13: return Context->R13;
    case 14: return Context->R14;
    case 15: return Context->R15;
    default: return 0;
    }
}

static __forceinline VOID
SetGuestRegByCode(_Inout_ PGUEST_CONTEXT Context, _In_ ULONG code, _In_ ULONG64 value)
{
    switch (code & 0xF)
    {
    case  0: Context->Rax = value; break;
    case  1: Context->Rcx = value; break;
    case  2: Context->Rdx = value; break;
    case  3: Context->Rbx = value; break;
    case  4: __vmx_vmwrite(VMCS_GUEST_RSP, (ULONG_PTR)value); break;
    case  5: Context->Rbp = value; break;
    case  6: Context->Rsi = value; break;
    case  7: Context->Rdi = value; break;
    case  8: Context->R8  = value; break;
    case  9: Context->R9  = value; break;
    case 10: Context->R10 = value; break;
    case 11: Context->R11 = value; break;
    case 12: Context->R12 = value; break;
    case 13: Context->R13 = value; break;
    case 14: Context->R14 = value; break;
    case 15: Context->R15 = value; break;
    }
}

//
// Minimum TSC interval between rendered frames — approx. 33 ms (~30 FPS) at 3 GHz.
// Tune by multiplying the host TSC frequency (MHz) × 33 000.
// At 3 000 MHz: 3 000 * 33 000 = 99 000 000 ≈ 100 000 000 cycles.
// Kept conservative to avoid Watchdog timeouts on VM exits.
//
#define GV_RENDER_TSC_INTERVAL  100000000ULL

//
// Called from AsmVmExitHandler on every VM exit with a pointer to the
// saved guest general-purpose registers.
//
VOID
VmExitDispatcher(_In_ PGUEST_CONTEXT Context)
{
    //
    // Snapshot the host TSC immediately on entry, before any VMCS reads.
    // Used at the end of the handler to compute exact root-mode overhead
    // and subtract it from TSC_OFFSET (see TSC compensation block below).
    //
    ULONG64 entryTsc = __rdtsc();

    //
    // Read exit reason before anything else so that critical exits can return
    // immediately, before the rendering orchestrator or any telemetry work.
    //
    ULONG_PTR exitReason = 0;
    __vmx_vmread(VMCS_RO_EXIT_REASON, &exitReason);
    ULONG basicReason = (ULONG)(exitReason & 0xFFFF);

    //
    // PMC persistence — save the guest's current IA32_PERF_GLOBAL_CTRL (0x38F)
    // to the VMCS guest-state field on every exit.  VMENTRY_CTRL_LOAD_IA32_PERF_
    // GLOBAL_CTRL will reload this value on the next VM entry, ensuring PMC
    // enable bits set by the guest survive across VM-exit/entry pairs.
    //
    // The RDMSR + VMWRITE cost (~60 cycles) is included in the TSC compensation
    // window (entryTsc captured above), so it is invisible to the guest timer.
    //
    __vmx_vmwrite(VMCS_GUEST_PERF_GLOBAL_CTRL, __readmsr(0x38F));

    //
    // ── Critical-exit fast path ───────────────────────────────────────────────
    //
    // Return before the rendering orchestrator (no VRAM writes, no dirty
    // checks, no string work) for exits that are either catastrophic or
    // so rare that no additional latency is acceptable.
    //
    // EXIT_REASON_TRIPLE_FAULT (2):
    //   Guest exception handling completely failed; VM state is corrupt.
    //   Log the event and return.  VMRESUME will fault again, causing the
    //   VM to be torn down by the VMX framework.
    //
    // EXIT_REASON_TASK_SWITCH (9):
    //   Hardware has already updated CS:RIP to the new task.  No RIP
    //   advance needed; return immediately so the new task runs.  Task
    //   switches are essentially nonexistent in 64-bit Windows.
    //
    if (basicReason == 2)   // EXIT_REASON_TRIPLE_FAULT
    {
        // HVPRINT("[GreenVisor] TRIPLE_FAULT on logical CPU %u.\n",
        //         (ULONG)__readgsdword(0x184));  // DISABLED: barebones mode
        return;
    }
    if (basicReason == 9)   // EXIT_REASON_TASK_SWITCH
    {
        return;
    }
    if (basicReason == 12)  // EXIT_REASON_HLT — intelppm!C1Idle
    {
        //
        // HLT: guest idle instruction executed by intelppm!C1Idle.
        //
        // On modern hardware HLT_EXITING is 0 and this handler is never
        // reached — the physical core halts transparently in VMX non-root
        // mode and resumes when an interrupt arrives.  Passing through is
        // strongly preferred over emulation.
        //
        // On legacy CPUs where the non-TRUE procbased MSR forces
        // HLT_EXITING=1, every C1 idle entry causes a VM exit.  Emulate
        // by halting the physical core in VMX root mode:
        //   1. STI  — interrupts must be enabled for HLT to suspend the core
        //   2. HLT  — suspend until the next interrupt wakes the core
        //   3. CLI  — restore interrupt-disabled VMX root state
        //   4. AdvanceGuestRip — skip the HLT instruction in the guest
        //
        // Without this, HLT exits busy-loop continuously, preventing the
        // CPU from entering any C-state and triggering WHEA_124 / MCE.
        //
        _enable();
        __halt();
        _disable();
        AdvanceGuestRip();
        return;
    }
    if (basicReason == 40)  // EXIT_REASON_PAUSE
    {
        //
        // PAUSE: hint instruction used in spinloops.  Not a C-state entry.
        // On modern hardware PAUSE_EXITING is 0 and this handler is never
        // reached.  On legacy CPUs, just advance past the instruction.
        //
        AdvanceGuestRip();
        return;
    }
    if (basicReason == 18)  // EXIT_REASON_VMCALL
    {
        //
        // VMCALL from guest ring-3 or ring-0 code.
        //
        // Guest software (e.g. Roblox Hyperion anti-cheat) may issue VMCALL
        // to probe for a hypervisor or attempt to invoke hypercall services.
        // In VMX non-root operation, VMCALL always exits to the host (it is
        // unconditionally intercepted, like CPUID).
        //
        // Response: silently ignore — advance RIP past the 3-byte VMCALL
        // encoding (0F 01 C1) and resume the guest.  The probe receives no
        // reply and cannot distinguish this from an unsupported hypercall on
        // a non-GreenVisor hypervisor.
        //
        AdvanceGuestRip();
        return;
    }

    //
    // ── Rendering Orchestrator ───────────────────────────────────────────────
    //
    // Three-layer guard:
    //
    //  [1] CPU pin: only logical processor 0 enters the render path.
    //      KPCR.Prcb.Number is at GS:[0x184] on x64 — valid at any IRQL.
    //
    //  [2] Dirty gate: render only when state has changed since the last
    //      draw (set by CPUID 0x1337 and GvRefreshTelemetryCache).
    //      Dirty is cleared atomically before the draw begins; any new
    //      state change that arrives during rendering sets it again and
    //      triggers a follow-up repaint on the next VM exit.
    //      This eliminates ALL redundant VRAM writes — the render path is
    //      completely idle when the OSD is static.
    //
    //  [3] CAS spinlock: prevents re-entrant draw if an NMI/MCE fires
    //      mid-render on this CPU.  No busy-wait — a failed CAS skips
    //      the frame; the Dirty flag remains set for the next exit.
    //
    if ((ULONG)__readgsdword(0x184) == 0 &&  // [1] CPU 0 only
        g_Fb.BaseVa                       &&  // framebuffer mapped
        g_TelemetryState.DisplayActive    &&  // overlay visible
        g_TelemetryState.Dirty)              // [2] work pending
    {
        if (_InterlockedCompareExchange(     // [3] acquire render lock
                &g_TelemetryState.RenderingLock, 1, 0) == 0)
        {
            //
            // Draw exactly ONE row slice and return immediately.
            // GvRenderNextRow advances State->RenderRow each call and
            // clears State->Dirty only after all 7 slices (title + 6 rows)
            // are done.  While Dirty remains set the orchestrator will call
            // us again on each subsequent VM exit, interleaving Windows
            // execution between every row to prevent TDR / Watchdog events.
            //
            GvRenderNextRow(&g_Fb, &g_TelemetryState);
            _InterlockedExchange(&g_TelemetryState.RenderingLock, 0);
        }
    }

    //
    // basicReason was read at the top of the function (before the rendering
    // orchestrator) to enable the critical-exit fast path above.
    //

    if (basicReason == 16)   // EXIT_REASON_RDTSC — only fires if PROC_CTRL_RDTSC_EXITING is set
    {
        //
        // Hardware TSC offsetting (PROC_CTRL_USE_TSC_OFFSETTING) is the default
        // and preferred path: RDTSC never exits and the hardware applies
        // TSC_OFFSET transparently.  This branch handles the rare case where
        // software RDTSC interception is explicitly enabled.
        //
        HandleRdtscExit(Context);
    }
    else if (basicReason == 10)   // EXIT_REASON_CPUID (Intel SDM Vol. 3C §C.2)
    {
        ULONG leaf = (ULONG)Context->Rax;
        int cpuidResult[4] = { 0, 0, 0, 0 };

        //
        // ── Standard-leaf fast path (MUST be first) ──────────────────────────
        //
        // If EAX is NOT one of our private leaves, execute the real CPUID and
        // return immediately.  This guarantees every system process (services,
        // lsass, csrss …) receives accurate hardware CPUID data.  The early
        // return also gives us an explicit, unambiguous RIP advance on EVERY
        // standard leaf exit.  CheckAndDispatchMailbox() is called here so the
        // MbSubmit spin loop (which uses __cpuid(0) to trigger VM-exits) still
        // gets mailbox service even though we return early.
        //
        {
            const BOOLEAN isCustomLeaf =
                (leaf == 0xDEAD) ||
                (leaf == 0x1337) ||
                (leaf == HYPERVISOR_MAGIC && g_MagicLeafActive);

            if (!isCustomLeaf)
            {
                __cpuidex(cpuidResult, (int)Context->Rax, (int)Context->Rcx);

                if (leaf == 0)
                {
                    if ((ULONG)cpuidResult[0] >= 0x40000000)
                        cpuidResult[0] = 0x20;
                }
                else if (leaf == 1)
                {
                    cpuidResult[2] &= ~(1UL << 31);   // HYPERVISOR_PRESENT = 0
                    cpuidResult[2] &= ~(1UL <<  5);   // VMX               = 0
                }
                else if (leaf >= 0x40000000 && leaf <= 0x400000FF)
                {
                    cpuidResult[0] = 0; cpuidResult[1] = 0;
                    cpuidResult[2] = 0; cpuidResult[3] = 0;
                }

                Context->Rax = (ULONG64)(ULONG)cpuidResult[0];
                Context->Rbx = (ULONG64)(ULONG)cpuidResult[1];
                Context->Rcx = (ULONG64)(ULONG)cpuidResult[2];
                Context->Rdx = (ULONG64)(ULONG)cpuidResult[3];
                AdvanceGuestRip();
                //
                // Only poll the mailbox for leaf 0 — the designated trigger
                // leaf used by MbSubmit's spin loop.  Calling CheckAndDispatch
                // on every CPUID from every process in the system would burn
                // budget on thousands of hot-path exits (leaf 1, 7, 0x80000000
                // …) and risks CLOCK_WATCHDOG_TIMEOUT under load.
                //
                if (leaf == 0)
                    CheckAndDispatchMailbox();
                return;
            }
        }

        //
        // ── OSD Toggle leaf (0x1337) ────────────────────────────────────────
        //
        // The user-mode client executes CPUID(EAX=0x1337) to show or hide
        // the telemetry overlay.  CPUID is always intercepted by VMX, so
        // this requires no I/O bitmap, no port conflict, and no interaction
        // with i8042prt.sys.
        //
        // Response: EAX = 0xDEADBEEF (confirmation), EBX/ECX/EDX = 0.
        //
        //
        // ── CPUID 0xDEAD — Emergency kill-switch ─────────────────────────
        //
        // Any code (user or kernel) can execute CPUID(EAX=0xDEAD) to
        // atomically clear g_EptHooksEnabled, disabling all EPT overlay
        // hooks for the lifetime of this boot.  HandleEptViolation will then
        // recover every subsequent violation with a plain RWX identity entry.
        //
        // Use this to recover the system when the overlay is causing
        // instability, without needing to unload the driver.
        //
        if (leaf == 0xDEAD)
        {
            _InterlockedExchange(&g_EptHooksEnabled, 0);
            Context->Rax = 0xC001C001ULL;   // acknowledgement sentinel
            Context->Rbx = 0;
            Context->Rcx = 0;
            Context->Rdx = 0;
            AdvanceGuestRip();
            return;
        }

        if (leaf == 0x1337)
        {
            _InterlockedXor8(
                (volatile CHAR*)&g_TelemetryState.DisplayActive, 1);

            _InterlockedExchange(&g_TelemetryState.Dirty, 1);

            BOOLEAN nowActive = g_TelemetryState.DisplayActive;

            //
            // STABILITY RECOVERY MODE: EPT hooks are permanently disabled.
            // g_EptHooksEnabled remains 0.  This toggle is intentionally
            // removed until a stable Ring-1 foundation is confirmed.
            //
            // CPUID 0xDEAD still works as an emergency kill-switch if needed.
            //
            // DbgPrint is NOT called here: this handler runs at VM-exit
            // IRQL (interrupts disabled).  DbgPrint acquires the debug
            // spinlock and risks deadlock on SMP systems.
            //

            if (nowActive && g_Fb.BaseVa)
            {
                //
                // Single lightweight render into the NonPagedPool OSD buffer.
                // GvFillRect is a pure store loop — no spinlocks, no paged
                // memory, safe at any IRQL.
                //
                // The 100-frame burst was REMOVED: it caused 64M pixel stores
                // at HIGH IRQL (interrupts disabled), stalling clock interrupts
                // long enough for DLL-init watchdogs to fire (0xc0000142).
                //
                GvRenderFrame(&g_Fb, &g_TelemetryState);
            }

            Context->Rax = 0xDEADBEEFULL;
            Context->Rbx = 0;
            Context->Rcx = 0;
            Context->Rdx = 0;
            AdvanceGuestRip();
            return;
        }

        if (leaf == HYPERVISOR_MAGIC && g_MagicLeafActive)
        {
            //
            // GreenVisor hypercall backdoor.
            // VMCALL from Ring 3 raises #UD; CPUID is always intercepted by VMX
            // and is safe to use as the Ring 3 → Ring -1 channel.
            // EAX = HYPERVISOR_MAGIC; ECX = command.  Reply goes in EBX.
            // All outputs default to 0; only set EBX for recognised commands.
            //
            // ── Pre-authentication gate ──────────────────────────────────────
            // All commands except HV_CMD_REGISTER_MAILBOX require the caller
            // to place GV_PREAUTH_SECRET in RDX before executing CPUID.
            // Unauthorised probes (e.g. generic VM-detection scanners) receive
            // the real hardware CPUID output — the magic leaf is invisible.
            //
            ULONG cmd = (ULONG)Context->Rcx;
            if (cmd != (ULONG)HV_CMD_REGISTER_MAILBOX &&
                (ULONG)Context->Rdx != GV_PREAUTH_SECRET)
            {
                //
                // Unauthorised probe of the magic leaf.
                // Return zeros — consistent with the 0x40000000–0x400000FF
                // hard-mask applied in the else-branch.  Real hardware returns
                // 0 for unsupported extended hypervisor leaves anyway, so this
                // is indistinguishable from a bare-metal machine with no HV.
                //
                Context->Rax = 0;
                Context->Rbx = 0;
                Context->Rcx = 0;
                Context->Rdx = 0;
                AdvanceGuestRip();   // MUST advance — prevents infinite CPUID retry
                return;
            }

            if ((ULONG)Context->Rcx == (ULONG)HV_CMD_PING)
            {
                cpuidResult[1] = (int)HV_PING_REPLY;
            }
            else if ((ULONG)Context->Rcx == (ULONG)HV_CMD_READ_VIRTUAL)
            {
                //
                // Virtual memory read hypercall.
                //
                // The client's assembly wrapper (HvReadVirtual) loaded the
                // address of the HV_READ_VIRTUAL_REQ struct into RSI before
                // executing CPUID, so we read Context->Rsi as the struct VA.
                //
                // All memory accesses go through physical addresses obtained
                // from TranslateVirtualToPhysical + PhysReadBytes/PhysWriteBytes
                // (PTE-swap physical scratch window) — never through guest
                // virtual addresses, and never through MmGetVirtualForPhysical
                // which cannot map user-mode page-table or data frames.
                //
                // On success  EBX = 1.
                // On any error EBX = 0 (cpuidResult[1] already initialised 0).
                //
                do
                {
                    //
                    // Get the per-CPU physical scratch window state.
                    // All memory accesses go through PhysReadBytes /
                    // PhysWriteBytes (PTE-swap + INVLPG) — never through
                    // MmGetVirtualForPhysical, which cannot map user-mode
                    // page-table frames or user-mode data pages.
                    //
                    PVMX_PER_PROCESSOR_STATE state = GetCurrentProcessorState();
                    if (!state || !state->PhysScratchPteVa) break;

                    //
                    // Read guest CR3 from the active VMCS.
                    // Explicitly mask off PCID (bits [11:0]) and upper flags
                    // (bits [63:52]) so the PML4 base address is clean.
                    //
                    ULONG_PTR guestCr3Raw = 0;
                    __vmx_vmread(VMCS_GUEST_CR3, &guestCr3Raw);
                    ULONG64 guestCr3 =
                        (ULONG64)guestCr3Raw & 0x000FFFFFFFFFF000ULL;

                    //
                    // Translate the HV_READ_VIRTUAL_REQ struct pointer (RSI).
                    //
                    ULONG64 reqVa   = Context->Rsi;
                    ULONG64 reqPhys = TranslateVirtualToPhysical(
                                            state, guestCr3, reqVa);
                    if (!reqPhys) break;

                    //
                    // Copy the request struct into a local stack buffer via
                    // the physical scratch window.  Never dereference a guest
                    // virtual address directly.
                    //
                    HV_READ_VIRTUAL_REQ reqBuf = {};
                    PhysReadBytes(state, reqPhys, &reqBuf, sizeof(reqBuf));

                    //
                    // Snapshot fields; apply explicit CR3 mask to caller-
                    // supplied CR3 as well (may carry PCID bits).
                    //
                    ULONG64 targetCr3 =
                        (reqBuf.CR3 ? reqBuf.CR3 : guestCr3)
                        & 0x000FFFFFFFFFF000ULL;
                    ULONG64 targetVa  = reqBuf.TargetAddress;
                    ULONG64 outVa     = reqBuf.OutBuffer;
                    ULONG64 size      = reqBuf.Size;

                    if (size == 0 || size > 0x10000) break;  // 64 KB sanity cap

                    //
                    // Frame-by-frame copy: split at page boundaries for both
                    // source and destination, translate each chunk's VA to a
                    // physical address, read src bytes into a stack staging
                    // buffer, then write to the dst physical page — all via
                    // the physical scratch window.
                    //
                    ULONG64 srcVa  = targetVa;
                    ULONG64 dstVa  = outVa;
                    ULONG64 copied = 0;
                    BOOLEAN ok     = TRUE;

                    while (copied < size)
                    {
                        ULONG64 srcOff = srcVa & 0xFFF;
                        ULONG64 dstOff = dstVa & 0xFFF;
                        ULONG64 chunk  = size - copied;
                        if (chunk > 0x1000 - srcOff) chunk = 0x1000 - srcOff;
                        if (chunk > 0x1000 - dstOff) chunk = 0x1000 - dstOff;

                        ULONG64 srcPhys =
                            TranslateVirtualToPhysical(state, targetCr3, srcVa);
                        ULONG64 dstPhys =
                            TranslateVirtualToPhysical(state, guestCr3,  dstVa);

                        if (!srcPhys || !dstPhys) { ok = FALSE; break; }

                        //
                        // Stage through a stack buffer: read src → buf,
                        // then write buf → dst.  The scratch window can
                        // only map one physical page at a time, so we
                        // cannot hold both mappings simultaneously.
                        //
                        // Buffer limited to 512 bytes to stay below the
                        // _chkstk stack-probe threshold (4096 bytes).
                        //
                        if (chunk > 512) chunk = 512;
                        UCHAR stageBuf[512];
                        PhysReadBytes(state, srcPhys, stageBuf, (ULONG)chunk);
                        PhysWriteBytes(state, dstPhys, stageBuf, (ULONG)chunk);

                        srcVa  += chunk;
                        dstVa  += chunk;
                        copied += chunk;
                    }

                    if (ok) cpuidResult[1] = 1;

                } while (0);
            }
            else if ((ULONG)Context->Rcx == (ULONG)HV_CMD_GET_PROCESS_INFO)
            {
                //
                // EPROCESS list walker — 100 % VMX root, zero OS footprint.
                //
                // Flow:
                //   1. Translate RSI (user-mode VA of HV_GET_PROCESS_INFO_REQ)
                //      using the guest's current CR3.
                //   2. PhysRead the struct to get the target PID.
                //   3. Walk Windows EPROCESS circular list starting from
                //      g_SystemProcessEproc (System/PID-4), using g_KernelCr3
                //      (full kernel CR3 captured at PASSIVE_LEVEL) to translate
                //      each EPROCESS kernel VA — avoids the KVA shadow CR3
                //      problem that occurs when a CPUID exit fires from user mode.
                //   4. On match: read DirectoryTableBase (offset 0x28) and
                //      SectionBaseAddress (offset 0x520).
                //   5. PhysWrite the results back into the caller's struct.
                //      EBX = 1 on success, 0 on any failure.
                //
                // EPROCESS field offsets come from g_EprocOffsets, populated
                // in DriverEntry by reading NtBuildNumber from KUSER_SHARED_DATA
                // and selecting the correct per-build layout.
                //
                const ULONG64 EPROC_DTB    = g_EprocOffsets.DirectoryTableBase;
                const ULONG64 EPROC_PID    = g_EprocOffsets.UniqueProcessId;
                const ULONG64 EPROC_FLINK  = g_EprocOffsets.ActiveProcessLinks;
                const ULONG64 EPROC_BASE   = g_EprocOffsets.SectionBaseAddress;

                do
                {
                    if (!g_SystemProcessEproc || !g_KernelCr3) break;

                    PVMX_PER_PROCESSOR_STATE piState = GetCurrentProcessorState();
                    if (!piState || !piState->PhysScratchPteVa) break;

                    //
                    // Step 1 & 2: read the request struct from user-mode VA.
                    //
                    ULONG_PTR guestCr3Raw = 0;
                    __vmx_vmread(VMCS_GUEST_CR3, &guestCr3Raw);
                    ULONG64 guestCr3 =
                        (ULONG64)guestCr3Raw & 0x000FFFFFFFFFF000ULL;

                    ULONG64 reqVa   = Context->Rsi;
                    ULONG64 reqPhys =
                        TranslateVirtualToPhysical(piState, guestCr3, reqVa);
                    if (!reqPhys) break;

                    HV_GET_PROCESS_INFO_REQ piReq = {};
                    PhysReadBytes(piState, reqPhys, &piReq, sizeof(piReq));

                    //
                    // Step 3: walk EPROCESS list.
                    // Safety cap: 1 024 entries — far more than any real system
                    // has processes; prevents infinite loops if the list is corrupt.
                    //
                    ULONG64 sysProcVa  = g_SystemProcessEproc;
                    ULONG64 kernCr3    = g_KernelCr3;
                    ULONG64 currentVa  = sysProcVa;
                    BOOLEAN piFound    = FALSE;

                    for (ULONG pi = 0; pi < 1024 && !piFound; pi++)
                    {
                        //
                        // Read UniqueProcessId (ULONG_PTR on x64 = 8 bytes).
                        //
                        ULONG64 pidPhys = TranslateVirtualToPhysical(
                                            piState, kernCr3,
                                            currentVa + EPROC_PID);
                        if (!pidPhys) break;

                        ULONG64 procPid = 0;
                        PhysReadBytes(piState, pidPhys, &procPid, sizeof(procPid));

                        if ((ULONG)procPid == piReq.Pid)
                        {
                            //
                            // Step 4: found it — read DTB and image base.
                            //
                            ULONG64 dtbPhys  = TranslateVirtualToPhysical(
                                                piState, kernCr3,
                                                currentVa + EPROC_DTB);
                            ULONG64 basePhys = TranslateVirtualToPhysical(
                                                piState, kernCr3,
                                                currentVa + EPROC_BASE);
                            if (!dtbPhys || !basePhys) break;

                            PhysReadBytes(piState, dtbPhys,
                                          &piReq.Cr3, sizeof(piReq.Cr3));
                            PhysReadBytes(piState, basePhys,
                                          &piReq.BaseAddress,
                                          sizeof(piReq.BaseAddress));
                            piFound = TRUE;
                            break;
                        }

                        //
                        // Advance to next EPROCESS via ActiveProcessLinks.Flink.
                        //
                        ULONG64 flinkPhys = TranslateVirtualToPhysical(
                                              piState, kernCr3,
                                              currentVa + EPROC_FLINK);
                        if (!flinkPhys) break;

                        ULONG64 flink = 0;
                        PhysReadBytes(piState, flinkPhys, &flink, sizeof(flink));

                        //
                        // Detect list wrap-around: Flink points back to the
                        // ActiveProcessLinks member of the System process.
                        //
                        if (flink == sysProcVa + EPROC_FLINK) break;

                        //
                        // EPROCESS base = Flink - offset_of(ActiveProcessLinks)
                        //
                        currentVa = flink - EPROC_FLINK;
                    }

                    if (!piFound) break;

                    //
                    // Step 5: write results back into the caller's struct.
                    //
                    PhysWriteBytes(piState, reqPhys, &piReq, sizeof(piReq));
                    cpuidResult[1] = 1;

                } while (0);
            }
            else if ((ULONG)Context->Rcx == (ULONG)HV_CMD_REGISTER_MAILBOX)
            {
                //
                // One-time mailbox registration handshake.
                //
                // Validation:
                //   RDX == GV_MAILBOX_SECRET  — proves the caller knows the key
                //   RSI != 0                   — mailbox VA must be non-null
                //
                // On success:
                //   g_MailboxPhys     = physical address of the mailbox page
                //   g_ClientCr3       = calling process CR3 (for future VA xlat)
                //   g_MagicLeafActive = FALSE  → CPUID magic leaf permanently gone
                //   EBX = 1
                //
                do
                {
                    if (Context->Rdx != (ULONG64)GV_MAILBOX_SECRET) break;
                    if (!Context->Rsi) break;

                    PVMX_PER_PROCESSOR_STATE regState = GetCurrentProcessorState();
                    if (!regState || !regState->PhysScratchPteVa) break;

                    ULONG_PTR regCr3Raw = 0;
                    __vmx_vmread(VMCS_GUEST_CR3, &regCr3Raw);
                    ULONG64 regCr3 = (ULONG64)regCr3Raw & 0x000FFFFFFFFFF000ULL;

                    ULONG64 mbPhys = TranslateVirtualToPhysical(
                                        regState, regCr3, Context->Rsi);
                    if (!mbPhys) break;

                    g_MailboxPhys     = mbPhys;
                    g_ClientCr3       = regCr3;
                    g_MagicLeafActive = FALSE;  // ← permanent lockout
                    g_XorKey          = Context->Rdi;  // 0 = no obfuscation

                    DbgPrint("[GV] REGISTER_MAILBOX: CR3=0x%016llX  mbPhys=0x%016llX  "
                             "XorKey=0x%llX  mailboxVA=0x%llX\n",
                             g_ClientCr3, g_MailboxPhys,
                             g_XorKey, Context->Rsi);

                    cpuidResult[1] = 1;         // EBX = 1 (success)

                } while (0);
            }
        }

        //
        // Write results back into guest GPR context.
        // Cast through ULONG first to zero-extend: CPUID returns 32-bit values
        // but the guest registers are 64-bit.
        //
        Context->Rax = (ULONG64)(ULONG)cpuidResult[0];
        Context->Rbx = (ULONG64)(ULONG)cpuidResult[1];
        Context->Rcx = (ULONG64)(ULONG)cpuidResult[2];
        Context->Rdx = (ULONG64)(ULONG)cpuidResult[3];

        AdvanceGuestRip();   // MUST advance — prevents infinite CPUID retry
    }
    else if (basicReason == 31)  // EXIT_REASON_MSR_READ
    {
        //
        // Guest executed RDMSR.  Read the real MSR and return EDX:EAX.
        //
        HandleMsrRead(Context);
    }
    else if (basicReason == 32)  // EXIT_REASON_MSR_WRITE
    {
        //
        // Guest executed WRMSR.  Log writes to tracked MSRs; pass through.
        //
        HandleMsrWrite(Context);
    }
    else if (basicReason == 1)   // EXIT_REASON_EXTERNAL_INTERRUPT
    {
        //
        // An external interrupt (timer, DPC, device IRQ, …) fired while the
        // guest was executing.  Because ACK_INT_ON_EXIT is set in the exit
        // controls, the CPU has already acknowledged the interrupt and stored
        // its vector + type in VMCS_RO_VMEXIT_INT_INFO.
        //
        // Without this handler the pending interrupt re-fires on every
        // VMRESUME (the LAPIC keeps re-asserting it) → infinite exit storm
        // → hard freeze within seconds of VMLAUNCH.
        //
        // Fix: copy the exit interrupt-information field directly into the
        // VM-entry interrupt-information field.  The CPU will deliver the
        // interrupt to the guest immediately on the next VMRESUME via the
        // guest IDT — exactly as if the hypervisor were not there.
        //
        // Do NOT advance RIP: an external interrupt does not retire any
        // guest instruction; the guest resumes at the same RIP.
        //
        ULONG_PTR intInfo = 0;
        __vmx_vmread(VMCS_RO_VMEXIT_INT_INFO, &intInfo);
        if (intInfo & (1UL << 31))   // valid bit set
            __vmx_vmwrite(VMCS_CTRL_VMENTRY_INT_INFO_FIELD, intInfo);
    }
    else if (basicReason == 28)  // EXIT_REASON_CR_ACCESS
    {
        //
        // MOV CR3/CR0/CR4 or CLTS — may be forced as a VM exit by the hardware
        // capability MSRs (especially in nested VMware).
        //
        // The exit qualification encodes:
        //   bits  3:0 — CR number
        //   bits  5:4 — access type: 0=MOV to CR, 1=MOV from CR, 2=CLTS
        //   bits 11:8 — source/destination GPR (for MOV to/from CR)
        //
        // Skipping without emulating corrupts CR3 (wrong page table) or CR0/CR4
        // (wrong feature bits) → instant memory corruption → silent freeze.
        //
        ULONG_PTR qual = 0;
        __vmx_vmread(VMCS_RO_EXIT_QUALIFICATION, &qual);
        ULONG crNum      = (ULONG)(qual & 0xFULL);
        ULONG accessType = (ULONG)((qual >> 4) & 0x3ULL);
        ULONG regCode    = (ULONG)((qual >> 8) & 0xFULL);

        if (accessType == 0)   // MOV to CR
        {
            ULONG64 val = GetGuestRegByCode(Context, regCode);
            switch (crNum)
            {
            case 0: __vmx_vmwrite(VMCS_GUEST_CR0, (ULONG_PTR)val); break;
            case 3: __vmx_vmwrite(VMCS_GUEST_CR3, (ULONG_PTR)val); break;
            case 4: __vmx_vmwrite(VMCS_GUEST_CR4, (ULONG_PTR)val); break;
            }
        }
        else if (accessType == 1)  // MOV from CR
        {
            ULONG_PTR val = 0;
            switch (crNum)
            {
            case 0: __vmx_vmread(VMCS_GUEST_CR0, &val); break;
            case 3: __vmx_vmread(VMCS_GUEST_CR3, &val); break;
            case 4: __vmx_vmread(VMCS_GUEST_CR4, &val); break;
            }
            SetGuestRegByCode(Context, regCode, (ULONG64)val);
        }
        else if (accessType == 2)  // CLTS — clear TS (bit 3) in CR0
        {
            ULONG_PTR cr0 = 0;
            __vmx_vmread(VMCS_GUEST_CR0, &cr0);
            cr0 &= ~(ULONG_PTR)(1UL << 3);
            __vmx_vmwrite(VMCS_GUEST_CR0, cr0);
        }
        AdvanceGuestRip();
    }
    else if (basicReason == 48)  // EXIT_REASON_EPT_VIOLATION
    {
        //
        // EPT violation: the guest accessed a physical address with
        // insufficient EPT permissions.  HandleEptViolation logs the
        // faulting GPA/qualification and splits the covering 2 MB page.
        // No RIP advance — guest retries the faulting access after the
        // EPT hierarchy is repaired.
        //
        HandleEptViolation(Context);
    }
    else if (basicReason == 55)  // EXIT_REASON_XSETBV
    {
        //
        // XSETBV writes an extended control register (XCR0 = AVX/SSE state mask).
        // If XSAVES/XRSTORS is enabled in secondary controls, XSETBV may exit.
        // Skipping it leaves XCR0 at its default (SSE only) → any XSAVE/XRSTOR
        // that assumes AVX is enabled will corrupt the FPU context → crash.
        //
        // Emulate by executing the actual _xsetbv intrinsic in host context.
        // ECX = XCR index, EDX:EAX = value.
        //
        _xsetbv((ULONG)Context->Rcx,
                ((ULONG64)(ULONG)Context->Rdx << 32) | (ULONG)Context->Rax);
        AdvanceGuestRip();
    }
    else if (basicReason == 36)  // EXIT_REASON_MWAIT — power-mgmt passthrough
    {
        AdvanceGuestRip();
        return;
    }
    else if (basicReason == 39)  // EXIT_REASON_MONITOR — power-mgmt passthrough
    {
        AdvanceGuestRip();
        return;
    }
    else if (basicReason == 8)   // EXIT_REASON_EXCEPTION_OR_NMI
    {
        //
        // An NMI arrived while the guest was executing (PIN_CTRL_NMI_EXITING
        // is set, so the CPU vectored here instead of the guest IDT).
        //
        // INT_INFO bits[10:8] = interruption type; 2 = NMI.
        // We cannot inject immediately: the guest's NMI-blocking fence
        // (blocking-by-NMI in VMCS_GUEST_INTERRUPTIBILITY_STATE) may still
        // be set.  Enable NMI-window exiting; the hardware will fire
        // EXIT_REASON_NMI_WINDOW (reason 14) the instant the window opens.
        //
        // No RIP advance — exception/NMI exits are not instruction-based.
        //
        ULONG_PTR intInfo = 0;
        __vmx_vmread(VMCS_RO_VMEXIT_INT_INFO, &intInfo);
        if (((intInfo >> 8) & 0x7) == 2)   // type == 2 (NMI)
        {
            ULONG_PTR procCtrl = 0;
            __vmx_vmread(VMCS_CTRL_PROC_EXEC, &procCtrl);
            __vmx_vmwrite(VMCS_CTRL_PROC_EXEC,
                          procCtrl | PROC_CTRL_NMI_WINDOW_EXITING);
        }
    }
    else if (basicReason == 14)  // EXIT_REASON_NMI_WINDOW
    {
        //
        // The guest's NMI window is now open (blocking-by-NMI cleared).
        // Inject the deferred NMI via the VM-entry event-injection field.
        //
        // VMCS_CTRL_VMENTRY_INT_INFO_FIELD format (SDM §24.8.3):
        //   Bit  31     = Valid
        //   Bits 10:8   = Interruption type: 2 = NMI
        //   Bits  7:0   = Vector: 2 (NMI)
        //   → 0x80000202
        //
        __vmx_vmwrite(VMCS_CTRL_VMENTRY_INT_INFO_FIELD,
                      (1UL << 31) | (2UL << 8) | 2UL);

        //
        // Clear NMI-window exiting.  Leaving it set would cause an
        // immediate re-exit on VMRESUME before the guest even executes
        // one instruction.
        //
        ULONG_PTR procCtrl = 0;
        __vmx_vmread(VMCS_CTRL_PROC_EXEC, &procCtrl);
        __vmx_vmwrite(VMCS_CTRL_PROC_EXEC,
                      procCtrl & ~PROC_CTRL_NMI_WINDOW_EXITING);

        // No RIP advance — NMI-window exits are not instruction-based.
    }
    else if (basicReason == 49)  // EXIT_REASON_EPT_MISCONFIGURATION
    {
        //
        // An EPT paging-structure entry has a reserved-field violation
        // (most commonly W=1,R=0 — write-only, which Intel prohibits per
        // SDM Vol. 3C §28.2.3).  Recover by resetting the faulting GPA to
        // a safe identity RWX WB mapping.  No RIP advance — not instruction-based.
        //
        HandleEptMisconfiguration();
    }
    else
    {
        //
        // Unhandled exit reason — trigger an explicit bugcheck so the system
        // produces a dump instead of hanging silently.
        //
        // Parameter layout:
        //   P1 = 0xDEADDEAD  (sentinel)
        //   P2 = basicReason  (Intel exit reason number)
        //   P3 = 0
        //   P4 = 0
        //
        // To diagnose: in WinDbg run
        //   !analyze -v
        //   .exr -1  (show exception record)
        // and check P2 against Intel SDM Table 27-1.
        //
        KeBugCheckEx(0xDEADDEAD, (ULONG_PTR)basicReason, 0, 0, 0);
    }

    //
    // Zero-exit mailbox poll — piggybacks on every natural VM-exit.
    // Included in the TSC compensation window below so variable mailbox
    // latency (e.g. EPROCESS list walk) is also masked from the guest.
    //
    CheckAndDispatchMailbox();

    //
    // ── Incremental OSD rendering ─────────────────────────────────────────
    //
    // Draw exactly one row of the telemetry OSD per VM exit, keeping the
    // per-exit render budget under GV_ROW_TIMEOUT_CYCLES (~50 µs).
    //
    // Guards (all must be true before entering):
    //   • g_Fb.BaseVa != NULL        — framebuffer was mapped successfully
    //   • DisplayActive              — OSD is set to visible
    //   • logical processor == 0     — single renderer; avoids RenderRow races
    //   • RenderingLock CAS succeeds — prevents re-entrant calls if two CPUs
    //                                  both pass the processor check on a NUMA
    //                                  topology that has multiple CPU-0 siblings
    //
    // GvRenderFrame draws the complete panel (title + 6 data rows) in one call.
    // Every row gets a solid GvFillRect background fill, so DWM compositor
    // pixels are continuously overwritten without the stripe artefacts of
    // the incremental slice approach.
    //
    // EPT shadowing is unaffected: HandleEptViolation operates on every exit
    // independently — enabling OSD rendering does not disable that path.
    //
    if (g_Fb.BaseVa &&
        g_TelemetryState.DisplayActive &&
        (ULONG)__readgsdword(0x184) == 0)   // KPRCB.Number — logical processor index
    {
        if (_InterlockedCompareExchange(&g_TelemetryState.RenderingLock, 1, 0) == 0)
        {
            static ULONG s_ExitCount = 0;
            ULONG n = ++s_ExitCount;
            //
            // Gate: render every 256th VM exit.
            // GvRenderFrame now contains only GvFillRect (pure store loop,
            // no DbgPrint, no spinlocks) — safe at HIGH IRQL.
            //
            // DbgPrint is FORBIDDEN inside this block: VM-exit runs with
            // interrupts disabled (effectively HIGH_LEVEL).  DbgPrint
            // acquires the serial-port spinlock and deadlocks if another
            // core holds it.  All logging is done outside the hypervisor.
            //
            if ((n & 0xFF) == 0)
                GvRenderFrame(&g_Fb, &g_TelemetryState);

            _InterlockedExchange(&g_TelemetryState.RenderingLock, 0);
        }
    }

    //
    // TSC compensation — subtract every cycle spent in VMX root from
    // TSC_OFFSET so the guest sees a perfectly continuous, bare-metal TSC.
    //
    // Mechanism: hardware TSC offsetting (PROC_CTRL_USE_TSC_OFFSETTING)
    // makes the guest's RDTSC return  hw_rdtsc + TSC_OFFSET.  By
    // decrementing TSC_OFFSET by |exitTsc - entryTsc| we cancel the
    // root-mode wall-time that elapsed, making any RDTSC executed by the
    // guest immediately after VMRESUME return exactly the value it would
    // have returned had the hypervisor never run.
    //
    // ⚠  Bare-metal only.  In a nested hypervisor (VMware, Hyper-V) each
    //    VMREAD/VMWRITE is itself a VM-exit into L0 costing 50,000–
    //    150,000 cycles.  Accumulating those costs here makes TSC_OFFSET
    //    drift to a large negative value within ~30 seconds; the NT
    //    scheduler sees all timer deadlines as already expired and the
    //    system seizes with no BSOD.  Disable this block if running nested.
    //
    {
        ULONG64   exitTsc = __rdtsc();
        ULONG64   delta   = exitTsc - entryTsc;

        ULONG_PTR tscOff  = 0;
        __vmx_vmread(VMCS_CTRL_TSC_OFFSET, &tscOff);
        ULONG64 newOff = (ULONG64)((LONG64)(LONG_PTR)tscOff - (LONG64)delta);
        __vmx_vmwrite(VMCS_CTRL_TSC_OFFSET, (ULONG_PTR)newOff);
    }
}
