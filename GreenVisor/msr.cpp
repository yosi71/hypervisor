#include <ntifs.h>
#include <ntddk.h>
#include <intrin.h>
#include "vmx.h"
#include "vmcs.h"
#include "msr.h"

#ifdef ALLOC_PRAGMA
// SetMsrHook is non-paged: called from VmxOnIpiCallback at HIGH_IRQL.
// FilterProcessList is non-paged: called from VmExitDispatcher.
#endif

// =============================================================================
// VMX exit handler globals
// =============================================================================

extern "C" ULONG64 g_SavedKernelGsBase[SYSCALL_STACK_CORES_MAX] = {};
extern "C" ULONG64 g_ExitEntryTsc[SYSCALL_STACK_CORES_MAX]      = {};

extern "C" ULONG64 g_SystemProcessEproc = 0;
extern "C" ULONG64 g_KernelCr3          = 0;
extern "C" ULONG64 g_MailboxPhys        = 0;
extern "C" ULONG64 g_ClientCr3          = 0;
extern "C" BOOLEAN g_MagicLeafActive    = TRUE;
extern "C" PVOID   g_DriverBase         = NULL;
extern "C" SIZE_T  g_DriverSize         = 0;

extern "C" ULONG   g_TargetPidToHide = 0;
extern "C" ULONG64 g_XorKey          = 0;   // per-session mailbox obfuscation key

extern "C" GV_EPROCESS_OFFSETS g_EprocOffsets = {};  // filled by DriverEntry before VMLAUNCH
extern "C" ULONG64        g_OsdPagePhys   = 0;    // physical address of the NonPagedPool OSD buffer
extern "C" ULONG64        g_OverlayGpa[6]        = {};  // up to 6 candidate GPAs (double-buffer / multi-alloc)
extern "C" ULONG64        g_OverlayOffset[6]     = {};  // byte offset within each candidate to the first pixel page
extern "C" ULONG64        g_OverlayRegionSize[6] = {};  // VMA RegionSize of each candidate
extern "C" PVOID          g_OverlayDirectVa[6]   = {};  // kernel VA for ghost writes
extern "C" ULONG64        g_OverlayVaBase[6]     = {};  // NVIDIA process VA of VMA base
extern "C" PMDL           g_OverlayMdl[6]        = {};  // MDL when MmMapLockedPagesSpecifyCache was used
extern "C" BOOLEAN        g_LockedGpaIsRam        = FALSE; // TRUE when g_LockedGpa is RAM-backed
extern "C" ULONG          g_OverlayGpaCount      = 0;   // number of valid entries in g_OverlayGpa[]
extern "C" ULONG64        g_MaxRamPhysAddr        = 0;   // set by DriverEntry via MmGetPhysicalMemoryRanges
extern "C" ULONG64        g_LockedGpa             = 0;   // permanently locked overlay GPA (devMem=1, never cleared)
extern "C" volatile LONG  g_RescanRequested       = 0;   // set by GV_MB_CMD_RESCAN; cleared by rescan thread
extern "C" ULONG64        g_OverlayRowPa[256]     = {};  // PA of first byte of each overlay row (scan-time snapshot)
extern "C" ULONG64        g_RwOverlayVa           = 0;   // DWM VA of the PAGE_READONLY display scanout surface
extern "C" ULONG64        g_RwOverlaySz           = 0;   // size of the read-only scanout surface
extern "C" ULONG64        g_RwOverlayOff          = 0;   // pixel start offset within the read-only scanout surface
extern "C" ULONG64        g_RwOverlayVa2          = 0;   // second PAGE_READONLY scanout slot (best-match runner-up)
extern "C" ULONG64        g_RwOverlaySz2          = 0;   // size of second RO scanout surface
extern "C" ULONG64        g_RwOverlayOff2         = 0;   // pixel start offset of second RO scanout surface
extern "C" PVOID          g_IntelGttMmioVa        = NULL; // mapped GTTMMADR for IGD register reads
extern "C" PVOID          g_IntelApertureVa       = NULL; // mapped GMADR aperture for display writes
extern "C" ULONG64        g_IntelAperturePhys     = 0;   // physical base of Intel GMADR BAR
extern "C" ULONG64        g_IntelApertureSize     = 0;   // size of GMADR mapping
extern "C" PVOID          g_NvidiaVramVa          = NULL; // mapped NVIDIA BAR1 VRAM aperture
extern "C" ULONG64        g_NvidiaVramPhys        = 0;   // NVIDIA BAR1 physical base
extern "C" ULONG64        g_NvidiaVramSize        = 0;   // BAR1 mapping size
extern "C" volatile ULONG64 g_NvidiaScanoutOff    = 0;   // VRAM byte offset of display pixel row 0

//
// Per-range physical memory table — populated once in DriverEntry.
// GvpIsRamPhysAddr() checks against each entry so a GPU BAR sitting
// in a PCIe hole below g_MaxRamPhysAddr is correctly classified as
// device memory rather than falsely rejected.
//
#define GV_MAX_RAM_RANGES 64
static PHYSICAL_MEMORY_RANGE s_RamRanges[GV_MAX_RAM_RANGES];
static ULONG                 s_RamRangeCount = 0;

extern "C" VOID
GvpInitRamRanges(_In_ PVOID rawRanges)
{
    PPHYSICAL_MEMORY_RANGE r = (PPHYSICAL_MEMORY_RANGE)rawRanges;
    s_RamRangeCount = 0;
    for (ULONG i = 0;
         r[i].NumberOfBytes.QuadPart != 0 && i < GV_MAX_RAM_RANGES;
         i++)
    {
        s_RamRanges[i]  = r[i];
        s_RamRangeCount = i + 1;
    }
}

extern "C" BOOLEAN
GvpIsRamPhysAddr(_In_ ULONG64 pa)
{
    for (ULONG i = 0; i < s_RamRangeCount; i++)
    {
        ULONG64 base = (ULONG64)s_RamRanges[i].BaseAddress.QuadPart;
        ULONG64 top  = base + (ULONG64)s_RamRanges[i].NumberOfBytes.QuadPart;
        if (pa >= base && pa < top)
            return TRUE;
    }
    return FALSE;
}

extern "C" VOID
GvUnmapOverlayDirectVa(ULONG slot)
{
    if (slot >= 3) return;
    if (g_OverlayDirectVa[slot])
    {
        if (g_OverlayMdl[slot])
        {
            MmUnmapLockedPages(g_OverlayDirectVa[slot], g_OverlayMdl[slot]);
            IoFreeMdl(g_OverlayMdl[slot]);
            g_OverlayMdl[slot] = NULL;
        }
        else
        {
            MmUnmapIoSpace(g_OverlayDirectVa[slot], g_OverlayRegionSize[slot]);
        }
        g_OverlayDirectVa[slot] = NULL;
    }
}

extern "C" volatile LONG  g_EptHooksEnabled      = 0;   // SAFE-START: 0 = passive (no shadow swaps); CPUID(0x1337) sets to 1
extern "C" GV_FRAMEBUFFER g_Fb            = {};   // filled by GvInitOsdBuffer()
extern "C" LONG           g_FbInitStatus  = 0;   // 0=uninit  1=ok  -2=alloc failed

extern "C" PVOID   g_IoBitmapAVirtual  = NULL;
extern "C" ULONG64 g_IoBitmapAPhysical = 0;
extern "C" PVOID   g_IoBitmapBVirtual  = NULL;
extern "C" ULONG64 g_IoBitmapBPhysical = 0;


extern "C" TELEMETRY_STATE g_TelemetryState = { true,  0, false, 0, 0, false, 0, 0, 0, 0 };


extern "C" GV_ENTITY_TABLE  g_EntityTable    = {};
extern "C" GV_SYSTEM_CONTEXT g_SystemContext = {};

// =============================================================================
// Internal helper
// =============================================================================

//
// Sets or clears a single bit at position bitIndex within the byte array.
//
static VOID
SetBitmapBit(_Inout_ PUCHAR bitmap, _In_ ULONG bitIndex, _In_ BOOLEAN set)
{
    ULONG byteIdx = bitIndex / 8;
    ULONG bitPos  = bitIndex % 8;
    if (set)
        bitmap[byteIdx] |=  (UCHAR)(1u << bitPos);
    else
        bitmap[byteIdx] &= ~(UCHAR)(1u << bitPos);
}

// =============================================================================
// SetMsrHook
// =============================================================================

//
// Enables or disables VM-exit interception for the given MSR on the calling
// processor.  Must be called at PASSIVE_LEVEL after AllocateVmxResources.
//
// Supports:
//   Low  range : 0x00000000 - 0x00001FFF
//   High range : 0xC0000000 - 0xC0001FFF
//
VOID
SetMsrHook(_In_ ULONG Msr, _In_ BOOLEAN Read, _In_ BOOLEAN Write)
{
    PVMX_PER_PROCESSOR_STATE state = GetCurrentProcessorState();
    if (!state || !state->MsrBitmapVirtual)
        return;

    PUCHAR bitmap = (PUCHAR)state->MsrBitmapVirtual;

    if (Msr <= 0x00001FFF)
    {
        if (Read)  SetBitmapBit(bitmap + MSR_BITMAP_LOW_READ,  Msr, TRUE);
        if (Write) SetBitmapBit(bitmap + MSR_BITMAP_LOW_WRITE, Msr, TRUE);
    }
    else if (Msr >= 0xC0000000 && Msr <= 0xC0001FFF)
    {
        ULONG index = Msr - 0xC0000000;
        if (Read)  SetBitmapBit(bitmap + MSR_BITMAP_HIGH_READ,  index, TRUE);
        if (Write) SetBitmapBit(bitmap + MSR_BITMAP_HIGH_WRITE, index, TRUE);
    }
    else
    {
        return;
    }
}

// =============================================================================
// FilterProcessList
// =============================================================================

//
// Walks the SYSTEM_PROCESS_INFORMATION singly-linked list at Buffer and
// unlinks any entry whose UniqueProcessId == g_TargetPidToHide by adjusting
// the previous entry's NextEntryOffset to skip over it.
//
// Edge cases handled:
//   - First-entry match: skipped (cannot unlink without moving the caller's
//     buffer pointer; a production implementation would copy the next entry
//     over the first and adjust offsets accordingly).
//   - Last-entry match: prev->NextEntryOffset is set to 0.
//   - Consecutive matches: each iteration re-checks after relinking.
//
VOID
FilterProcessList(_In_ PVOID Buffer)
{
    if (!Buffer || !g_TargetPidToHide)
        return;

    PSYSTEM_PROCESS_INFORMATION prev    = NULL;
    PSYSTEM_PROCESS_INFORMATION current =
        (PSYSTEM_PROCESS_INFORMATION)Buffer;

    for (;;)
    {
        ULONG pid = (ULONG)(ULONG_PTR)current->UniqueProcessId;

        if (pid == g_TargetPidToHide && prev != NULL)
        {
            if (current->NextEntryOffset == 0)
            {
                //
                // Hidden entry is the last one: terminate the list at prev.
                //
                prev->NextEntryOffset = 0;
            }
            else
            {
                //
                // Hidden entry is in the middle: chain prev to the entry
                // after the hidden one.
                //
                prev->NextEntryOffset += current->NextEntryOffset;
            }
            //
            // Do NOT advance prev so the same position is re-checked in
            // case the next entry also matches (rare but possible).
            //
        }
        else
        {
            prev = current;
        }

        if (current->NextEntryOffset == 0)
            break;

        current = (PSYSTEM_PROCESS_INFORMATION)
                  ((PUCHAR)current + current->NextEntryOffset);
    }
}

// =============================================================================
// HandleMsrRead  (EXIT_REASON_MSR_READ, reason 31)
// =============================================================================

//
// The guest executed RDMSR.  ECX holds the MSR address.
//
VOID
HandleMsrRead(_Inout_ PGUEST_CONTEXT Context)
{
    ULONG msr = (ULONG)Context->Rcx;

    //
    // ── Hyper-V enlightenment MSR range (0x40000000–0x400000FF) ──────────────
    //
    // These synthetic MSRs are part of the Hyper-V TLFS and do NOT exist in
    // hardware.  Calling __readmsr on them would raise #GP in VMX root mode,
    // which the CPU delivers as a double-fault and BSODs the machine.
    //
    // Return 0 for every read in this range.  This simultaneously:
    //   a) prevents the #GP double-fault BSOD;
    //   b) hides every Hyper-V enlightenment capability from the guest;
    //   c) makes nt!KeQueryHypervisorPresence see no enlightenments → reports 0.
    //
    // MSRs outside the bitmap's two standard ranges (0–0x1FFF and
    // 0xC0000000–0xC0001FFF) always trigger a VM exit, so no bitmap entry
    // is required to intercept this range.
    //
    if (msr >= 0x40000000 && msr <= 0x400000FF)
    {
        //
        // Synthetic Hyper-V MSR: return 0 in EDX:EAX and advance guest RIP.
        // AdvanceGuestRip() does the mandatory VMREAD+VMWRITE so the guest
        // does NOT retry the RDMSR instruction (infinite VM-Exit storm).
        //
        Context->Rax = 0;
        Context->Rdx = 0;
        AdvanceGuestRip();
        return;
    }

    //
    // ── IA32_VMX capability MSR range (0x480–0x491) ──────────────────────────
    //
    // These MSRs encode the VT-x capability bitmasks (pin/proc/exit/entry
    // controls, EPT/VPID capabilities, etc.).  On bare metal they return
    // non-zero values that prove VMX is active and configured.
    //
    // Returning 0 for every read in this range makes the guest observe a CPU
    // that advertises NO VMX capabilities — indistinguishable from a CPU with
    // VT-x permanently disabled in firmware.
    //
    // Safe to call before __readmsr: MSRs in this range always exit (they fall
    // outside the MSR bitmap's two covered windows 0–0x1FFF / 0xC0000000–
    // 0xC0001FFF), so we always reach this handler for them.
    //
    if (msr >= 0x480 && msr <= 0x491)
    {
        Context->Rax = 0;
        Context->Rdx = 0;
        AdvanceGuestRip();
        return;
    }

    ULONGLONG value = __readmsr(msr);

    //
    // ── IA32_FEATURE_CONTROL shadow (MSR 0x3A) ───────────────────────────────
    //
    // Firmware sets bit 0 (Lock), bit 1 (VMXON in SMX), and bit 2 (VMXON
    // outside SMX) before booting.  Bit 2 in particular is the tell-tale sign
    // that VMXON was permitted and likely executed.
    //
    // We clear bits 1 and 2 (VMX enable) while KEEPING bit 0 (Lock) set.
    // This presents a "locked, VMX-disabled" state — indistinguishable from a
    // CPU that has VMX support but firmware never enabled it.  Clearing the
    // lock bit would expose the fake: a physically-locked MSR cannot be
    // unlocked, so a guest WRMSR would #GP and betray the hypervisor.
    // All other bits (SGX, SENTER, etc.) pass through unchanged.
    //
    if (msr == IA32_FEATURE_CONTROL_MSR)
    {
        //
        // Clear VMX enable bits (1 = VMXON-in-SMX, 2 = VMXON-outside-SMX) to
        // hide the active hypervisor.  Keep bit 0 (Lock) as the hardware set it
        // so the field appears locked-but-VMX-disabled — a valid bare-metal
        // state.  Clearing the lock bit would make the field appear UNLOCKED,
        // and if the guest attempted a WRMSR on a physically-locked MSR it
        // would fault, revealing the illusion.
        //
        value &= ~((1ULL << 1)                               // bit 1: VMXON in SMX
                 | IA32_FEATURE_CONTROL_VMXON_OUTSIDE_SMX); // bit 2: VMXON outside SMX
        value |=   IA32_FEATURE_CONTROL_LOCK_BIT;            // bit 0: lock must stay 1
    }
    Context->Rax = (ULONG64)(ULONG)(value & 0xFFFFFFFF);
    Context->Rdx = (ULONG64)(ULONG)(value >> 32);

    AdvanceGuestRip();   // MUST advance — otherwise guest retries RDMSR forever
}

// =============================================================================
// HandleRdtscExit  (EXIT_REASON_RDTSC, reason 16)
// =============================================================================
//
// Software RDTSC handler — only invoked when PROC_CTRL_RDTSC_EXITING is set
// in the primary execution controls.  By default GreenVisor uses hardware TSC
// offsetting (PROC_CTRL_USE_TSC_OFFSETTING + VmExitDispatcher overhead
// correction) which is zero-exit and strictly more stealthy.  This function
// exists as an explicit fallback for environments where software RDTSC
// interception is required (e.g. dual-monitor setups, L2 nested hypervisors).
//
// Guest-visible TSC = hardware_rdtsc + current_TSC_OFFSET
// (identical to what hardware computes when RDTSC_EXITING is clear)
//
// To enable: add PROC_CTRL_RDTSC_EXITING to the procControls bitmask in
// InitializeVmcsControls() and call this function from VmExitDispatcher
// for basicReason == 16.
//
VOID
HandleRdtscExit(_Inout_ PGUEST_CONTEXT Context)
{
    //
    // Snapshot hardware TSC in VMX root (no offset applied in root mode).
    //
    ULONG64 rawTsc = __rdtsc();

    //
    // Fetch the current signed TSC_OFFSET from the VMCS.
    // The field is 64-bit; __vmx_vmread stores it in a ULONG_PTR.
    // Cast via LONG_PTR to sign-extend before adding to rawTsc.
    //
    ULONG_PTR tscOffset = 0;
    __vmx_vmread(VMCS_CTRL_TSC_OFFSET, &tscOffset);

    ULONG64 guestTsc = rawTsc + (ULONG64)(LONG64)(LONG_PTR)tscOffset;

    //
    // Write EDX:EAX (high 32 bits : low 32 bits) back to the guest context.
    // Upper 32 bits of RAX/RDX are zeroed — matches real RDTSC behaviour.
    //
    Context->Rax = guestTsc & 0xFFFFFFFF;
    Context->Rdx = guestTsc >> 32;

    //
    // Advance RIP past the 2-byte RDTSC encoding (0F 31).
    //
    ULONG_PTR instrLen = 0, guestRip = 0;
    __vmx_vmread(VMCS_RO_VMEXIT_INSTR_LEN, &instrLen);
    __vmx_vmread(VMCS_GUEST_RIP,            &guestRip);
    __vmx_vmwrite(VMCS_GUEST_RIP,            guestRip + instrLen);
}

// =============================================================================
// HandleMsrWrite  (EXIT_REASON_MSR_WRITE, reason 32)
// =============================================================================

//
// The guest executed WRMSR.  ECX holds the MSR address; EDX:EAX the value.
// Pass all writes through to hardware unchanged.
//
VOID
HandleMsrWrite(_Inout_ PGUEST_CONTEXT Context)
{
    ULONG     msr   = (ULONG)Context->Rcx;
    ULONGLONG value = ((ULONGLONG)(ULONG)Context->Rdx << 32)
                    | (ULONG)Context->Rax;

    //
    // ── Hyper-V enlightenment MSR range (0x40000000–0x400000FF) ──────────────
    //
    // Silently consume writes to synthetic MSRs that do not exist in hardware.
    // __writemsr on these would #GP in VMX root (same double-fault risk as
    // reads).  Advance RIP so the guest does NOT retry the WRMSR instruction.
    //
    if (msr >= 0x40000000 && msr <= 0x400000FF)
    {
        AdvanceGuestRip();   // MUST advance — otherwise guest retries WRMSR forever
        return;
    }

    __writemsr(msr, value);

    AdvanceGuestRip();   // MUST advance — otherwise guest retries WRMSR forever
}
