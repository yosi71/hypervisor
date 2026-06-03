#pragma once
#include <intrin.h>
#include <ntddk.h>
#include "graphics.h"
#include "vmx.h"
#include "ept.h"
#include "vmcs.h"

// =============================================================================
// AdvanceGuestRip
// =============================================================================
//
// Every instruction-based VM exit (CPUID, RDMSR, WRMSR, RDTSC …) requires the
// hypervisor to explicitly advance the guest RIP past the faulting instruction.
// Failure to do so causes the guest to re-execute the same instruction on every
// VM entry — an infinite VM-Exit storm that hard-freezes the system.
//
// This helper reads the VM-exit instruction length from the VMCS, adds it to
// the current guest RIP, and writes the result back.  The guest resumes at the
// instruction immediately after the intercepted one.
//
// MUST be called before returning from any instruction-based exit handler.
//
static __forceinline VOID
AdvanceGuestRip(VOID)
{
    ULONG_PTR instrLen = 0;
    ULONG_PTR guestRip = 0;
    __vmx_vmread(VMCS_RO_VMEXIT_INSTR_LEN, &instrLen);   // 2-byte RDMSR/WRMSR/CPUID encoding
    __vmx_vmread(VMCS_GUEST_RIP,            &guestRip);
    __vmx_vmwrite(VMCS_GUEST_RIP,            guestRip + instrLen);
}

// =============================================================================
// Process information structures  (mirrors NtQuerySystemInformation class 5)
// =============================================================================

#ifndef _SYSTEM_PROCESS_INFORMATION_DEFINED
#define _SYSTEM_PROCESS_INFORMATION_DEFINED

typedef struct _SYSTEM_PROCESS_INFORMATION
{
    ULONG           NextEntryOffset;              // 0x00  bytes to next entry (0 = last)
    ULONG           NumberOfThreads;              // 0x04
    LARGE_INTEGER   WorkingSetPrivateSize;         // 0x08
    ULONG           HardFaultCount;               // 0x10
    ULONG           NumberOfThreadsHighWatermark;  // 0x14
    ULONGLONG       CycleTime;                    // 0x18
    LARGE_INTEGER   CreateTime;                   // 0x20
    LARGE_INTEGER   UserTime;                     // 0x28
    LARGE_INTEGER   KernelTime;                   // 0x30
    UNICODE_STRING  ImageName;                    // 0x38  (16 bytes on x64)
    LONG            BasePriority;                 // 0x48
    HANDLE          UniqueProcessId;              // 0x50  target field for PID hiding
    HANDLE          InheritedFromUniqueProcessId; // 0x58
    ULONG           HandleCount;                  // 0x60
    ULONG           SessionId;                    // 0x64
    ULONG_PTR       UniqueProcessKey;             // 0x68
    SIZE_T          PeakVirtualSize;              // 0x70
    SIZE_T          VirtualSize;                  // 0x78
    ULONG           PageFaultCount;               // 0x80
    SIZE_T          PeakWorkingSetSize;            // 0x88
    SIZE_T          WorkingSetSize;               // 0x90
    SIZE_T          QuotaPeakPagedPoolUsage;       // 0x98
    SIZE_T          QuotaPagedPoolUsage;           // 0xA0
    SIZE_T          QuotaPeakNonPagedPoolUsage;    // 0xA8
    SIZE_T          QuotaNonPagedPoolUsage;        // 0xB0
    SIZE_T          PagefileUsage;                // 0xB8
    SIZE_T          PeakPagefileUsage;             // 0xC0
    SIZE_T          PrivatePageCount;              // 0xC8
    LARGE_INTEGER   ReadOperationCount;            // 0xD0
    LARGE_INTEGER   WriteOperationCount;           // 0xD8
    LARGE_INTEGER   OtherOperationCount;           // 0xE0
    LARGE_INTEGER   ReadTransferCount;             // 0xE8
    LARGE_INTEGER   WriteTransferCount;            // 0xF0
    LARGE_INTEGER   OtherTransferCount;            // 0xF8
    // SYSTEM_THREAD_INFORMATION Threads[];  variable-length tail; not declared here
} SYSTEM_PROCESS_INFORMATION, *PSYSTEM_PROCESS_INFORMATION;

#endif  // _SYSTEM_PROCESS_INFORMATION_DEFINED

// =============================================================================
// MSR-bitmap layout  (SDM Vol. 3C §25.6.9)
//
// The 4 KB MSR bitmap is split into four 1 KB sections:
//   0x000 - 0x3FF  Read  bits for low  MSRs (0x00000000 - 0x00001FFF)
//   0x400 - 0x7FF  Read  bits for high MSRs (0xC0000000 - 0xC0001FFF)
//   0x800 - 0xBFF  Write bits for low  MSRs (0x00000000 - 0x00001FFF)
//   0xC00 - 0xFFF  Write bits for high MSRs (0xC0000000 - 0xC0001FFF)
//
// Bit = 1 → VM exit on that access; bit = 0 → pass through.
// =============================================================================

#define MSR_BITMAP_LOW_READ    0x000
#define MSR_BITMAP_HIGH_READ   0x400
#define MSR_BITMAP_LOW_WRITE   0x800
#define MSR_BITMAP_HIGH_WRITE  0xC00

// =============================================================================
// VMX exit handler globals
// =============================================================================

//
// Maximum number of logical processors supported.
//
#define SYSCALL_STACK_CORES_MAX  64

//
// Per-CPU saved IA32_KERNEL_GS_BASE values.
// Saved by AsmVmExitHandler on every VM exit; restored before VMRESUME.
// The Intel VMCS has no host-state field for this MSR — hardware does not
// save/restore it across VM transitions.  Preserving it explicitly ensures
// the guest's shadow GS is not corrupted by any C code called from the
// exit handler that might write to the MSR indirectly.
//
extern "C" ULONG64 g_SavedKernelGsBase[SYSCALL_STACK_CORES_MAX];

//
// Per-CPU TSC value captured by the assembly exit handler immediately after
// all GPRs are saved to the GUEST_CONTEXT stack frame.  This is the earliest
// safe measurement point — before fxsave and the call to VmExitDispatcher.
//
// Indexed by GS:[0x184] (KPCR.Prcb.Number), same as g_SavedKernelGsBase.
// Written in assembly (exit_handler.asm), read in VmExitDispatcher (C) to
// compute the total root-mode overhead and subtract it from TSC_OFFSET.
//
extern "C" ULONG64 g_ExitEntryTsc[SYSCALL_STACK_CORES_MAX];

//
// Virtual address of the System process EPROCESS structure.
// Resolved at PASSIVE_LEVEL (AllocateVmxResources) via MmGetSystemRoutineAddress
// for "PsInitialSystemProcess".  Used as the head of the EPROCESS linked-list
// walk performed by the HV_CMD_GET_PROCESS_INFO hypercall handler in VMX root.
//
extern "C" ULONG64 g_SystemProcessEproc;

//
// Full kernel CR3 captured at PASSIVE_LEVEL by __readcr3() during
// AllocateVmxResources.  This is the non-shadow (full-mapping) CR3 that maps
// all NonPagedPool kernel VAs including EPROCESS structures.
// Used in VMX root to translate EPROCESS kernel VAs to physical addresses so
// we can read them through the per-CPU physical scratch window — avoids using
// the guest's VMCS CR3, which on KVA-shadow systems is the restricted shadow
// CR3 that does NOT map most kernel space.
//
extern "C" ULONG64 g_KernelCr3;

//
// Shared-memory mailbox physical address.
// Set once by HV_CMD_REGISTER_MAILBOX; 0 means the mailbox is not yet registered.
// After registration g_MagicLeafActive is cleared so no further CPUID hypercalls
// can reach the hypervisor — all communication flows through this physical page.
//
extern "C" ULONG64  g_MailboxPhys;

//
// CR3 of the process that performed the HV_CMD_REGISTER_MAILBOX handshake.
// Retained for future use (e.g. translating additional VA buffers in that process).
//
extern "C" ULONG64  g_ClientCr3;

//
// When TRUE  the HYPERVISOR_MAGIC CPUID leaf is active (CPUID hypercalls work).
// Set to FALSE by HV_CMD_REGISTER_MAILBOX — permanently locks out the magic leaf
// so external profiling tools cannot enumerate or fuzz our hypercall interface.
//
extern "C" BOOLEAN  g_MagicLeafActive;

//
// GreenVisor image base and size captured in DriverEntry from the PE headers.
// Consumed by ProtectDriverMemory to shadow every page of the hypervisor image.
// Set before AllocateVmxResources; never modified afterward.
//
extern "C" PVOID  g_DriverBase;
extern "C" SIZE_T g_DriverSize;

//
// PID to hide from NtQuerySystemInformation(SystemProcessInformation).
// Set to 0 to disable filtering.
//
extern "C" ULONG   g_TargetPidToHide;


//
// Physical address of the NonPagedPool OSD buffer allocated by GvInitOsdBuffer().
// Used by GvHookOverlayPage to set up the EPT overlay-hijack shadow entry.
// Zero until GvInitOsdBuffer succeeds.
//
extern "C" ULONG64 g_OsdPagePhys;         // PA of NonPagedPool OSD buffer
extern "C" ULONG64 g_OverlayGpa[6];       // up to 6 candidate GPAs (double-buffer / multi-alloc)
extern "C" ULONG64 g_OverlayOffset[6];    // byte offset within each candidate to the first pixel page
extern "C" ULONG64 g_OverlayRegionSize[6];// VMA RegionSize of each candidate (from ZwQueryVirtualMemory)
extern "C" PVOID   g_OverlayDirectVa[6];  // kernel VA for ghost writes (MmMapIoSpace or MmMapLockedPages)
extern "C" ULONG64 g_OverlayVaBase[6];    // NVIDIA process VA of VMA base for each candidate
extern "C" PMDL    g_OverlayMdl[6];       // MDL used for MmMapLockedPagesSpecifyCache (NULL if MmMapIoSpace)
extern "C" BOOLEAN g_LockedGpaIsRam;      // TRUE when g_LockedGpa was resolved from RAM (not devMem)
extern "C" ULONG   g_OverlayGpaCount;     // number of valid entries in g_OverlayGpa[]
extern "C" ULONG64 g_MaxRamPhysAddr;      // highest PA of Windows system RAM (from MmGetPhysicalMemoryRanges)
extern "C" ULONG64        g_LockedGpa;          // once devMem=1 GPA found, locked here permanently
extern "C" volatile LONG  g_RescanRequested;     // set by GV_MB_CMD_RESCAN; cleared after rescan
extern "C" ULONG64        g_CachedTargetCr3;     // NVIDIA overlay process CR3 (set by GvFindOverlayBuffer)
extern "C" PEPROCESS      g_CachedDwmProc;       // DWM EPROCESS for PASSIVE_LEVEL write thread
extern "C" ULONG64        g_OverlayRowPa[256];   // PA of first byte of each overlay row, pre-computed at scan
extern "C" ULONG64        g_RwOverlayVa;          // DWM VA of the PAGE_READONLY display scanout surface
extern "C" ULONG64        g_RwOverlaySz;          // size of the read-only scanout surface
extern "C" ULONG64        g_RwOverlayOff;         // pixel start offset within the read-only scanout surface
extern "C" ULONG64        g_RwOverlayVa2;         // second PAGE_READONLY scanout slot (best-match runner-up)
extern "C" ULONG64        g_RwOverlaySz2;         // size of second RO scanout surface
extern "C" ULONG64        g_RwOverlayOff2;        // pixel start offset of second RO scanout surface
extern "C" PVOID          g_IntelGttMmioVa;       // kernel VA of mapped GTTMMADR (for PLANE_SURF reads)
extern "C" PVOID          g_IntelApertureVa;      // kernel VA of mapped GMADR aperture (for display writes)
extern "C" ULONG64        g_IntelAperturePhys;    // physical base address of GMADR BAR
extern "C" ULONG64        g_IntelApertureSize;    // size of the GMADR mapping in bytes
extern "C" PVOID          g_NvidiaVramVa;         // mapped NVIDIA BAR1 VRAM aperture (MmWriteCombined)
extern "C" ULONG64        g_NvidiaVramPhys;       // NVIDIA BAR1 physical base (e.g. 0xB0000000)
extern "C" ULONG64        g_NvidiaVramSize;       // size of BAR1 mapping (256 MB)
extern "C" volatile ULONG64 g_NvidiaScanoutOff;   // VRAM byte offset of display pixel row 0 (from scan)

extern "C" VOID    GvpInitRamRanges(_In_ PVOID ranges);   // call once in DriverEntry before ExFreePool
extern "C" VOID    GvUnmapOverlayDirectVa(ULONG slot);    // unmap g_OverlayDirectVa[slot] at driver unload
extern "C" BOOLEAN GvpIsRamPhysAddr(_In_ ULONG64 pa);    // TRUE if pa is inside any Windows RAM range

//
// EPT hook kill switch.
// 1 = EPT overlay hooks active (default).
// 0 = Passive mode: HandleEptViolation ignores all shadow-page lookups and
//     recovers every violation with an identity RWX mapping.  Set atomically
//     from the EPT rate-limiter or the CPUID 0xDEAD kill command.
//
extern "C" volatile LONG g_EptHooksEnabled;

// Per-session XOR key exchanged during HV_CMD_REGISTER_MAILBOX.
// The client passes this in RDI; the hypervisor stores it here and uses it
// to decrypt the Command and Arg fields on every mailbox dispatch.
// Zero = no encryption (pre-handshake state).
//
extern "C" ULONG64 g_XorKey;

//
// I/O bitmap pages — one pair shared across all logical processors.
// Bitmap A covers ports 0x0000–0x7FFF; Bitmap B covers 0x8000–0xFFFF.
// Allocated at PASSIVE_LEVEL before VMLAUNCH; freed in FreeVmxResources.
// All bits are zero — no I/O ports are intercepted.
// OSD toggle is driven by the CPUID 0x1337 backdoor in VmExitDispatcher.
//
extern "C" PVOID   g_IoBitmapAVirtual;
extern "C" ULONG64 g_IoBitmapAPhysical;
extern "C" PVOID   g_IoBitmapBVirtual;
extern "C" ULONG64 g_IoBitmapBPhysical;

//
// Telemetry OSD state — toggled by CPUID(0x1337) in VmExitDispatcher;
// rendered incrementally by GvRenderNextRow on every VM exit.
//
extern "C" TELEMETRY_STATE g_TelemetryState;


// =============================================================================
// System Context — Discovery Orchestrator output
// =============================================================================

//
// Populated by GvInitializeTargetContext once the target process is live.
// Consumed by GvUpdateEntityData and the OSD renderer.
// Valid == FALSE means discovery has not yet succeeded or the target exited;
// all telemetry rendering must be suppressed in that state.
//
typedef struct _GV_SYSTEM_CONTEXT
{
    ULONG64           TargetCr3;      // DirectoryTableBase of the identified process
    ULONG64           GWorldVa;       // Resolved absolute VA of the global game-state object
    ULONG64           ModulePhysBase; // Physical base of the module (for diagnostics)
    GV_ENTITY_OFFSETS EntityOffsets;  // Calibrated pointer-chain offsets for this build
    BOOLEAN           Valid;          // TRUE = context is current and the target is live
    UCHAR             Padding[7];     // explicit padding to 8-byte alignment
} GV_SYSTEM_CONTEXT, *PGV_SYSTEM_CONTEXT;

extern "C" GV_SYSTEM_CONTEXT g_SystemContext;

// =============================================================================
// Function declarations
// =============================================================================

//
// Walks the SYSTEM_PROCESS_INFORMATION linked list starting at Buffer and
// unlinks any entry whose UniqueProcessId matches g_TargetPidToHide.
// No-op if Buffer is NULL or g_TargetPidToHide is 0.  Non-paged.
//
VOID FilterProcessList(_In_ PVOID Buffer);

//
// Sets or clears the intercept bit(s) for Msr in the current processor's
// MSR bitmap.  Non-paged; safe to call at any IRQL.
//
VOID SetMsrHook(_In_ ULONG Msr, _In_ BOOLEAN Read, _In_ BOOLEAN Write);

//
// VM-exit handlers for RDMSR (exit reason 31) and WRMSR (exit reason 32).
// Non-paged — called from VmExitDispatcher at VM-exit IRQL.
//
VOID HandleMsrRead (_Inout_ PGUEST_CONTEXT Context);
VOID HandleMsrWrite(_Inout_ PGUEST_CONTEXT Context);

//
// Software RDTSC exit handler (exit reason 16).
// Only called when PROC_CTRL_RDTSC_EXITING is set.  By default GreenVisor
// uses hardware TSC_OFFSET (zero-exit, more stealthy) and this is unused.
// Returns guest-visible TSC = rawTsc + current VMCS TSC_OFFSET.
//
VOID HandleRdtscExit(_Inout_ PGUEST_CONTEXT Context);

//
// Discovery Orchestrator (main.cpp).
//
// GvInitializeTargetContext — locates the target process by image name,
// scans its module's physical pages for a RIP-relative signature, resolves
// the absolute pointer, and populates g_SystemContext.
//
// Returns STATUS_NOT_FOUND  if the process or the signature is absent.
// Returns STATUS_UNSUCCESSFUL if address translation or resolution fails.
// Returns STATUS_SUCCESS and sets g_SystemContext.Valid = TRUE on success.
//
// Safe to call at PASSIVE_LEVEL (after AllocateVmxResources) or from a
// VMX-root VM-exit handler; uses only the per-CPU scratch-PTE window.
//
NTSTATUS GvInitializeTargetContext(_In_ PVMX_PER_PROCESSOR_STATE State);

//
// GvCheckTargetStillAlive — re-enumerates running processes and verifies
// that g_SystemContext.TargetCr3 is still present.
//
// Returns TRUE  — target is still live; g_SystemContext is unchanged.
// Returns FALSE — target has exited; g_SystemContext is cleared to prevent
//                 stale pointer reads in the telemetry path.
//
BOOLEAN GvCheckTargetStillAlive(_In_ PVMX_PER_PROCESSOR_STATE State);
