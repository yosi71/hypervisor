#pragma once

#include <ntddk.h>

//
// IA32_VMX_BASIC MSR: reports the VMCS revision identifier and the
// required size of the VMXON / VMCS regions.
//
#define IA32_VMX_BASIC_MSR  0x480

//
// IA32_FEATURE_CONTROL MSR address and relevant bit masks.
// Defined here (not in vmx.cpp) so msr.cpp and other TUs can use them.
//
#define IA32_FEATURE_CONTROL_MSR                0x3A
#define IA32_FEATURE_CONTROL_LOCK_BIT           (1ULL << 0)
#define IA32_FEATURE_CONTROL_VMXON_OUTSIDE_SMX  (1ULL << 2)

//
// Per-logical-processor VMX state.
// Holds the VMXON region (and future VMCS region) as both a kernel
// virtual address (for initialization / freeing) and a physical address
// (passed to the VMXON / VMPTRLD instructions).
//
//
// Maximum number of 2MB→4KB EPT page splits tracked per processor.
//
#define EPT_MAX_SPLIT_PAGES  64

//
// Maximum number of shadow-protected 4 KB pages tracked per processor.
//
#define MAX_SHADOW_PAGES  512

//
// Describes one shadow-protected page:
//   The real page is mapped execute-only in EPT.
//   The shadow page is mapped read/write-only (no execute).
// On an R/W EPT violation the CPU sees the shadow; on an X violation it
// sees the real page.  This implements a read/execute split.
//
typedef struct _SHADOW_PAGE
{
    ULONG64 RealGpa;          // GPA (== HPA) of the 4 KB real page
    ULONG64 RealPhysical;     // HPA of the real page  (execute-only target)
    ULONG64 ShadowPhysical;   // HPA of the shadow page (read/write target)
    PVOID   ShadowVirtual;    // VA  of the shadow page (for content control)
    //
    // HookType:
    //   0 = self-protect   — hypervisor code; R/X toggle on the real page
    //   1 = overlay-hijack — Discord surface; reads → OSD shadow, writes → real
    //
    UCHAR   HookType;
} SHADOW_PAGE, *PSHADOW_PAGE;

//
// Tracks one 2MB→4KB EPT split: the new PT allocation and the GPA base.
//
typedef struct _EPT_SPLIT_PAGE
{
    PVOID   PtVirtual;    // VA of the new EPT PT (4 KB, 512 EPT_PTE entries)
    ULONG64 PtPhysical;   // PA of the new EPT PT
    ULONG64 Gpa2MbBase;   // Guest PA base of the 2 MB region that was split
} EPT_SPLIT_PAGE, *PEPT_SPLIT_PAGE;

typedef struct _VMX_PER_PROCESSOR_STATE
{
    PVOID   VmxonRegionVirtual;
    ULONG64 VmxonRegionPhysical;
    PVOID   VmcsRegionVirtual;
    ULONG64 VmcsRegionPhysical;
    PVOID   HostStack;         // 64 KB non-paged buffer; VMCS HOST_RSP = top of this
    BOOLEAN VmxEnabled;        // Set to TRUE by the IPI callback on success
    ULONG   InitFailStep;      // 0=OK; non-zero = step that failed (logged post-IPI)
    ULONG64 LaunchError;       // VM_INSTRUCTION_ERROR from VMLAUNCH (0 = success, logged post-IPI)
    PVOID   EptVirtual;        // Contiguous EPT block (PML4 + PDPT + 512 PDs, ~2 MB)
    ULONG64 EptPhysical;       // Physical base of the EPT block
    ULONG64 EptpValue;         // Pre-computed EPTP value written to VMCS at launch
    PEPT_SPLIT_PAGE EptSplitPages;   // Heap array[EPT_MAX_SPLIT_PAGES] of split PT records
    ULONG          EptSplitCount;    // Number of splits currently performed
    PSHADOW_PAGE   ShadowPages;      // Heap array[MAX_SHADOW_PAGES] of shadow-protected pages
    ULONG          ShadowCount;      // Number of shadowed pages currently active
    PVOID          MsrBitmapVirtual;  // 4 KB MSR-bitmap page (VA); zero = no intercept
    ULONG64        MsrBitmapPhysical; // Physical address written to VMCS_CTRL_MSR_BITMAP
    ULONG64        KernelGsBase;      // Per-CPU KPCR address (KPCR.Self via GS:[0x18]).
                                      // Written to VMCS_HOST_GS_BASE; also used to
                                      // verify IA32_KERNEL_GS_BASE correctness.
                                      // NOTE: IA32_KERNEL_GS_BASE has no VMCS host-state
                                      // field (Intel SDM §24.5).  The exit handler saves
                                      // and restores it explicitly via g_SavedKernelGsBase.

    //
    // Physical scratch window — used by TranslateVirtualToPhysical to read
    // arbitrary guest physical pages at VMX root mode (IRQL 255) without
    // calling MmGetVirtualForPhysical, which only tracks kernel/nonpaged
    // allocations and returns NULL for user-mode page-table frames.
    //
    // Technique: at init (PASSIVE_LEVEL) we allocate a 4 KB NonPagedPool page
    // and record the VA of its PTE (found by walking the kernel page tables).
    // At VMX root time we atomically swap the PTE to point at the target PFN,
    // execute INVLPG, read, then restore and INVLPG again.  RFLAGS.IF=0 in
    // root mode ensures no interrupt fires between the swap and the restore.
    //
    PVOID   PhysScratchVa;      // 4 KB NonPagedPool scratch page (kernel VA)
    PULONG64 PhysScratchPteVa;  // VA of the PTE that maps PhysScratchVa
    ULONG64 PhysScratchPteOrig; // Original PTE (bits [11:0] = flags, used in
                                //  new PTE: target_PFN | orig_flags)

} VMX_PER_PROCESSOR_STATE, *PVMX_PER_PROCESSOR_STATE;

//
// Phase 1: hardware capability check.
//
BOOLEAN IsVmxSupported();

//
// Phase 2: resource allocation and per-processor VMX activation.
//
NTSTATUS AllocateVmxResources();
NTSTATUS EnableVmxOnAllProcessors();
VOID     DisableVmxOnAllProcessors();
VOID     FreeVmxResources();

//
// Returns a pointer to the per-processor state for the calling CPU.
// Safe to call at any IRQL (non-paged).
//
PVMX_PER_PROCESSOR_STATE GetCurrentProcessorState();

//
// Phase 3: hypervisor launch.
//
NTSTATUS StartHypervisor();

//
// Assembly stub (launch.asm): self-capturing VMLAUNCH shim.
// Returns 0 on success (processor entered VMX non-root mode),
// or the VM_INSTRUCTION_ERROR field value on VMLAUNCH failure.
//
extern "C" ULONG64 AsmLaunchVm(VOID);
