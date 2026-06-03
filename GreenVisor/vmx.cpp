#include "vmx.h"
#include "vmcs.h"
#include "ept.h"
#include "msr.h"
#include <ntimage.h>
#include <intrin.h>

//
// Expected CPUID vendor dwords for "GenuineIntel".
// CPUID leaf 0 returns the vendor string split across EBX, EDX, ECX
// (in that order): "Genu" | "ineI" | "ntel".
//
#define CPUID_VENDOR_INTEL_EBX  0x756E6547  // "Genu"
#define CPUID_VENDOR_INTEL_EDX  0x49656E69  // "ineI"
#define CPUID_VENDOR_INTEL_ECX  0x6C65746E  // "ntel"

//
// CPUID leaf 1, ECX bit 5: Virtual Machine Extensions supported.
//
#define CPUID_FEATURE_VMX       (1 << 5)

//
// CR4 bit 13: Virtual Machine Extensions Enable.
//
#define CR4_VMXE                    (1ULL << 13)

//
// IA32_VMX_BASIC MSR field masks.
//   Bits 30:0  = VMCS Revision Identifier (bit 31 must be 0 in the VMXON region).
//   Bits 44:32 = VMXON/VMCS region size in bytes (Intel guarantees <= 4096).
//
#define VMX_BASIC_REVISION_ID_MASK   0x7FFFFFFF
#define VMX_BASIC_REGION_SIZE_SHIFT  32
#define VMX_BASIC_REGION_SIZE_MASK   0x1FFF

//
// Global per-processor VMX state array.
// Allocated from non-paged pool so that the IPI callbacks can safely
// access it at IPI_LEVEL (above DISPATCH_LEVEL).
//
static PVMX_PER_PROCESSOR_STATE g_VmxState      = NULL;
static ULONG                    g_ProcessorCount = 0;

#ifndef STATUS_NOT_READY
#define STATUS_NOT_READY ((NTSTATUS)0xC00000A3L)
#endif

BOOLEAN IsVmxSupported()
{
    PAGED_CODE();

    int cpuInfo[4] = { 0 };

    //
    // 1. Check CPUID leaf 0 for the "GenuineIntel" vendor string.
    //    EBX = "Genu", EDX = "ineI", ECX = "ntel"
    //
    __cpuid(cpuInfo, 0);

    if ((ULONG)cpuInfo[1] != CPUID_VENDOR_INTEL_EBX ||
        (ULONG)cpuInfo[3] != CPUID_VENDOR_INTEL_EDX ||
        (ULONG)cpuInfo[2] != CPUID_VENDOR_INTEL_ECX)
    {
        HVPRINT("[GreenVisor] VMX check failed: processor is not GenuineIntel.\n");
        return FALSE;
    }

    //
    // 2. Check CPUID leaf 1, ECX bit 5 for VMX support.
    //
    __cpuid(cpuInfo, 1);

    if (!(cpuInfo[2] & CPUID_FEATURE_VMX))
    {
        HVPRINT("[GreenVisor] VMX check failed: CPUID VMX feature bit not set.\n");
        return FALSE;
    }

    //
    // 3. Check IA32_FEATURE_CONTROL MSR (0x3A):
    //    - Bit 0 (Lock bit) must be set; if clear, VMXON will #GP.
    //    - Bit 2 (VMXON outside SMX) must be set to allow VMXON.
    //
    ULONGLONG featureControl = __readmsr(IA32_FEATURE_CONTROL_MSR);

    if (!(featureControl & IA32_FEATURE_CONTROL_LOCK_BIT))
    {
        HVPRINT("[GreenVisor] VMX check failed: IA32_FEATURE_CONTROL lock bit not set.\n");
        return FALSE;
    }

    if (!(featureControl & IA32_FEATURE_CONTROL_VMXON_OUTSIDE_SMX))
    {
        HVPRINT("[GreenVisor] VMX check failed: VMXON outside SMX bit not set in IA32_FEATURE_CONTROL.\n");
        return FALSE;
    }

    HVPRINT("[GreenVisor] VMX is supported on this processor.\n");
    return TRUE;
}

// ─── Phase 2: Resource allocation ────────────────────────────────────────────

//
// Walks the current (kernel) page tables to return a pointer to the PTE that
// maps Va.  Called at PASSIVE_LEVEL from AllocateVmxResources; uses
// MmGetVirtualForPhysical which is reliable for kernel page-table frames
// (NonPagedPool-backed, tracked in the PFN database).
//
// Returns NULL if any level is absent or a large page is encountered.
//
static PULONG64
FindHostPteForVa(_In_ PVOID Va)
{
    PHYSICAL_ADDRESS pa  = { 0 };
    PULONG64         pEntry;

    const ULONG64 PFN_MASK = 0x000FFFFFFFFFF000ULL;
    const ULONG64 va64     = (ULONG64)Va;

    ULONG64 cr3 = __readcr3() & PFN_MASK;

    ULONG64 idx = (va64 >> 39) & 0x1FF;
    pa.QuadPart = (LONGLONG)(cr3 + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & 1)) return NULL;
    ULONG64 pml4e = *pEntry;

    idx = (va64 >> 30) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pml4e & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & 1)) return NULL;
    ULONG64 pdpte = *pEntry;
    if (pdpte & (1ULL << 7)) return NULL;  // 1 GB huge page — no PT level

    idx = (va64 >> 21) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pdpte & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & 1)) return NULL;
    ULONG64 pde = *pEntry;
    if (pde & (1ULL << 7)) return NULL;    // 2 MB large page — no PT level

    idx = (va64 >> 12) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pde & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    return pEntry;  // pointer to the leaf PTE for Va
}

NTSTATUS AllocateVmxResources()
{
    PAGED_CODE();

    ULONG processorCount = KeQueryActiveProcessorCount(NULL);

    //
    // Allocate the array of per-processor descriptors from non-paged pool.
    // IPI callbacks access this structure at IPI_LEVEL.
    //
    g_VmxState = (PVMX_PER_PROCESSOR_STATE)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(VMX_PER_PROCESSOR_STATE) * processorCount,
        'xmvG');

    // DbgPrint("[GreenVisor] g_VmxState allocated at: %p  "
    //          "(size=%zu x %u CPUs)\n",
    //          g_VmxState, sizeof(VMX_PER_PROCESSOR_STATE), processorCount);

    if (!g_VmxState)
    {
        DbgPrint("[GreenVisor] FATAL: ExAllocatePool2 returned NULL for "
                 "per-processor state array. Aborting.\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    {
        SIZE_T vmxZeroSz = sizeof(VMX_PER_PROCESSOR_STATE) * (SIZE_T)processorCount;
        // DbgPrint("[GreenVisor] Zeroing g_VmxState: total=%llu bytes "
        //          "(struct=%zu x %u CPUs)\n",
        //          (ULONGLONG)vmxZeroSz, sizeof(VMX_PER_PROCESSOR_STATE), processorCount);
        if (vmxZeroSz > 100ULL * 1024 * 1024)
        {
            DbgPrint("[GreenVisor] AllocateVmxResources: aborting huge g_VmxState zero: "
                     "%llu bytes\n", (ULONGLONG)vmxZeroSz);
            ExFreePoolWithTag(g_VmxState, 'xmvG');
            g_VmxState = NULL;
            return STATUS_INVALID_PARAMETER;
        }
        RtlZeroMemory(g_VmxState, vmxZeroSz);
    }
    g_ProcessorCount = processorCount;

    //
    // g_KernelCr3 is resolved below from the System EPROCESS DirectoryTableBase
    // (offset 0x28) after g_SystemProcessEproc is populated.  We do NOT use
    // __readcr3() here: when loaded via an exploit/mapper the current CR3 is
    // often the KPTI shadow (user-mode) CR3, which covers only user-accessible
    // pages and will cause every TranslateVirtualToPhysical call in VMX root to
    // fail for kernel VAs.
    //

    //
    // Resolve the System process EPROCESS virtual address.
    // MmGetSystemRoutineAddress("PsInitialSystemProcess") returns the address
    // of the ntoskrnl export variable, which itself holds a PEPROCESS pointer.
    // Dereferencing it once gives the EPROCESS VA of the System (PID 4) process,
    // which is the head of the Windows EPROCESS circular linked list.
    //
    {
        UNICODE_STRING symName;
        RtlInitUnicodeString(&symName, L"PsInitialSystemProcess");
        PEPROCESS* pInitSysProc =
            (PEPROCESS*)MmGetSystemRoutineAddress(&symName);
        if (pInitSysProc && *pInitSysProc)
        {
            g_SystemProcessEproc = (ULONG64)*pInitSysProc;
            // DbgPrint("[GreenVisor] g_SystemProcessEproc = 0x%016llX\n",
            //          g_SystemProcessEproc);

            //
            // Derive g_KernelCr3 from the System process EPROCESS:
            //   EPROCESS+0x28 = DirectoryTableBase  (stable Win10-Win11)
            // This is the true full kernel CR3, bypassing KPTI shadow tables.
            //
            g_KernelCr3 = *(PULONG64)(g_SystemProcessEproc + 0x28)
                          & 0x000FFFFFFFFFF000ULL;
            // DbgPrint("[GreenVisor] g_KernelCr3 = 0x%016llX (from EPROCESS.DTB)\n",
            //          g_KernelCr3);
        }
        else
        {
            DbgPrint("[GreenVisor] WARNING: PsInitialSystemProcess not found — "
                     "HV_CMD_GET_PROCESS_INFO will fail.\n");
        }
    }

    //
    // Read the VMCS Revision Identifier and region size from
    // IA32_VMX_BASIC MSR (bits 30:0 and bits 44:32 respectively).
    //
    ULONGLONG vmxBasic   = __readmsr(IA32_VMX_BASIC_MSR);
    ULONG     revisionId = (ULONG)(vmxBasic & VMX_BASIC_REVISION_ID_MASK);
    SIZE_T    regionSize = (SIZE_T)((vmxBasic >> VMX_BASIC_REGION_SIZE_SHIFT)
                                    & VMX_BASIC_REGION_SIZE_MASK);

    //
    // Round up to a full page (Intel guarantees the size is <= 4096 bytes).
    //
    regionSize = ROUND_TO_PAGES(regionSize);

    if (regionSize > 100ULL * 1024 * 1024)
    {
        DbgPrint("[GreenVisor] AllocateVmxResources: aborting — VMCS regionSize "
                 "suspiciously large: %llu bytes\n", (ULONGLONG)regionSize);
        return STATUS_INVALID_PARAMETER;
    }

    HVPRINT("[GreenVisor] VMCS Revision ID: 0x%08X  Region size: %zu bytes  "
             "Active processors: %u\n",
             revisionId, regionSize, processorCount);

    PHYSICAL_ADDRESS lowestAcceptable  = { 0 };
    PHYSICAL_ADDRESS highestAcceptable = { 0 };
    PHYSICAL_ADDRESS boundaryMultiple  = { 0 };
    highestAcceptable.QuadPart         = MAXULONG64;

    //
    // Allocate the global I/O bitmaps (shared across all processors).
    // Each bitmap is 4 KB, covering 65536 ports (one bit per port).
    // Bitmap A: ports 0x0000–0x7FFF; Bitmap B: ports 0x8000–0xFFFF.
    // Bit = 1 → VM exit on that I/O access; bit = 0 → pass through.
    //
    // MmAllocateContiguousMemorySpecifyCache: physically contiguous,
    // kernel-mapped, and permanently locked (non-paged) — safe for
    // the CPU hardware to access via the physical address stored in
    // the VMCS without paging being enabled in VMX root mode.
    //
    // Cache type MmCached → x86 WB (Write-Back), which is required
    // by Intel SDM Vol. 3C §24.11.4 for all VM-control data structures
    // (EPT pointer, MSR bitmap, IO bitmap) referenced in the VMCS.
    //
    g_IoBitmapAVirtual = MmAllocateContiguousMemorySpecifyCache(
        4096,
        lowestAcceptable,
        highestAcceptable,
        boundaryMultiple,
        MmCached);  // WB — required for VMCS-referenced control structures

    if (!g_IoBitmapAVirtual)
    {
        HVPRINT("[GreenVisor] Failed to allocate I/O bitmap A.\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(g_IoBitmapAVirtual, 4096);
    g_IoBitmapAPhysical = MmGetPhysicalAddress(g_IoBitmapAVirtual).QuadPart;

    g_IoBitmapBVirtual = MmAllocateContiguousMemorySpecifyCache(
        4096,
        lowestAcceptable,
        highestAcceptable,
        boundaryMultiple,
        MmCached);

    if (!g_IoBitmapBVirtual)
    {
        HVPRINT("[GreenVisor] Failed to allocate I/O bitmap B.\n");
        MmFreeContiguousMemory(g_IoBitmapAVirtual);
        g_IoBitmapAVirtual = NULL;
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(g_IoBitmapBVirtual, 4096);
    g_IoBitmapBPhysical = MmGetPhysicalAddress(g_IoBitmapBVirtual).QuadPart;

    //
    // Both I/O bitmaps are fully zeroed (RtlZeroMemory above).
    // No I/O ports are intercepted — the port-0x60 keyboard hook has been
    // replaced by the LSTAR gateway mechanism (see SetMsrHook below).
    //

    for (ULONG i = 0; i < processorCount; i++)
    {
        //
        // Allocate a physically contiguous, write-back-cached 4 KB region.
        // Write-back (MmCached) matches the memory type Intel requires for
        // VMXON regions when IA32_VMX_BASIC[53] = 0.
        //
        PVOID region = MmAllocateContiguousMemorySpecifyCache(
            regionSize,
            lowestAcceptable,
            highestAcceptable,
            boundaryMultiple,
            MmCached);

        if (!region)
        {
            HVPRINT("[GreenVisor] Failed to allocate VMXON region for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlZeroMemory(region, regionSize);

        //
        // Initialize the first DWORD with the VMCS Revision Identifier.
        // Bit 31 must be 0 (Intel SDM Vol. 3C §24.11.5).
        //
        *(PULONG)region = revisionId;

        g_VmxState[i].VmxonRegionVirtual  = region;
        g_VmxState[i].VmxonRegionPhysical = MmGetPhysicalAddress(region).QuadPart;

        //
        // Allocate a 128 KB non-paged host stack for this processor.
        // ExAllocatePoolZero zeroes the buffer automatically.
        // The VMCS HOST_RSP field will point to the top (high address) of
        // this buffer — stack grows downward on x64.
        //
        PVOID hostStack = ExAllocatePoolZero(
            NonPagedPool,
            128 * 1024,
            'kStG');

        if (!hostStack)
        {
            HVPRINT("[GreenVisor] Failed to allocate host stack for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        g_VmxState[i].HostStack = hostStack;

        //
        // Allocate the VMCS region — same size and cache type as the VMXON region.
        // Initialize the first DWORD with the VMCS Revision Identifier.
        //
        PVOID vmcsRegion = MmAllocateContiguousMemorySpecifyCache(
            regionSize,
            lowestAcceptable,
            highestAcceptable,
            boundaryMultiple,
            MmCached);

        if (!vmcsRegion)
        {
            HVPRINT("[GreenVisor] Failed to allocate VMCS region for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlZeroMemory(vmcsRegion, regionSize);
        *(PULONG)vmcsRegion = revisionId;

        g_VmxState[i].VmcsRegionVirtual  = vmcsRegion;
        g_VmxState[i].VmcsRegionPhysical = MmGetPhysicalAddress(vmcsRegion).QuadPart;

        //
        // Allocate the per-CPU EPT split-page and shadow-page tracking arrays
        // HERE — before InitializeEpt and ProtectDriverMemory — because
        // SplitLargePage (called by ProtectDriverMemory) writes the new PT's
        // physical address into EptSplitPages[EptSplitCount].  If these arrays
        // are NULL when that write happens the result is:
        //   rax=0 (NULL base), rdx=<33-GB PA>  →  NULL-deref BSOD.
        //
        PEPT_SPLIT_PAGE splitPages = (PEPT_SPLIT_PAGE)ExAllocatePoolZero(
            NonPagedPool,
            EPT_MAX_SPLIT_PAGES * sizeof(EPT_SPLIT_PAGE),
            'tpEG');

        if (!splitPages)
        {
            HVPRINT("[GreenVisor] Failed to allocate EPT split-page array for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        g_VmxState[i].EptSplitPages = splitPages;
        g_VmxState[i].EptSplitCount = 0;

        PSHADOW_PAGE shadowPages = (PSHADOW_PAGE)ExAllocatePoolZero(
            NonPagedPool,
            MAX_SHADOW_PAGES * sizeof(SHADOW_PAGE),
            'wdhG');

        if (!shadowPages)
        {
            HVPRINT("[GreenVisor] Failed to allocate shadow-page array for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        g_VmxState[i].ShadowPages = shadowPages;
        g_VmxState[i].ShadowCount = 0;

        //
        // Build the EPT hierarchy for this processor.
        //
        NTSTATUS eptStatus = InitializeEpt(&g_VmxState[i]);
        if (!NT_SUCCESS(eptStatus))
        {
            HVPRINT("[GreenVisor] Failed to initialize EPT for "
                     "processor %u (0x%08X).\n", i, eptStatus);
            FreeVmxResources();
            return eptStatus;
        }

        //
        // Apply EPT execute-only protection to every page of the hypervisor
        // image (permission-toggle / dual-view approach):
        //
        //   Default view : R=0, W=0, X=1 — pages are execute-only; the guest
        //                  cannot read or write hypervisor memory directly.
        //
        //   Read view    : R=1, W=0, X=0 — triggered by an EPT violation on a
        //                  data-read access.  HandleEptViolation switches the
        //                  SAME physical page to read-only so the scanner
        //                  reads the genuine GreenVisor content (transparent).
        //                  The next instruction-fetch flips back to X-only.
        //
        // No decoy / shadow page is allocated.  Honest transparency: if an
        // anti-cheat scans GreenVisor memory it sees the real bytes.
        //
        // STATUS_NOT_SUPPORTED = hardware lacks execute-only EPT (XO) support
        // (IA32_VMX_EPT_VPID_CAP bit 0 = 0).  Skip silently — the guest is
        // still protected by the CPUID/MSR masks, just not by EPT shadowing.
        //
        if (g_DriverBase && g_DriverSize)
        {
            NTSTATUS shadowStatus = ProtectDriverMemory(
                                        &g_VmxState[i],
                                        g_DriverBase,
                                        g_DriverSize);
            if (!NT_SUCCESS(shadowStatus) &&
                shadowStatus != STATUS_NOT_SUPPORTED)
            {
                HVPRINT("[GreenVisor] ProtectDriverMemory failed for "
                         "processor %u (0x%08X). Aborting.\n", i, shadowStatus);
                FreeVmxResources();
                return shadowStatus;
            }
        }

        //
        // STABILITY RECOVERY: EPT overlay-hijack hook installation is disabled.
        // No shadow pages are installed on any processor.  The EPT is a pure
        // 512 GB identity map (RWX WB) on every logical CPU.  Re-enable this
        // block — and GvInitOsdBuffer + GvStartGhostWriteTimer in DriverEntry —
        // once Ring-1 passthrough stability is confirmed.
        //
        // if (g_OverlayGpaCount && g_OsdPagePhys && g_Fb.BaseVa)
        // {
        //     for (ULONG h = 0; h < g_OverlayGpaCount; h++) { ... }
        // }
        //

        //
        // Allocate a zeroed 4 KB MSR bitmap.
        // All bits = 0 → no MSR causes a VM exit by default.
        // Callers use SetMsrHook() to enable specific intercepts.
        //
        PVOID msrBitmap = MmAllocateContiguousMemorySpecifyCache(
            4096,
            lowestAcceptable,
            highestAcceptable,
            boundaryMultiple,
            MmCached);

        if (!msrBitmap)
        {
            HVPRINT("[GreenVisor] Failed to allocate MSR bitmap for "
                     "processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        RtlZeroMemory(msrBitmap, 4096);
        g_VmxState[i].MsrBitmapVirtual  = msrBitmap;
        g_VmxState[i].MsrBitmapPhysical = MmGetPhysicalAddress(msrBitmap).QuadPart;

        //
        // EptSplitPages and ShadowPages were moved above InitializeEpt.
        // (They must be valid before ProtectDriverMemory calls SplitLargePage.)
        //

        //
        // Allocate the per-CPU physical scratch window.
        //
        // A single 4 KB NonPagedPool page whose PTE we swap at VMX root time
        // to map any guest physical frame for reading/writing.  This replaces
        // MmGetVirtualForPhysical, which cannot map user-mode page-table frames.
        //
        // ExAllocatePoolZero(NonPagedPool, PAGE_SIZE, ...) is guaranteed to
        // return a page-aligned VA for PAGE_SIZE allocations.
        //
        PVOID scratchVa = ExAllocatePoolZero(NonPagedPool, PAGE_SIZE, 'phsG');
        if (!scratchVa)
        {
            HVPRINT("[GreenVisor] Failed to allocate physical scratch window "
                     "for processor %u.\n", i);
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        PULONG64 scratchPteVa = FindHostPteForVa(scratchVa);
        if (!scratchPteVa)
        {
            HVPRINT("[GreenVisor] Failed to locate PTE for physical scratch "
                     "window on processor %u — page table walk returned NULL.\n", i);
            ExFreePoolWithTag(scratchVa, 'phsG');
            FreeVmxResources();
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        g_VmxState[i].PhysScratchVa      = scratchVa;
        g_VmxState[i].PhysScratchPteVa   = scratchPteVa;
        g_VmxState[i].PhysScratchPteOrig = *scratchPteVa;

        HVPRINT("[GreenVisor] Processor %u: VMXON PA=0x%016llX  "
                 "VMCS PA=0x%016llX  HostStack=0x%p\n",
                 i, g_VmxState[i].VmxonRegionPhysical,
                 g_VmxState[i].VmcsRegionPhysical, hostStack);
    }

    return STATUS_SUCCESS;
}

VOID FreeVmxResources()
{
    PAGED_CODE();

    if (!g_VmxState)
        return;

    //
    // Free the global I/O bitmaps.
    //
    if (g_IoBitmapAVirtual)
    {
        MmFreeContiguousMemory(g_IoBitmapAVirtual);
        g_IoBitmapAVirtual = NULL;
    }

    if (g_IoBitmapBVirtual)
    {
        MmFreeContiguousMemory(g_IoBitmapBVirtual);
        g_IoBitmapBVirtual = NULL;
    }

    for (ULONG i = 0; i < g_ProcessorCount; i++)
    {
        if (g_VmxState[i].VmxonRegionVirtual)
        {
            MmFreeContiguousMemory(g_VmxState[i].VmxonRegionVirtual);
            g_VmxState[i].VmxonRegionVirtual = NULL;
        }

        if (g_VmxState[i].VmcsRegionVirtual)
        {
            MmFreeContiguousMemory(g_VmxState[i].VmcsRegionVirtual);
            g_VmxState[i].VmcsRegionVirtual = NULL;
        }

        if (g_VmxState[i].HostStack)
        {
            ExFreePoolWithTag(g_VmxState[i].HostStack, 'kStG');
            g_VmxState[i].HostStack = NULL;
        }

        FreeEpt(&g_VmxState[i]);

        if (g_VmxState[i].MsrBitmapVirtual)
        {
            MmFreeContiguousMemory(g_VmxState[i].MsrBitmapVirtual);
            g_VmxState[i].MsrBitmapVirtual = NULL;
        }

        if (g_VmxState[i].EptSplitPages)
        {
            ExFreePoolWithTag(g_VmxState[i].EptSplitPages, 'tpEG');
            g_VmxState[i].EptSplitPages = NULL;
        }

        if (g_VmxState[i].ShadowPages)
        {
            ExFreePoolWithTag(g_VmxState[i].ShadowPages, 'wdhG');
            g_VmxState[i].ShadowPages = NULL;
        }

        if (g_VmxState[i].PhysScratchVa)
        {
            ExFreePoolWithTag(g_VmxState[i].PhysScratchVa, 'phsG');
            g_VmxState[i].PhysScratchVa    = NULL;
            g_VmxState[i].PhysScratchPteVa = NULL;
        }

    }

    ExFreePoolWithTag(g_VmxState, 'xmvG');
    g_VmxState      = NULL;
    g_ProcessorCount = 0;
}

PVMX_PER_PROCESSOR_STATE
GetCurrentProcessorState()
{
    //
    // Read KPCR.Prcb.Number directly via GS to avoid calling
    // KeGetCurrentProcessorNumber() — an NTOSKRNL import — from VMX root mode
    // where the WDK IRQL contract (<=DISPATCH_LEVEL) does not hold.
    // On x64 Windows: GS:[0x180] = KPRCB base; KPRCB.Number is at +0x4 → GS:[0x184].
    //
    ULONG index = __readgsdword(0x184);
    if (!g_VmxState || index >= g_ProcessorCount)
        return NULL;
    return &g_VmxState[index];
}

// ─── Phase 2: VMX activation (IPI callbacks — must stay non-paged) ────────────

//
// Runs on every logical processor simultaneously via KeIpiGenericCall.
// Executes at IPI_LEVEL: must not access paged memory, block, or call any
// routine that requires IRQL <= DISPATCH_LEVEL (including DbgPrint).
// Results are stored in g_VmxState and logged after the IPI returns.
//
static ULONG_PTR VmxOnIpiCallback(_In_ ULONG_PTR Argument)
{
    UNREFERENCED_PARAMETER(Argument);

    ULONG processorIndex = KeGetCurrentProcessorNumber();

    if (!g_VmxState || processorIndex >= g_ProcessorCount)
        return (ULONG_PTR)STATUS_INVALID_PARAMETER;

    g_VmxState[processorIndex].InitFailStep = 0;

    //
    // Step 1: Apply CR0 constraints from IA32_VMX_CR0_FIXED0/1 MSRs.
    //
    // Intel SDM Vol. 3C §23.8: before VMXON, CR0 must satisfy:
    //   bits set   in IA32_VMX_CR0_FIXED0 (0x486) must be 1 in CR0
    //   bits clear in IA32_VMX_CR0_FIXED1 (0x487) must be 0 in CR0
    //
    // Typical FIXED0 on x64 = 0x80000021 (PE bit 0, NE bit 5, PG bit 31).
    // All three are already set in the running kernel, but NE (numeric
    // exception, bit 5) is sometimes not set — without this adjustment
    // __vmx_on returns VMfailInvalid (CF=1) immediately.
    //
    ULONG_PTR cr0 = __readcr0();
    cr0 |= (ULONG_PTR)__readmsr(IA32_VMX_CR0_FIXED0_MSR);  // force required bits to 1
    cr0 &= (ULONG_PTR)__readmsr(IA32_VMX_CR0_FIXED1_MSR);  // clear disallowed bits
    __writecr0(cr0);

    //
    // Step 2: Apply CR4 constraints from IA32_VMX_CR4_FIXED0/1 MSRs.
    //
    // FIXED0 (0x488) always includes CR4.VMXE (bit 13), so this single
    // OR takes care of setting it — no separate CR4 | CR4_VMXE needed.
    //
    ULONG_PTR cr4 = __readcr4();
    cr4 |= (ULONG_PTR)__readmsr(IA32_VMX_CR4_FIXED0_MSR);  // includes CR4.VMXE
    cr4 &= (ULONG_PTR)__readmsr(IA32_VMX_CR4_FIXED1_MSR);
    __writecr4(cr4);

    //
    // Step 3: VMXON.
    // __vmx_on returns: 0=success, 1=VMfailValid (ZF=1), 2=VMfailInvalid (CF=1).
    //
    ULONGLONG physicalAddress = g_VmxState[processorIndex].VmxonRegionPhysical;
    UCHAR     vmxOnStatus     = __vmx_on(&physicalAddress);

    if (vmxOnStatus != 0)
    {
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled  = FALSE;
        g_VmxState[processorIndex].InitFailStep = 3;   // step 3 = VMXON
        return (ULONG_PTR)STATUS_UNSUCCESSFUL;
    }

    //
    // Step 4: VMCLEAR — initialises the VMCS region to the Inactive state.
    //
    ULONGLONG vmcsPhysical = g_VmxState[processorIndex].VmcsRegionPhysical;
    UCHAR     vmStatus     = __vmx_vmclear(&vmcsPhysical);
    if (vmStatus != 0)
    {
        __vmx_off();
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled  = FALSE;
        g_VmxState[processorIndex].InitFailStep = 4;   // step 4 = VMCLEAR
        return (ULONG_PTR)STATUS_UNSUCCESSFUL;
    }

    //
    // Step 5: VMPTRLD — makes this VMCS the Current/Active VMCS.
    //
    vmStatus = __vmx_vmptrld(&vmcsPhysical);
    if (vmStatus != 0)
    {
        __vmx_off();
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled  = FALSE;
        g_VmxState[processorIndex].InitFailStep = 5;   // step 5 = VMPTRLD
        return (ULONG_PTR)STATUS_UNSUCCESSFUL;
    }

    //
    // Step 6: Write VM-execution / VM-exit / VM-entry control fields.
    //
    if (!NT_SUCCESS(InitializeVmcsControls()))
    {
        __vmx_off();
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled  = FALSE;
        g_VmxState[processorIndex].InitFailStep = 6;   // step 6 = VMCS controls
        return (ULONG_PTR)STATUS_UNSUCCESSFUL;
    }

    //
    // Step 7: Populate all guest-state and host-state VMCS fields.
    //
    if (!NT_SUCCESS(InitializeVmcsState(&g_VmxState[processorIndex])))
    {
        __vmx_off();
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled  = FALSE;
        g_VmxState[processorIndex].InitFailStep = 7;   // step 7 = VMCS state
        return (ULONG_PTR)STATUS_UNSUCCESSFUL;
    }

    //
    // Stealth: intercept guest reads of IA32_FEATURE_CONTROL (MSR 0x3A).
    // HandleMsrRead will return the real value with VMX bits (0,1,2) cleared
    // so the guest cannot detect that VMX is active on this CPU.
    //
    SetMsrHook(IA32_FEATURE_CONTROL_MSR, TRUE, FALSE);

    //
    // x2APIC MSR range (0x800-0x8FF) — pass-through via MSR bitmap.
    //
    // x2APIC MSRs are accessed by the Windows APIC HAL at high frequency
    // (every timer tick, every interrupt EOI).  Intercepting any of them
    // would stall interrupt delivery and trigger CLOCK_WATCHDOG_TIMEOUT.
    //
    // Strategy: clear both the read and write bitmap bits for 0x800-0x8FF
    // so the CPU hardware handles them at native speed with no VM exits.
    //
    // MSR bitmap layout (4 KB, SDM §24.6.9):
    //   Bytes 0x000-0x3FF : Low MSR read  bits  (MSRs 0x00000000-0x00001FFF)
    //   Bytes 0x400-0x7FF : High MSR read bits  (MSRs 0xC0000000-0xC0001FFF)
    //   Bytes 0x800-0xBFF : Low MSR write bits  (MSRs 0x00000000-0x00001FFF)
    //   Bytes 0xC00-0xFFF : High MSR write bits (MSRs 0xC0000000-0xC0001FFF)
    //
    // For MSR N in the low range: byte = N >> 3, bit = N & 7.
    //   0x800 >> 3 = 0x100 (first byte), 0x8FF >> 3 = 0x11F (last byte) = 32 bytes.
    //   Read  section offset: 0x100
    //   Write section offset: 0x800 + 0x100 = 0x900
    //
    // The bitmap was already zeroed by RtlZeroMemory in AllocateVmxResources;
    // this explicit clear is a defensive guarantee against any future hook
    // accidentally enabling x2APIC intercepts.
    //
    {
        PUCHAR bm = (PUCHAR)g_VmxState[processorIndex].MsrBitmapVirtual;
        RtlZeroMemory(bm + 0x100, 0x20);   // read  bits: MSRs 0x800-0x8FF
        RtlZeroMemory(bm + 0x900, 0x20);   // write bits: MSRs 0x800-0x8FF
    }

    //
    // Power-management MSRs — intentionally NOT intercepted.
    //
    // The MSR bitmap is fully zeroed above (RtlZeroMemory); every MSR
    // read/write passes straight through to hardware unless explicitly added
    // via SetMsrHook.  The following power-management MSRs are therefore
    // transparent to the guest:
    //
    //   0x198 IA32_PERF_STATUS             — current P-state / bus ratio
    //   0x199 IA32_PERF_CTL               — target P-state request
    //   0x19A IA32_CLOCK_MODULATION        — duty cycle modulation
    //   0x19B IA32_THERM_INTERRUPT         — thermal interrupt enable
    //   0x19C IA32_THERM_STATUS            — die temperature / PROCHOT
    //   0x1A0 IA32_MISC_ENABLE             — SpeedStep / MWAIT-enable / NX
    //         NOTE: bit 34 (XD Bit Disable) is no longer filtered here;
    //         PpmIdleEvaluateConstraints reads this MSR on every idle
    //         evaluation and a VM-exit on each call destabilises C-states.
    //   0x1A2 IA32_TEMPERATURE_TARGET      — TJ-max reference
    //   0x1AD IA32_TURBO_RATIO_LIMIT       — per-core turbo ceiling
    //   0x1B0 IA32_ENERGY_PERF_BIAS        — OS power/perf hint
    //   0x1B1 IA32_PACKAGE_THERM_STATUS    — package thermal status
    //   0xE2  IA32_PKG_CST_CONFIG_CONTROL  — C-state limit / config
    //   0x770 IA32_PM_ENABLE               — HWP hardware P-state enable
    //   0x771 IA32_HWP_CAPABILITIES        — HWP range
    //   0x774 IA32_HWP_REQUEST             — per-core P-state hint
    //
    // Intercepting any of these would stall intelppm.sys C/P-state
    // transitions, potentially triggering WHEA_124 / MCE on physical
    // hardware.  Do NOT add them to the intercept list.
    //

    //
    // Pre-seed the per-CPU IA32_KERNEL_GS_BASE snapshot.
    //
    // IA32_KERNEL_GS_BASE (MSR 0xC0000102) is the "shadow GS" that Windows
    // swaps with IA32_GS_BASE on every SWAPGS.  exit_handler.asm overwrites
    // this slot via RDMSR on every VM exit, so the value here is only
    // consumed before the first exit.  Pre-seeding prevents a stale 0 from
    // being written back, which would zero the shadow GS and crash the next
    // user→kernel transition inside the guest.
    //
    if (processorIndex < SYSCALL_STACK_CORES_MAX)
    {
        g_SavedKernelGsBase[processorIndex] =
            __readmsr(IA32_KERNEL_GS_BASE_MSR);
    }

    g_VmxState[processorIndex].VmxEnabled = TRUE;
    return (ULONG_PTR)STATUS_SUCCESS;
}

static ULONG_PTR VmxOffIpiCallback(_In_ ULONG_PTR Argument)
{
    UNREFERENCED_PARAMETER(Argument);

    ULONG processorIndex = KeGetCurrentProcessorNumber();

    if (!g_VmxState || processorIndex >= g_ProcessorCount)
        return (ULONG_PTR)STATUS_INVALID_PARAMETER;

    if (g_VmxState[processorIndex].VmxEnabled)
    {
        __vmx_off();
        __writecr4(__readcr4() & ~CR4_VMXE);
        g_VmxState[processorIndex].VmxEnabled = FALSE;
    }

    return (ULONG_PTR)STATUS_SUCCESS;
}

NTSTATUS EnableVmxOnAllProcessors()
{
    PAGED_CODE();

    if (!g_VmxState)
    {
        HVPRINT("[GreenVisor] EnableVmxOnAllProcessors called before "
                 "AllocateVmxResources.\n");
        return STATUS_INVALID_DEVICE_STATE;
    }

    HVPRINT("[GreenVisor] Issuing VMXON IPI to %u processor(s)...\n",
             g_ProcessorCount);

    KeIpiGenericCall(VmxOnIpiCallback, 0);

    //
    // Inspect per-processor results now that all IPI callbacks have
    // completed and we are back at PASSIVE_LEVEL.
    //
    NTSTATUS overallStatus = STATUS_SUCCESS;

    for (ULONG i = 0; i < g_ProcessorCount; i++)
    {
        if (g_VmxState[i].VmxEnabled)
        {
            DbgPrint("[GreenVisor] Processor %u: VMX init OK.\n", i);
        }
        else
        {
            //
            // InitFailStep legend:
            //   3 = VMXON failed      (bad CR0/CR4 constraints or VMXON region)
            //   4 = VMCLEAR failed    (VMCS physical address or alignment issue)
            //   5 = VMPTRLD failed    (VMCS physical address or alignment issue)
            //   6 = InitializeVmcsControls failed  (VMWRITE rejected a control field)
            //   7 = InitializeVmcsState failed      (VMWRITE rejected a state field)
            //
            DbgPrint("[GreenVisor] Processor %u: VMX init FAILED at step %u  "
                     "(VMXON PA=0x%016llX  VMCS PA=0x%016llX)\n",
                     i,
                     g_VmxState[i].InitFailStep,
                     g_VmxState[i].VmxonRegionPhysical,
                     g_VmxState[i].VmcsRegionPhysical);
            overallStatus = STATUS_UNSUCCESSFUL;
        }
    }

    if (!NT_SUCCESS(overallStatus))
    {
        DbgPrint("[GreenVisor] Partial VMX failure — rolling back all processors.\n");
        KeIpiGenericCall(VmxOffIpiCallback, 0);
    }

    return overallStatus;
}

VOID DisableVmxOnAllProcessors()
{
    PAGED_CODE();

    if (!g_VmxState)
        return;

    HVPRINT("[GreenVisor] Issuing VMXOFF IPI to all processors...\n");
    KeIpiGenericCall(VmxOffIpiCallback, 0);
    HVPRINT("[GreenVisor] VMX disabled on all processors.\n");
}

//
// IPI callback: runs on every logical processor at IPI_LEVEL.
// Calls AsmLaunchVm, which self-captures RIP/RSP and executes VMLAUNCH.
// If VMLAUNCH succeeds the processor enters VMX non-root mode and
// execution transparently resumes in the guest at the return site.
// If VMLAUNCH fails the error code from VM_INSTRUCTION_ERROR is printed.
//
static ULONG_PTR
LaunchVmIpiCallback(_In_ ULONG_PTR Argument)
{
    UNREFERENCED_PARAMETER(Argument);

    //
    // ─── IRQL CONTRACT ────────────────────────────────────────────────────────
    // This callback runs at IPI_LEVEL (≥ DISPATCH_LEVEL).  The ONLY operations
    // permitted here are:
    //   • Non-paged memory reads/writes
    //   • VMX instructions (VMLAUNCH, VMREAD, VMWRITE …)
    //   • Interlocked/atomic intrinsics
    //
    // STRICTLY FORBIDDEN at this IRQL:
    //   • DbgPrint / HVPRINT — acquires an internal serialisation lock.
    //     If any other processor holds that lock and is waiting for this IPI
    //     to complete, we deadlock: hard freeze, no BSOD.
    //   • KeWaitForXxx, KeStallExecutionProcessor (>100 µs)
    //   • Any paged-memory access
    //
    // All diagnostics are stored in g_VmxState[cpu].LaunchError and logged
    // by StartHypervisor() AFTER KeIpiGenericCall returns at PASSIVE_LEVEL.
    // ──────────────────────────────────────────────────────────────────────────

    ULONG processorIndex = KeGetCurrentProcessorNumber();

    if (!g_VmxState || processorIndex >= g_ProcessorCount)
        return (ULONG_PTR)STATUS_INVALID_PARAMETER;

    //
    // If VmxOnIpiCallback failed on this CPU, skip the launch silently.
    // The failure was already recorded in InitFailStep; StartHypervisor logs it.
    //
    if (!g_VmxState[processorIndex].VmxEnabled)
    {
        g_VmxState[processorIndex].LaunchError = (ULONG64)STATUS_NOT_READY;
        return (ULONG_PTR)STATUS_NOT_READY;
    }

    //
    // TSC_OFFSET is left at 0 (set by InitializeVmcsControls).
    // Guest TSC == hardware TSC — correct and deadlock-free in nested VMware.
    //
    ULONG64 error = AsmLaunchVm();

    //
    // If we reach this point VMLAUNCH either:
    //   a) Succeeded  — CPU is now in VMX non-root mode.  On the first VM exit
    //      the stub returns here with error == 0.
    //   b) Failed     — error holds VM_INSTRUCTION_ERROR.  Record it silently;
    //      StartHypervisor prints it after the IPI at safe IRQL.
    //
    g_VmxState[processorIndex].LaunchError = error;

    return (error == 0) ? (ULONG_PTR)STATUS_SUCCESS
                        : (ULONG_PTR)STATUS_UNSUCCESSFUL;
}

NTSTATUS
StartHypervisor()
{
    PAGED_CODE();

    HVPRINT("[GreenVisor] Issuing VMLAUNCH IPI to all processors...\n");

    //
    // LaunchVmIpiCallback must NOT call DbgPrint/HVPRINT — doing so at
    // IPI_LEVEL while another CPU holds the debug-print lock deadlocks the
    // machine (hard freeze, no BSOD).  All results are stored silently in
    // g_VmxState[cpu].LaunchError; we read and log them here at PASSIVE_LEVEL.
    //
    KeIpiGenericCall(LaunchVmIpiCallback, 0);

    //
    // Post-IPI diagnostic pass — safe to call HVPRINT here (PASSIVE_LEVEL).
    //
    NTSTATUS overallStatus = STATUS_SUCCESS;
    for (ULONG i = 0; i < g_ProcessorCount; i++)
    {
        ULONG64 err = g_VmxState[i].LaunchError;
        if (err == 0)
        {
            HVPRINT("[GreenVisor] CPU %u: VMLAUNCH succeeded.\n", i);
        }
        else if (err == (ULONG64)STATUS_NOT_READY)
        {
            HVPRINT("[GreenVisor] CPU %u: skipped — VMXON had failed "
                     "(InitFailStep=%u).\n", i, g_VmxState[i].InitFailStep);
            overallStatus = STATUS_UNSUCCESSFUL;
        }
        else
        {
            HVPRINT("[GreenVisor] CPU %u: VMLAUNCH failed, "
                     "VM_INSTRUCTION_ERROR = %llu\n", i, err);
            overallStatus = STATUS_UNSUCCESSFUL;
        }
    }

    HVPRINT("[GreenVisor] VMLAUNCH sequence complete.\n");
    return overallStatus;
}
