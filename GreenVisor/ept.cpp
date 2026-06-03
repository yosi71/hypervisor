#include <ntddk.h>
#include <intrin.h>
#include "vmx.h"
#include "vmcs.h"
#include "ept.h"
#include "msr.h"


//
// InitializeEpt
//
// Allocates one physically-contiguous block and builds a 4-level EPT hierarchy
// that identity-maps all physical memory up to 512 GB using 2 MB large pages:
//
//   Page 0       : PML4 table (1 × 4 KB, 512 entries)
//   Page 1       : PDPT table (1 × 4 KB, 512 entries — each covers 1 GB)
//   Pages 2–513  : 512 PD tables (512 × 4 KB — each PDE covers 2 MB)
//
// Total allocation: 514 × 4 KB ≈ 2 MB of contiguous physical memory.
//
// On success, State->EptVirtual, EptPhysical, and EptpValue are populated.
//
NTSTATUS
InitializeEpt(_Inout_ PVMX_PER_PROCESSOR_STATE State)
{
    PAGED_CODE();

    PHYSICAL_ADDRESS loAddr   = { 0 };
    PHYSICAL_ADDRESS hiAddr   = { 0 };
    hiAddr.QuadPart = MAXLONGLONG;
    PHYSICAL_ADDRESS boundary = { 0 };
    //
    // 514 pages: 1 PML4 + 1 PDPT + 512 PDs.  Each PD covers 512 × 2 MB = 1 GB;
    // 512 PDs cover 512 GB.  No per-4KB PT level is allocated — all entries use
    // the EPT_LARGE_PAGE (2 MB) flag, keeping this block at a fixed 2 MB.
    //
    SIZE_T allocSize = (SIZE_T)EPT_TOTAL_PAGES * EPT_TABLE_SIZE;

    DbgPrint("[GreenVisor] Attempting to allocate EPT tables: %llu bytes "
             "(EPT_TOTAL_PAGES=%lu x EPT_TABLE_SIZE=%lu = 2MB, using 2MB large pages)\n",
             (ULONGLONG)allocSize, (ULONG)EPT_TOTAL_PAGES, (ULONG)EPT_TABLE_SIZE);

    PVOID base = MmAllocateContiguousMemorySpecifyCache(
                     allocSize, loAddr, hiAddr, boundary, MmCached);
    if (!base)
    {
        DbgPrint("[GreenVisor] EPT: MmAllocateContiguousMemorySpecifyCache FAILED "
                 "for %llu bytes — try reducing EPT_TOTAL_PAGES or freeing memory.\n",
                 (ULONGLONG)allocSize);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    DbgPrint("[GreenVisor] EPT tables allocated at VA=%p size=%llu bytes.\n",
             base, (ULONGLONG)allocSize);
    if (allocSize > 100ULL * 1024 * 1024)
    {
        DbgPrint("[GreenVisor] InitializeEpt: aborting huge zeroing: %llu bytes\n",
                 (ULONGLONG)allocSize);
        MmFreeContiguousMemory(base);
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(base, allocSize);

    ULONG64 basePhys = MmGetPhysicalAddress(base).QuadPart;

    // ── PML4: one active entry (index 0) covering PA 0 – 512 GB ─────────────
    PEPT_PML4E pml4     = (PEPT_PML4E)base;
    ULONG64    pdptPhys = basePhys + (ULONG64)EPT_PDPT_PAGE * EPT_TABLE_SIZE;

    pml4[0].Value = pdptPhys | EPT_RWX;

    // ── PDPT: 512 entries, each pointing to a unique PD ──────────────────────
    PEPT_PDPTE pdpt = (PEPT_PDPTE)((PUCHAR)base + EPT_PDPT_PAGE * EPT_TABLE_SIZE);

    DbgPrint("[GreenVisor] EPT PDPT loop: base=%p pdpt=%p entries=%lu\n",
             base, pdpt, (ULONG)EPT_ENTRIES);
    if (!pdpt)
    {
        DbgPrint("[GreenVisor] EPT: pdpt is NULL — aborting init!\n");
        MmFreeContiguousMemory(base);
        return STATUS_INVALID_PARAMETER;
    }

    for (ULONG i = 0; i < EPT_ENTRIES; i++)
    {
        ULONG64 pdPhys = basePhys + (ULONG64)EPT_PD_PAGE(i) * EPT_TABLE_SIZE;
        pdpt[i].Value  = pdPhys | EPT_RWX;
    }

    // ── PDs: 512 tables × 512 entries = 262144 × 2 MB = 512 GB identity map ─
    //
    // Cache type per entry: WB for normal system RAM, UC for MMIO / device
    // memory (GPU BARs, ACPI tables, etc.).
    //
    // Mapping MMIO regions with WB while the platform MTRRs say UC can
    // trigger MCEs on some Intel CPUs (SDM §11.11.1: software must not use
    // a less-restrictive type than the MTRR specifies).  We query
    // MmGetPhysicalMemoryRanges so every 2 MB frame that is NOT in the
    // physical RAM map gets EPT_MEMTYPE_UC instead of WB.
    //
    PPHYSICAL_MEMORY_RANGE memRanges = MmGetPhysicalMemoryRanges();

    DbgPrint("[GreenVisor] EPT PD loop: base=%p EPT_ENTRIES=%lu x %lu = %lu 2MB frames "
             "(covers %llu GB); memRanges=%p\n",
             base,
             (ULONG)EPT_ENTRIES, (ULONG)EPT_ENTRIES,
             (ULONG)EPT_ENTRIES * (ULONG)EPT_ENTRIES,
             ((ULONG64)EPT_ENTRIES * EPT_ENTRIES * 2ULL) / 1024ULL,
             memRanges);

    for (ULONG pdIdx = 0; pdIdx < EPT_ENTRIES; pdIdx++)
    {
        PEPT_PDE pd = (PEPT_PDE)((PUCHAR)base + EPT_PD_PAGE(pdIdx) * EPT_TABLE_SIZE);

        if (!pd)
        {
            DbgPrint("[GreenVisor] EPT: pd is NULL at pdIdx=%u — aborting loop!\n",
                     pdIdx);
            break;
        }

        for (ULONG pdeIdx = 0; pdeIdx < EPT_ENTRIES; pdeIdx++)
        {
            //
            // Identity mapping: guest PA == host PA.
            // Frame address for 2 MB entry lives in bits [51:21].
            //
            ULONG64 framePhys = ((ULONG64)pdIdx * EPT_ENTRIES + pdeIdx)
                               * (2ULL * 1024 * 1024);

            //
            // Determine cache type: scan the physical RAM range list.
            // If the 2 MB base address falls inside a known RAM range → WB.
            // Otherwise → UC (MMIO, PCI BAR, device-reserved memory, etc.).
            // Cap 'r' at 1024 to guard against a missing or corrupt terminator.
            //
            ULONG64 memType = EPT_MEMTYPE_UC;
            if (memRanges)
            {
                for (ULONG r = 0;
                     r < 1024 && memRanges[r].NumberOfBytes.QuadPart != 0;
                     r++)
                {
                    ULONG64 rangeBase = (ULONG64)memRanges[r].BaseAddress.QuadPart;
                    ULONG64 rangeEnd  = rangeBase
                                     + (ULONG64)memRanges[r].NumberOfBytes.QuadPart;
                    if (framePhys >= rangeBase && framePhys < rangeEnd)
                    {
                        memType = EPT_MEMTYPE_WB;
                        break;
                    }
                }
            }

            pd[pdeIdx].Value = framePhys
                             | EPT_RWX
                             | memType
                             | EPT_LARGE_PAGE;
        }
    }

    if (memRanges)
        ExFreePool(memRanges);

    // ── Persist to state ─────────────────────────────────────────────────────
    State->EptVirtual  = base;
    State->EptPhysical = basePhys;

    //
    // EPTP layout (SDM Vol. 3C §24.6.11):
    //   Bits  2:0  = Memory type for EPT paging structures (WB = 6)
    //   Bits  5:3  = EPT page-walk length - 1  (4-level = 3)
    //   Bit   6    = Accessed/Dirty enable (0 = disabled)
    //   Bits 51:12 = PML4 physical address >> 12
    //
    State->EptpValue = basePhys | EPT_WALK_LENGTH | EPT_MEMTYPE_WB_VAL;

    HVPRINT("[GreenVisor] EPT: PML4 VA=%p PA=0x%016llX EPTP=0x%016llX\n",
             base, basePhys, State->EptpValue);

    return STATUS_SUCCESS;
}

//
// FreeEpt
//
// Releases the contiguous EPT block allocated by InitializeEpt.
//
VOID
FreeEpt(_Inout_ PVMX_PER_PROCESSOR_STATE State)
{
    PAGED_CODE();

    if (State->EptVirtual)
    {
        MmFreeContiguousMemory(State->EptVirtual);
        State->EptVirtual  = NULL;
        State->EptPhysical = 0;
        State->EptpValue   = 0;
    }

    for (ULONG i = 0; i < State->EptSplitCount; i++)
    {
        if (State->EptSplitPages[i].PtVirtual)
        {
            MmFreeContiguousMemory(State->EptSplitPages[i].PtVirtual);
            State->EptSplitPages[i].PtVirtual = NULL;
        }
    }
    State->EptSplitCount = 0;

    for (ULONG i = 0; i < State->ShadowCount; i++)
    {
        if (State->ShadowPages[i].ShadowVirtual)
        {
            ExFreePoolWithTag(State->ShadowPages[i].ShadowVirtual, 'wdhS');
            State->ShadowPages[i].ShadowVirtual = NULL;
        }
    }
    State->ShadowCount = 0;
}

// =============================================================================
// SplitLargePage
// =============================================================================

//
// Splits the 2 MB EPT large page covering PhysAddr into 512 x 4 KB PTEs,
// allowing individual 4 KB page permissions to be set independently.
//
// Identity-maps all 512 frames with RWX + WB, matching the original large page.
// The caller modifies specific PTE entries afterward to apply protections.
//
// Must be called at PASSIVE_LEVEL (allocates contiguous memory).
//
NTSTATUS
SplitLargePage(
    _Inout_ PVMX_PER_PROCESSOR_STATE State,
    _In_    ULONG64                  PhysAddr)
{
    PAGED_CODE();

    if (State->EptSplitCount >= EPT_MAX_SPLIT_PAGES)
        return STATUS_INSUFFICIENT_RESOURCES;

    //
    // Decompose the guest physical address into EPT walk indices.
    // We only initialised PML4[0], covering PA 0 - 512 GB.
    //
    ULONG pml4Idx = (ULONG)((PhysAddr >> 39) & 0x1FF);
    ULONG pdptIdx = (ULONG)((PhysAddr >> 30) & 0x1FF);
    ULONG pdIdx   = (ULONG)((PhysAddr >> 21) & 0x1FF);
    ULONG64 gpa2MbBase = PhysAddr & ~((ULONG64)0x1FFFFF);  // 2 MB-aligned base

    if (pml4Idx != 0)
        return STATUS_NOT_SUPPORTED;

    //
    // Check whether this 2 MB region has already been split.
    //
    for (ULONG i = 0; i < State->EptSplitCount; i++)
    {
        if (State->EptSplitPages[i].Gpa2MbBase == gpa2MbBase)
            return STATUS_SUCCESS;
    }

    //
    // Locate the existing 2 MB PDE.
    //
    PEPT_PDE pd  = (PEPT_PDE)((PUCHAR)State->EptVirtual
                               + EPT_PD_PAGE(pdptIdx) * EPT_TABLE_SIZE);
    PEPT_PDE pde = &pd[pdIdx];

    if (!(pde->Value & EPT_LARGE_PAGE))
        return STATUS_SUCCESS;   // already a PT-level entry

    //
    // Allocate a 4 KB EPT PT (page-aligned contiguous memory).
    //
    PHYSICAL_ADDRESS loAddr   = { 0 };
    PHYSICAL_ADDRESS hiAddr   = { 0 };
    hiAddr.QuadPart = MAXLONGLONG;
    PHYSICAL_ADDRESS boundary = { 0 };

    PVOID ptVirtual = MmAllocateContiguousMemorySpecifyCache(
                          EPT_TABLE_SIZE, loAddr, hiAddr, boundary, MmCached);
    if (!ptVirtual)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlZeroMemory(ptVirtual, EPT_TABLE_SIZE);
    ULONG64 ptPhysical = MmGetPhysicalAddress(ptVirtual).QuadPart;

    //
    // Preserve the memory type from the original 2 MB PDE (bits [5:3]).
    // This is critical for MMIO regions (UC) and write-combining framebuffers
    // (WC) — hardcoding WB would generate the wrong effective memory type.
    //
    ULONG64 origMemType = pde->Value & (7ULL << 3);

    //
    // Identity-map 512 x 4 KB frames covering the same 2 MB region.
    // EPT_PHYS_MASK ensures no reserved or flag bits leak into the PFN field.
    //
    PEPT_PTE pt = (PEPT_PTE)ptVirtual;
    for (ULONG k = 0; k < EPT_ENTRIES; k++)
    {
        ULONG64 framePhys = gpa2MbBase + (ULONG64)k * 4096;
        pt[k].Value = (framePhys & EPT_PHYS_MASK) | EPT_RWX | origMemType;
    }

    //
    // Replace the large PDE with a non-large PDE pointing to the new PT.
    // Write is naturally atomic on x64 (aligned 64-bit store).
    // Apply EPT_PHYS_MASK to strip any reserved bits from ptPhysical.
    //
    pde->Value = (ptPhysical & EPT_PHYS_MASK) | EPT_RWX;   // LargePage bit intentionally absent

    //
    // Track the split so FreeEpt can release the PT allocation.
    //
    ULONG slot = State->EptSplitCount;
    State->EptSplitPages[slot].PtVirtual  = ptVirtual;
    State->EptSplitPages[slot].PtPhysical = ptPhysical;
    State->EptSplitPages[slot].Gpa2MbBase = gpa2MbBase;
    State->EptSplitCount++;

    return STATUS_SUCCESS;
}

// =============================================================================

//
// Returns a pointer to the EPT_PTE that maps the 4 KB page at Gpa.
// The 2 MB region must already have been split by SplitLargePage.
//
static PEPT_PTE
GetEptPte(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  Gpa)
{
    ULONG64 gpa2MbBase = Gpa & ~((ULONG64)0x1FFFFF);

    for (ULONG i = 0; i < State->EptSplitCount; i++)
    {
        if (State->EptSplitPages[i].Gpa2MbBase == gpa2MbBase)
        {
            ULONG    ptIdx = (ULONG)((Gpa >> 12) & 0x1FF);
            PEPT_PTE pt    = (PEPT_PTE)State->EptSplitPages[i].PtVirtual;
            return &pt[ptIdx];
        }
    }

    return NULL;
}

//
// Returns the SHADOW_PAGE record for the 4 KB page at Gpa, or NULL.
//
static PSHADOW_PAGE
FindShadowPage(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  Gpa)
{
    ULONG64 gpaPageBase = Gpa & ~((ULONG64)0xFFF);

    for (ULONG i = 0; i < State->ShadowCount; i++)
    {
        if (State->ShadowPages[i].RealGpa == gpaPageBase)
            return &State->ShadowPages[i];
    }

    return NULL;
}

// =============================================================================
// ProtectDriverMemory
// =============================================================================

//
// Applies an EPT read/execute split to every 4 KB page in the region
// [DriverBase, DriverBase + RegionSize):
//
//   Real page  (execute-only)  : CPU jumps here; code is genuine.
//   Shadow page (R/W, no exec) : CPU reads/writes here; content is zeroed.
//
// On each subsequent access VmExitDispatcher calls HandleEptViolation,
// which swaps the PTE between the two targets in <100 CPU cycles.
//
// Must be called at PASSIVE_LEVEL, before VMLAUNCH.
//
NTSTATUS
ProtectDriverMemory(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ PVOID  DriverBase,
    _In_ SIZE_T RegionSize)
{
    PAGED_CODE();

    if (!DriverBase || !RegionSize)
        return STATUS_INVALID_PARAMETER;

    //
    // Execute-only EPT pages require hardware support.
    // IA32_VMX_EPT_VPID_CAP bit 0 = 1 means execute-only is available.
    //
    ULONGLONG eptCap = __readmsr(IA32_VMX_EPT_VPID_CAP_MSR);
    if (!(eptCap & 0x1))
    {
        HVPRINT("[GreenVisor] ProtectDriverMemory: execute-only EPT pages "
                 "not supported on this CPU — shadow protection skipped.\n");
        return STATUS_NOT_SUPPORTED;
    }

    PVMX_PER_PROCESSOR_STATE state = State;
    if (!state || !state->EptVirtual)
        return STATUS_UNSUCCESSFUL;

    SIZE_T pageCount = BYTES_TO_PAGES(RegionSize);
    PUCHAR va        = (PUCHAR)DriverBase;
    SIZE_T numProtected = 0;
    NTSTATUS result  = STATUS_SUCCESS;

    for (SIZE_T i = 0; i < pageCount; i++, va += PAGE_SIZE)
    {
        ULONG64 realPhys = MmGetPhysicalAddress(va).QuadPart;
        ULONG64 gpa      = realPhys;   // identity map: GPA == HPA

        //
        // Ensure 4 KB EPT resolution for this page's 2 MB region.
        //
        result = SplitLargePage(state, gpa);
        if (!NT_SUCCESS(result))
        {
            HVPRINT("[GreenVisor] ProtectDriverMemory: SplitLargePage "
                     "failed for GPA 0x%016llX (0x%08X)\n", gpa, result);
            break;
        }

        if (state->ShadowCount >= MAX_SHADOW_PAGES)
        {
            HVPRINT("[GreenVisor] ProtectDriverMemory: shadow page "
                     "limit (%u) reached.\n", MAX_SHADOW_PAGES);
            result = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        //
        // Locate the EPT PTE.  SplitLargePage guarantees it now exists at the
        // PT level; GetEptPte walks the EptSplitPages list to find it.
        //
        PEPT_PTE pte = GetEptPte(state, gpa);
        if (!pte)
        {
            HVPRINT("[GreenVisor] ProtectDriverMemory: no PTE for "
                     "GPA 0x%016llX\n", gpa);
            result = STATUS_NOT_FOUND;
            break;
        }

        //
        // Atomically update the PTE to execute-only, preserving memory-type
        // bits [5:3] from the current RWX identity entry.
        //
        // Permission model:
        //   Default view  : R=0, W=0, X=1  (hypervisor pages are exec-only)
        //   Read view     : R=1, W=0, X=0  (switched in HandleEptViolation on
        //                                   data-read violation; exposes real
        //                                   hypervisor content — no decoy)
        //
        // CAS guarantees the change is applied exactly once even across CPUs
        // that share the same EPT tables (or in future multi-root scenarios).
        //
        ULONG64 origPte  = pte->Value;
        ULONG64 memType  = origPte & (7ULL << 3);
        ULONG64 xOnlyPte = (realPhys & EPT_PHYS_MASK) | EPT_EXECUTE | memType;

        _InterlockedCompareExchange64(
            (LONG64 volatile*)&pte->Value,
            (LONG64)xOnlyPte,
            (LONG64)origPte);

        //
        // Record for HandleEptViolation lookups.
        // ShadowPhysical / ShadowVirtual are intentionally zeroed — the
        // permission-toggle approach needs no decoy page; reads expose
        // the genuine hypervisor bytes at the real physical address.
        //
        ULONG slot                              = state->ShadowCount;
        state->ShadowPages[slot].RealGpa        = gpa & ~(ULONG64)0xFFF;
        state->ShadowPages[slot].RealPhysical   = realPhys;
        state->ShadowPages[slot].ShadowPhysical = 0;
        state->ShadowPages[slot].ShadowVirtual  = NULL;
        state->ShadowCount++;
        numProtected++;
    }

    //
    // One INVEPT after all PTEs are updated, rather than one per page.
    // Single-context invalidation is sufficient — only this CPU's EPTP
    // was modified.
    //
    if (numProtected > 0 && (__readcr4() & (1ULL << 13)))
    {
        INVEPT_DESCRIPTOR desc = { state->EptpValue, 0 };
        AsmInvEpt(1, &desc);
    }

    HVPRINT("[GreenVisor] ProtectDriverMemory: %zu / %zu pages shadowed "
             "(total=%u).\n", numProtected, pageCount, state->ShadowCount);

    return result;
}

// =============================================================================
// GvHookOverlayPage
// =============================================================================

//
// Installs an EPT overlay-hijack hook (HookType 1) on one 4 KB guest page:
//
//   Read  access → OSD shadow page  (GPU/guest reads our rendered overlay)
//   Write access → real page        (target app writes to its own buffer)
//
// The initial EPT mapping is set to READ the shadow page (OSD), so GPU DMA
// immediately sees our content.  Write violations dynamically redirect to
// the real page and back.
//
NTSTATUS
GvHookOverlayPage(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  TargetGpa,
    _In_ ULONG64                  OsdPhysical,
    _In_ PVOID                    OsdVirtual,
    _In_ ULONG64                  PixelOffset)
{
    PAGED_CODE();

    if (!State || !TargetGpa || !OsdPhysical || !OsdVirtual)
        return STATUS_INVALID_PARAMETER;

    ULONG64  gpa = (TargetGpa + PixelOffset) & ~(ULONG64)0xFFF;  // skip candidate-specific header; align to 4 KB page

    //
    // Ensure per-4KB EPT resolution for the 2 MB region covering this page.
    //
    NTSTATUS nt = SplitLargePage(State, gpa);
    if (!NT_SUCCESS(nt))
    {
        DbgPrint("[GreenVisor] GvHookOverlayPage: SplitLargePage failed "
                 "for GPA 0x%016llX (0x%08X)\n", gpa, nt);
        return nt;
    }

    if (State->ShadowCount >= MAX_SHADOW_PAGES)
        return STATUS_INSUFFICIENT_RESOURCES;

    PEPT_PTE pte = GetEptPte(State, gpa);
    if (!pte)
        return STATUS_NOT_FOUND;

    //
    // Record the hook BEFORE updating the PTE so HandleEptViolation can
    // look it up as soon as the first violation fires.
    //
    ULONG slot                              = State->ShadowCount;
    State->ShadowPages[slot].RealGpa        = gpa;
    State->ShadowPages[slot].RealPhysical   = gpa;           // identity-mapped
    State->ShadowPages[slot].ShadowPhysical = OsdPhysical;   // our OSD buffer
    State->ShadowPages[slot].ShadowVirtual  = OsdVirtual;
    State->ShadowPages[slot].HookType       = 1;             // overlay-hijack
    State->ShadowCount++;

    //
    // Map the OSD shadow page as Read+Write, no Execute, WB memory type.
    //
    // R+W is mandatory: Intel SDM §28.2.3 states that W=1,R=0 (write-only)
    // is a misconfiguration that triggers EPT misconfig exits (reason 49).
    // R+W lets both GPU reads (→ our OSD pixels) and GPU writes (→ OSD buffer,
    // overwritten by our periodic renderer) proceed without EPT violations.
    //
    ULONG64 origPte = pte->Value;
    ULONG64 newPte  = (OsdPhysical & EPT_PHYS_MASK) | EPT_READ | EPT_WRITE | EPT_MEMTYPE_WB;

    _InterlockedCompareExchange64(
        (LONG64 volatile*)&pte->Value,
        (LONG64)newPte,
        (LONG64)origPte);

    if (__readcr4() & (1ULL << 13))
    {
        INVEPT_DESCRIPTOR desc = { State->EptpValue, 0 };
        AsmInvEpt(1, &desc);
    }

    DbgPrint("[GreenVisor] GvHookOverlayPage: hooked GPA 0x%016llX "
             "(base=0x%016llX offset=%llu) — "
             "reads -> OSD VA=%p phys=0x%016llX\n",
             gpa, TargetGpa, PixelOffset, OsdVirtual, OsdPhysical);

    return STATUS_SUCCESS;
}

// =============================================================================
// Physical scratch-window helpers
// =============================================================================

//
// Read one 8-byte aligned QWORD from physical address PhysAddr by temporarily
// remapping the per-CPU scratch page to the target physical frame.
//
// Safety: RFLAGS.IF = 0 in VMX root mode — no interrupt can fire between the
// PTE write and its restoration, so no other code path sees the remapped page.
// The PTE flags from the original mapping (present, writable, etc.) are
// preserved; only the PFN is swapped.
//
static ULONG64
PhysReadQword(_In_ PVMX_PER_PROCESSOR_STATE State, _In_ ULONG64 PhysAddr)
{
    if (!State || !State->PhysScratchPteVa)
        return 0;

    ULONG64 pfn    = PhysAddr & 0x000FFFFFFFFFF000ULL;  // bits [51:12]
    ULONG64 offset = PhysAddr & 0xFFFULL;               // byte offset in page

    ULONG64 newPte = pfn | (State->PhysScratchPteOrig & 0xFFFULL);
    *State->PhysScratchPteVa = newPte;
    __invlpg(State->PhysScratchVa);

    ULONG64 val = *(volatile PULONG64)((ULONG64)State->PhysScratchVa + offset);

    *State->PhysScratchPteVa = State->PhysScratchPteOrig;
    __invlpg(State->PhysScratchVa);

    return val;
}

//
// Read Size bytes from physical address PhysAddr into Buffer.
// PhysAddr + Size must not cross a 4 KB page boundary.
//
VOID
PhysReadBytes(_In_  PVMX_PER_PROCESSOR_STATE State,
              _In_  ULONG64                  PhysAddr,
              _Out_ PVOID                    Buffer,
              _In_  ULONG                    Size)
{
    if (!State || !State->PhysScratchPteVa || !Size || !PhysAddr)
        return;

    ULONG64 pfn    = PhysAddr & 0x000FFFFFFFFFF000ULL;
    ULONG64 offset = PhysAddr & 0xFFFULL;

    ULONG64 newPte = pfn | (State->PhysScratchPteOrig & 0xFFFULL);
    *State->PhysScratchPteVa = newPte;
    __invlpg(State->PhysScratchVa);

    volatile PUCHAR src = (volatile PUCHAR)((ULONG64)State->PhysScratchVa + offset);
    PUCHAR          dst = (PUCHAR)Buffer;
    for (ULONG i = 0; i < Size; i++)
        dst[i] = src[i];

    *State->PhysScratchPteVa = State->PhysScratchPteOrig;
    __invlpg(State->PhysScratchVa);
}

//
// Write Size bytes from Buffer to physical address PhysAddr.
// PhysAddr + Size must not cross a 4 KB page boundary.
//
VOID
PhysWriteBytes(_In_ PVMX_PER_PROCESSOR_STATE State,
               _In_ ULONG64                  PhysAddr,
               _In_ PVOID                    Buffer,
               _In_ ULONG                    Size)
{
    if (!State || !State->PhysScratchPteVa || !Size || !PhysAddr)
        return;

    ULONG64 pfn    = PhysAddr & 0x000FFFFFFFFFF000ULL;
    ULONG64 offset = PhysAddr & 0xFFFULL;

    ULONG64 newPte = pfn | (State->PhysScratchPteOrig & 0xFFFULL);
    *State->PhysScratchPteVa = newPte;
    __invlpg(State->PhysScratchVa);

    volatile PUCHAR dst = (volatile PUCHAR)((ULONG64)State->PhysScratchVa + offset);
    const PUCHAR    src = (const PUCHAR)Buffer;
    for (ULONG i = 0; i < Size; i++)
        dst[i] = src[i];

    *State->PhysScratchPteVa = State->PhysScratchPteOrig;
    __invlpg(State->PhysScratchVa);
}

// =============================================================================
// TranslateVirtualToPhysical
// =============================================================================

//
// Walks the x64 guest page tables starting at Cr3 to resolve Va to a
// physical address, following the standard 4-level hierarchy:
//
//   CR3 → PML4[VA[47:39]] → PDPT[VA[38:30]] → PD[VA[29:21]] → PT[VA[20:12]]
//
// Large-page shortcuts are honoured:
//   PDPTE bit 7 = 1 → 1 GB page: PA = PDPTE[51:30] | VA[29:0]
//   PDE   bit 7 = 1 → 2 MB page: PA = PDE[51:21]   | VA[20:0]
//
// Page-table frames are accessed via PhysReadQword (PTE-swap + INVLPG), which
// works for ANY physical page — including user-mode process PT frames that
// MmGetVirtualForPhysical cannot map.
//
// Physical address mask 0x000FFFFFFFFFF000ULL strips:
//   bit 63    : NX (Execute Disable)
//   bits 62:52: OS-defined software bits
//   bits 11:0 : page-attribute / flag bits
//
// Non-paged — safe at any IRQL including VMX root mode.
//
ULONG64
TranslateVirtualToPhysical(_In_ PVMX_PER_PROCESSOR_STATE State,
                           _In_ ULONG64                  Cr3,
                           _In_ ULONG64                  Va)
{
    //
    // Strip PCID (bits [11:0]) and any upper flags (bits [63:52]) from CR3.
    // Windows may have CR4.PCIDE = 1, so the raw VMCS GUEST_CR3 value can
    // carry a non-zero PCID in bits [11:0].  Both are invalid PFN bits.
    //
    Cr3 &= 0x000FFFFFFFFFF000ULL;

    //
    // ── Level 1: PML4 ───────────────────────────────────────────────────────
    //
    ULONG64 pml4e = PhysReadQword(State, Cr3 + ((Va >> 39) & 0x1FFULL) * 8);
    if (!(pml4e & 1)) return 0;                         // not present

    //
    // ── Level 2: PDPT ───────────────────────────────────────────────────────
    //
    ULONG64 pdpte = PhysReadQword(State,
        (pml4e & 0x000FFFFFFFFFF000ULL) + ((Va >> 30) & 0x1FFULL) * 8);
    if (!(pdpte & 1)) return 0;
    if (pdpte & (1ULL << 7))                            // 1 GB large page
        return (pdpte & 0x000FFFFFC0000000ULL) | (Va & 0x3FFFFFFFULL);

    //
    // ── Level 3: PD ─────────────────────────────────────────────────────────
    //
    ULONG64 pde = PhysReadQword(State,
        (pdpte & 0x000FFFFFFFFFF000ULL) + ((Va >> 21) & 0x1FFULL) * 8);
    if (!(pde & 1)) return 0;
    if (pde & (1ULL << 7))                              // 2 MB large page
        return (pde & 0x000FFFFFFFE00000ULL) | (Va & 0x1FFFFFULL);

    //
    // ── Level 4: PT ─────────────────────────────────────────────────────────
    //
    ULONG64 pte = PhysReadQword(State,
        (pde & 0x000FFFFFFFFFF000ULL) + ((Va >> 12) & 0x1FFULL) * 8);
    if (!(pte & 1)) return 0;

    return (pte & 0x000FFFFFFFFFF000ULL) | (Va & 0xFFFULL);  // 4 KB page
}

// =============================================================================
// HandleEptViolation
// =============================================================================

//
// Called from VmExitDispatcher (EXIT_REASON_EPT_VIOLATION, reason 48).
//
// Fast-path: if the faulting GPA is a shadow-protected page, swap the EPT PTE
// between the real page (execute-only) and the shadow page (R/W, no execute)
// according to the access type encoded in EXIT_QUALIFICATION bits [2:0].
//
//   Bit 0 = data read;  Bit 1 = data write;  Bit 2 = instruction fetch
//
// No RIP advance is needed — VMRESUME retries the faulting instruction with
// the corrected EPT mapping.
//
// Non-paged — executes at VM-exit IRQL.
//
VOID
HandleEptViolation(_In_ PGUEST_CONTEXT Context)
{
    UNREFERENCED_PARAMETER(Context);

    //
    // STABILITY RECOVERY — PASSTHROUGH MODE.
    //
    // EPT hooks are permanently disabled (g_EptHooksEnabled = 0, no CPUID
    // toggle re-enables them).  No shadow pages are installed.  This handler
    // is therefore a pure identity-map repair:
    //
    //   Read the faulting GPA → restore identity RWX entry → InvEpt → return.
    //
    // No storm detector, no shadow-page lookup, no qualification decoding.
    // The only reason a violation fires in this mode is a transient race in
    // the EPT builder (e.g. the large-page split path) or a stale TLB entry.
    // One repair is always sufficient; the page will not fault again.
    //
    ULONG_PTR gpa = 0;
    __vmx_vmread(VMCS_RO_GUEST_PHYS_ADDR, &gpa);

    PVMX_PER_PROCESSOR_STATE state = GetCurrentProcessorState();
    if (!state)
        return;

    //
    // GPA > 512 GB is outside our mapped range.  We cannot repair the PTE.
    // Flush the EPT TLB so any stale descriptor is invalidated, then return.
    // VMRESUME will not immediately re-fault because the TLB entry is gone.
    //
    if (!state->EptVirtual || ((gpa >> 39) & 0x1FF) != 0)
    {
        if (state->EptpValue)
        {
            INVEPT_DESCRIPTOR fd = { state->EptpValue, 0 };
            AsmInvEpt(1, &fd);
        }
        return;
    }

    //
    // Repair: restore the identity RWX WB mapping.
    // GetEptPte returns non-NULL only if this 2 MB region has been split
    // into 4 KB PTEs; otherwise we repair the large-page PDE directly.
    //
    PEPT_PTE pte = GetEptPte(state, (ULONG64)gpa);
    if (pte)
    {
        ULONG64 pageBase = (ULONG64)gpa & ~((ULONG64)0xFFF);
        pte->Value = (pageBase & EPT_PHYS_MASK) | EPT_RWX | EPT_MEMTYPE_WB;
    }
    else
    {
        ULONG    pdptIdx = (ULONG)((gpa >> 30) & 0x1FF);
        ULONG    pdIdx   = (ULONG)((gpa >> 21) & 0x1FF);
        ULONG64  gpa2Mb  = (ULONG64)gpa & ~((ULONG64)0x1FFFFF);
        PEPT_PDE pd      = (PEPT_PDE)((PUCHAR)state->EptVirtual
                           + EPT_PD_PAGE(pdptIdx) * EPT_TABLE_SIZE);
        pd[pdIdx].Value  = (gpa2Mb & EPT_PHYS_MASK)
                         | EPT_RWX | EPT_MEMTYPE_WB | EPT_LARGE_PAGE;
    }

    INVEPT_DESCRIPTOR desc = { state->EptpValue, 0 };
    AsmInvEpt(1, &desc);
}

// =============================================================================
// HandleEptMisconfiguration
// =============================================================================

//
// Called from VmExitDispatcher (EXIT_REASON_EPT_MISCONFIGURATION, reason 49).
//
// Fires when an EPT paging-structure entry has a reserved-field violation —
// most commonly W=1,R=0 (write-only), which Intel prohibits (SDM §28.2.3).
// Recovers by resetting the faulting GPA to a safe identity RWX WB mapping.
//
// No RIP advance needed — not instruction-based.
// Non-paged — executes at VM-exit IRQL.
//
VOID
HandleEptMisconfiguration(VOID)
{
    //
    // Non-paged — VM-exit IRQL (interrupts disabled).
    // DbgPrint is FORBIDDEN here: it acquires the debug serialisation
    // spinlock and deadlocks if another CPU holds it.
    //
    ULONG_PTR gpa = 0;
    __vmx_vmread(VMCS_RO_GUEST_PHYS_ADDR, &gpa);

    PVMX_PER_PROCESSOR_STATE state = GetCurrentProcessorState();
    if (!state || !state->EptVirtual || ((gpa >> 39) & 0x1FF) != 0)
    {
        //
        // Cannot repair — GPA is outside our mapped range or EPT is not
        // initialised.  Flush the EPT TLB and return.  Returning without
        // flushing would make VMRESUME immediately re-trigger the same
        // misconfig exit → infinite VMX-root spin.
        //
        if (state && state->EptpValue)
        {
            INVEPT_DESCRIPTOR fd = { state->EptpValue, 0 };
            AsmInvEpt(1, &fd);
        }
        return;
    }

    PEPT_PTE pte = GetEptPte(state, (ULONG64)gpa);
    if (pte)
    {
        //
        // 2 MB region already split — reset the 4 KB PTE to identity RWX WB.
        //
        ULONG64 pageBase = (ULONG64)gpa & ~((ULONG64)0xFFF);
        pte->Value = (pageBase & EPT_PHYS_MASK) | EPT_RWX | EPT_MEMTYPE_WB;
    }
    else
    {
        //
        // Still a 2 MB large page — restore identity 2 MB RWX WB entry.
        //
        ULONG   pdptIdx = (ULONG)((gpa >> 30) & 0x1FF);
        ULONG   pdIdx   = (ULONG)((gpa >> 21) & 0x1FF);
        ULONG64 gpa2Mb  = (ULONG64)gpa & ~((ULONG64)0x1FFFFF);
        PEPT_PDE pd     = (PEPT_PDE)((PUCHAR)state->EptVirtual
                        + EPT_PD_PAGE(pdptIdx) * EPT_TABLE_SIZE);
        pd[pdIdx].Value = (gpa2Mb & EPT_PHYS_MASK) | EPT_RWX | EPT_MEMTYPE_WB | EPT_LARGE_PAGE;
    }

    INVEPT_DESCRIPTOR desc = { state->EptpValue, 0 };
    AsmInvEpt(1, &desc);
}

// =============================================================================
// GvReadGuestVirtual
//
// Reads an arbitrary byte range from a guest virtual address using only
// physical memory access (TranslateVirtualToPhysical + PhysReadBytes).
//
// Cr3 is validated before use:
//   • PCID / low-12 flag bits are stripped with & 0x000FFFFFFFFFF000.
//   • A zero or physically implausible CR3 (>= 64 TB) is rejected early,
//     preventing a speculative page-table walk into garbage physical memory.
//
// Cross-page reads are handled transparently: whenever the requested range
// crosses a 4 KB boundary the function re-translates the new page's base VA
// and reads the remaining bytes from the new physical address.  This means
// every PhysReadBytes call is guaranteed to stay within one physical page,
// satisfying PhysReadBytes's single-page constraint.
//
// Returns TRUE if every byte was successfully read; FALSE on the first
// translation failure (page not present, not-large, or unmapped level).
// On FALSE the contents of Buffer are undefined.
// =============================================================================
BOOLEAN
GvReadGuestVirtual(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _In_  ULONG64                  Cr3,
    _In_  ULONG64                  Va,
    _Out_ PVOID                    Buffer,
    _In_  ULONG                    Size)
{
    if (!State || !State->PhysScratchPteVa || !Buffer || Size == 0)
        return FALSE;

    //
    // Validate the CR3: strip PCID/flag bits then sanity-check the value.
    // A zero or out-of-range CR3 means the caller has a stale or unresolved
    // DTB; proceeding would walk nonsensical page tables.
    //
    ULONG64 cleanCr3 = Cr3 & 0x000FFFFFFFFFF000ULL;
    if (cleanCr3 == 0 || cleanCr3 >= 0x1000000000000ULL)
        return FALSE;

    PUCHAR  dst       = (PUCHAR)Buffer;
    ULONG64 curVa     = Va;
    ULONG   remaining = Size;

    while (remaining > 0)
    {
        //
        // How many bytes can we read from the current 4 KB page without
        // crossing into the next one?  PhysReadBytes must not span a page.
        //
        ULONG pageOffset   = (ULONG)(curVa & 0xFFF);
        ULONG bytesInPage  = PAGE_SIZE - pageOffset;
        ULONG chunkSize    = (remaining < bytesInPage) ? remaining : bytesInPage;

        //
        // Translate the current virtual address to a host physical address.
        // The returned physical address already includes the page offset.
        //
        ULONG64 physAddr = TranslateVirtualToPhysical(State, cleanCr3, curVa);
        if (physAddr == 0) return FALSE;

        PhysReadBytes(State, physAddr, dst, chunkSize);

        dst       += chunkSize;
        curVa     += chunkSize;
        remaining -= chunkSize;
    }

    return TRUE;
}

// =============================================================================
// GvEnumProcessesPhysical
//
// See ept.h for contract.
//
// Implementation notes:
//
//   Walking strategy — identical to FindTargetProcessPhysical in vmcs.cpp but
//   collects ALL entries rather than stopping at a PID match:
//     1. Start at g_SystemProcessEproc (the System/PID-4 EPROCESS VA).
//     2. For each node: read PID, DTB, and ImageFileName via physical memory.
//     3. Advance via Flink: translate (curVa + offFlink) → phys, read the
//        pointer, subtract offFlink to recover the next EPROCESS base VA.
//     4. Stop when Flink wraps back to the head (System's own Links address).
//
//   ImageFileName is 15 bytes in the EPROCESS, always followed by a byte
//   that Windows keeps at zero (the image name is a fixed CHAR[15] field
//   with no explicit terminator — Windows itself relies on the adjacent
//   padding byte).  We read exactly 15 bytes and force [15]='\0'.
//   GvReadGuestVirtual is used instead of direct PhysReadBytes so that
//   cross-4KB-page reads (EPROCESS straddling a page boundary) are handled
//   transparently.
//
//   CR3 stripping — PCID / low-12 flag bits are cleared before storing.
//   A zero or out-of-range DTB is stored as 0 (the entry is still useful
//   for name/PID data; callers can skip entries with DTB == 0 if needed).
// =============================================================================
ULONG
GvEnumProcessesPhysical(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _Out_ PGV_PROCESS_ENTRY        Entries,
    _In_  ULONG                    MaxEntries)
{
    if (!State || !State->PhysScratchPteVa)    return 0;
    if (!g_SystemProcessEproc || !g_KernelCr3) return 0;
    if (!g_EprocOffsets.UniqueProcessId)       return 0;
    if (!Entries || MaxEntries == 0)           return 0;

    const ULONG64 offDtb     = g_EprocOffsets.DirectoryTableBase;
    const ULONG64 offPid     = g_EprocOffsets.UniqueProcessId;
    const ULONG64 offFlink   = g_EprocOffsets.ActiveProcessLinks;
    const ULONG64 offImgName = g_EprocOffsets.ImageFileName;

    ULONG   count = 0;
    ULONG64 curVa = g_SystemProcessEproc;

    for (ULONG n = 0; n < 1024 && count < MaxEntries; n++)
    {
        //
        // ── Read UniqueProcessId ─────────────────────────────────────────────
        //
        ULONG64 pidPhys = TranslateVirtualToPhysical(State, g_KernelCr3,
                                                     curVa + offPid);
        if (!pidPhys) break;

        ULONG64 pid = 0;
        PhysReadBytes(State, pidPhys, &pid, sizeof(pid));

        //
        // ── Read DirectoryTableBase ──────────────────────────────────────────
        //
        ULONG64 dtbPhys = TranslateVirtualToPhysical(State, g_KernelCr3,
                                                     curVa + offDtb);
        ULONG64 dtb = 0;
        if (dtbPhys)
        {
            PhysReadBytes(State, dtbPhys, &dtb, sizeof(dtb));
            dtb &= 0x000FFFFFFFFFF000ULL;                // strip PCID/flag bits
            if (dtb >= 0x1000000000000ULL) dtb = 0;     // sanity: reject > 64 TB
        }

        //
        // ── Read ImageFileName (15 bytes, null-terminated) ───────────────────
        //
        // GvReadGuestVirtual handles cross-page splits transparently.
        // On failure (paged-out or unmapped) the buffer stays zeroed — the
        // entry is still recorded with a blank name rather than discarded,
        // preserving PID/DTB data for the caller.
        //
        CHAR imgName[GV_IMAGE_NAME_LEN] = {};
        GvReadGuestVirtual(State, g_KernelCr3, curVa + offImgName,
                           imgName, GV_IMAGE_NAME_LEN - 1);
        imgName[GV_IMAGE_NAME_LEN - 1] = '\0';   // always null-terminate

        //
        // ── Store the entry ──────────────────────────────────────────────────
        //
        Entries[count].Pid                = (ULONG)pid;
        Entries[count].DirectoryTableBase = dtb;
        RtlCopyMemory(Entries[count].ImageFileName, imgName, GV_IMAGE_NAME_LEN);
        count++;

        //
        // ── Advance to next EPROCESS ─────────────────────────────────────────
        //
        ULONG64 flinkPhys = TranslateVirtualToPhysical(State, g_KernelCr3,
                                                       curVa + offFlink);
        if (!flinkPhys) break;

        ULONG64 flink = 0;
        PhysReadBytes(State, flinkPhys, &flink, sizeof(flink));

        if (flink == g_SystemProcessEproc + offFlink) break;   // list wrapped

        curVa = flink - offFlink;
    }

    return count;
}

// =============================================================================
// GvPhysPatternScan  (and private helpers)
// =============================================================================

//
// Convert one ASCII hex character to its nibble value.
// Returns 0xFF for any character that is not a valid hex digit.
//
static __forceinline ULONG
HexNibble(_In_ CHAR c)
{
    if (c >= '0' && c <= '9') return (ULONG)(c - '0');
    if (c >= 'a' && c <= 'f') return (ULONG)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (ULONG)(c - 'A' + 10);
    return 0xFF;
}

//
// Parse an IDA-style signature string into a flat byte array and a parallel
// mask array.  Both arrays must be at least GV_MAX_PATTERN_SIZE bytes long.
//
// Accepted token formats (space-separated):
//   "4F"   — exact byte 0x4F            (mask = TRUE)
//   "?"    — single wildcard byte       (mask = FALSE)
//   "??"   — single wildcard byte       (mask = FALSE)
//
// Returns TRUE and sets *outSize on success; FALSE if the signature is
// malformed or would exceed GV_MAX_PATTERN_SIZE bytes.
//
static BOOLEAN
GvCompileSignature(
    _In_  const CHAR*  sig,
    _Out_ UCHAR*       outBytes,
    _Out_ BOOLEAN*     outMask,
    _Out_ SIZE_T*      outSize)
{
    *outSize = 0;

    const CHAR* p = sig;
    while (*p)
    {
        while (*p == ' ') p++;   // skip whitespace between tokens
        if (!*p) break;

        if (*outSize >= GV_MAX_PATTERN_SIZE) return FALSE;

        if (*p == '?')
        {
            //
            // Wildcard — accept '?' or '??'.
            //
            outBytes[*outSize] = 0x00;
            outMask [*outSize] = FALSE;
            (*outSize)++;
            p++;
            if (*p == '?') p++;   // consume second '?' if present
        }
        else
        {
            //
            // Exact byte — exactly two hex digits required.
            //
            ULONG hi = HexNibble(*p++);
            ULONG lo = HexNibble(*p++);
            if (hi == 0xFF || lo == 0xFF) return FALSE;
            outBytes[*outSize] = (UCHAR)((hi << 4) | lo);
            outMask [*outSize] = TRUE;
            (*outSize)++;
        }
    }

    return (*outSize > 0);
}

//
// Test whether buf[0..size-1] matches the compiled pattern.
// mask[i] == TRUE  → buf[i] must equal bytes[i].
// mask[i] == FALSE → wildcard; buf[i] is ignored.
//
static __forceinline BOOLEAN
GvMatchesPattern(
    _In_ const UCHAR*   buf,
    _In_ const UCHAR*   bytes,
    _In_ const BOOLEAN* mask,
    _In_ SIZE_T         size)
{
    for (SIZE_T i = 0; i < size; i++)
    {
        if (mask[i] && buf[i] != bytes[i])
            return FALSE;
    }
    return TRUE;
}

//
// See ept.h for full documentation.
//
BOOLEAN
GvPhysPatternScan(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _In_  ULONG64                  PhysStart,
    _In_  SIZE_T                   ScanRange,
    _In_  const CHAR*              Signature,
    _Out_ PULONG64                 OutMatch)
{
    *OutMatch = 0;

    if (!State || !State->PhysScratchPteVa || !Signature) return FALSE;

    //
    // ── Step 1: compile the signature on the stack ───────────────────────────
    //
    UCHAR   patBytes[GV_MAX_PATTERN_SIZE];
    BOOLEAN patMask [GV_MAX_PATTERN_SIZE];
    SIZE_T  patSize = 0;

    if (!GvCompileSignature(Signature, patBytes, patMask, &patSize)) return FALSE;
    if (ScanRange < patSize) return FALSE;

    //
    // ── Step 2: pre-find the first exact-match byte ──────────────────────────
    //
    // The inner scanner tests this byte before calling GvMatchesPattern.
    // For a typical 7-byte signature with no leading wildcards, this single
    // comparison filters ~255/256 candidate positions before the full match.
    //
    SIZE_T firstExact     = patSize;   // sentinel: no exact byte found
    UCHAR  firstExactByte = 0;

    for (SIZE_T i = 0; i < patSize; i++)
    {
        if (patMask[i]) { firstExact = i; firstExactByte = patBytes[i]; break; }
    }

    //
    // ── Step 3: page-by-page physical scan ──────────────────────────────────
    //
    // All buffers are stack-allocated (≈ 5 KB total; host stack = 128 KB).
    //
    UCHAR pageBuf [PAGE_SIZE];                 // one physical page worth of data
    UCHAR overlap [GV_MAX_PATTERN_SIZE];       // tail of the previous page
    UCHAR crossBuf[2 * GV_MAX_PATTERN_SIZE];   // splice buffer for page-boundary matches
    ULONG overlapLen = 0;

    ULONG64 pos = PhysStart;
    ULONG64 end = PhysStart + ScanRange;

    while (pos < end)
    {
        //
        // Compute how many bytes we can read from this physical page without
        // crossing its 4 KB boundary (PhysReadBytes constraint).
        //
        ULONG64 pageBase  = pos & ~(ULONG64)(PAGE_SIZE - 1);
        ULONG64 pageEnd   = pageBase + PAGE_SIZE;
        ULONG   readBytes = (ULONG)((pageEnd < end ? pageEnd : end) - pos);

        PhysReadBytes(State, pos, pageBuf, readBytes);

        //
        // ── Phase A: cross-page candidates ──────────────────────────────────
        //
        // A match that STARTS in the overlap tail (last patSize-1 bytes of the
        // previous page) and EXTENDS into the current page must be checked here
        // because neither page's Phase B scan covers the full extent.
        //
        if (overlapLen > 0 && patSize > 1)
        {
            //
            // Build: crossBuf = [overlap (overlapLen bytes)]
            //                   [first (patSize-1) bytes of current page]
            //
            // Checking only (patSize-1) bytes of the current page suffices
            // because any match at position k in crossBuf that needs MORE
            // than (patSize-1-k) bytes from the current page would be fully
            // inside the current page — already handled in Phase B.
            //
            ULONG fromCurrent = (ULONG)(patSize - 1 < (SIZE_T)readBytes
                                        ? patSize - 1
                                        : readBytes);
            ULONG crossLen    = overlapLen + fromCurrent;

            RtlCopyMemory(crossBuf,              overlap, overlapLen);
            RtlCopyMemory(crossBuf + overlapLen, pageBuf, fromCurrent);

            //
            // Only scan positions that straddle the page boundary:
            //   k < overlapLen          → starts in overlap
            //   k + patSize > overlapLen → extends into current page
            //
            ULONG kStart = (overlapLen >= (ULONG)patSize)
                           ? overlapLen - (ULONG)patSize + 1
                           : 0;

            for (ULONG k = kStart; k < overlapLen; k++)
            {
                if ((SIZE_T)(crossLen - k) < patSize) break;

                if (firstExact < patSize &&
                    crossBuf[k + firstExact] != firstExactByte)
                    continue;

                if (GvMatchesPattern(crossBuf + k, patBytes, patMask, patSize))
                {
                    *OutMatch = (pos - overlapLen) + k;
                    return TRUE;
                }
            }
        }

        //
        // ── Phase B: within-page scan ────────────────────────────────────────
        //
        if ((SIZE_T)readBytes >= patSize)
        {
            ULONG limit = readBytes - (ULONG)patSize;

            for (ULONG k = 0; k <= limit; k++)
            {
                if (firstExact < patSize &&
                    pageBuf[k + firstExact] != firstExactByte)
                    continue;

                if (GvMatchesPattern(pageBuf + k, patBytes, patMask, patSize))
                {
                    *OutMatch = pos + k;
                    return TRUE;
                }
            }
        }

        //
        // Save the last (patSize-1) bytes of this page as the overlap for the
        // next iteration, then advance to the next page boundary.
        //
        overlapLen = (ULONG)(patSize - 1 < (SIZE_T)readBytes
                             ? patSize - 1
                             : readBytes);
        if (overlapLen > 0)
            RtlCopyMemory(overlap,
                          pageBuf + readBytes - overlapLen,
                          overlapLen);

        pos = (pageEnd < end) ? pageEnd : end;
    }

    return FALSE;
}

// =============================================================================
// GvMultiplyVec3ByMatrix
//
// Transforms a 3D world-space point (W = 1) by a 4×4 View-Projection matrix.
//
// Both the matrix elements and the vector components are Q16.16 fixed-point
// integers (real value = integer / 65536).  Accumulation is done in LONG64
// to avoid overflow: worst-case sum of four 32×32-bit products is ≈ 2.6×10¹⁷,
// well below LONG64_MAX ≈ 9.2×10¹⁸.  The final right-shift by GV_PROJ_SHIFT
// renormalises from Q32.32 back to Q16.16 fixed-point.
//
// Output: Clip[4] = { clip_x, clip_y, clip_z, clip_w } in Q16.16.
// =============================================================================

VOID
GvMultiplyVec3ByMatrix(
    _In_  const GV_VEC3*      Vec,
    _In_  const GV_MATRIX4X4* Mat,
    _Out_ LONG                Clip[4])
{
    //
    // Expand to homogeneous 4D: (X, Y, Z, W=1).
    // W is represented as GV_PROJ_SCALE (= 65536) so it participates in the
    // dot product with the same fixed-point scale as the other axes.
    //
    const LONG v[4] = { Vec->X, Vec->Y, Vec->Z, GV_PROJ_SCALE };

    for (int row = 0; row < 4; row++)
    {
        LONG64 acc = 0;
        for (int col = 0; col < 4; col++)
        {
            acc += (LONG64)Mat->M[row][col] * (LONG64)v[col];
        }

        //
        // Each term is (Q16.16) × (Q16.16) = Q32.32.
        // Shift right by 16 bits to return to Q16.16.
        //
        Clip[row] = (LONG)(acc >> GV_PROJ_SHIFT);
    }
}

// =============================================================================
// GvProjectWorldToScreen
//
// Projects a 3D world-space position into a 2D pixel coordinate for a
// ScreenWidth × ScreenHeight display (typically 1920 × 1080).
//
// Algorithm (all integer arithmetic, no FPU):
//
//   1. Clip space:  Clip = ViewProj × [X Y Z 1]ᵀ          (GvMultiplyVec3ByMatrix)
//   2. W guard:     Clip[3] ≤ 0  →  point behind near plane → return FALSE
//   3. Screen map:
//        screen_x = (clip_x + clip_w) × Width  / (2 × clip_w)
//        screen_y = (clip_w − clip_y) × Height / (2 × clip_w)
//
//      These are the standard NDC-to-viewport formulae
//        screen_x = (ndc_x + 1) × Width  / 2   with ndc_x = clip_x / clip_w
//        screen_y = (1 − ndc_y) × Height / 2   with ndc_y = clip_y / clip_w
//      collapsed into one division each by factoring out clip_w.
//      Y is flipped because screen-space Y grows downward.
//
//      The Q16.16 scale factor (65536) present in every clip[] component
//      cancels in the ratio, so the raw integer values are used directly.
// =============================================================================

BOOLEAN
GvProjectWorldToScreen(
    _In_  const GV_VEC3*      WorldPos,
    _In_  const GV_MATRIX4X4* ViewProj,
    _In_  LONG                ScreenWidth,
    _In_  LONG                ScreenHeight,
    _Out_ PGV_SCREEN_POS      ScreenPos)
{
    //
    // Transform world position into homogeneous clip space.
    //
    LONG clip[4] = { 0, 0, 0, 0 };
    GvMultiplyVec3ByMatrix(WorldPos, ViewProj, clip);

    //
    // Behind-camera guard.
    //
    // clip[3] is the W component.  W ≤ 0 means the point lies on or behind
    // the camera's near plane: performing a perspective divide would invert
    // the projected coordinates and draw geometry through the back of the
    // lens.  Reject the point; the caller must skip rendering it.
    //
    if (clip[3] <= 0)
        return FALSE;

    //
    // Perspective divide and viewport transform — two integer divisions.
    //
    // denom = 2 × clip_w.  Computing it once and reusing it for both axes
    // saves one multiplication compared to two independent divisions.
    //
    const LONG64 denom = (LONG64)clip[3] << 1;

    ScreenPos->X = (LONG)(((LONG64)(clip[0] + clip[3]) * (LONG64)ScreenWidth)  / denom);
    ScreenPos->Y = (LONG)(((LONG64)(clip[3] - clip[1]) * (LONG64)ScreenHeight) / denom);

    return TRUE;
}

// =============================================================================
// GvFloatToFixed16  —  IEEE 754 single-precision float → Q16.16, FPU-free
//
// Converts the 32-bit bit pattern of a single-precision float into the
// nearest representable Q16.16 signed integer (real value = LONG / 65536).
//
// Derivation:
//   IEEE 754 value  = mantissa × 2^(exp8 − 150)    (exp8 = biased exponent)
//   Q16.16 target   = float_value × 2^16
//                   = mantissa × 2^(exp8 − 150 + 16)
//                   = mantissa × 2^(exp8 − 134)     ← net shift
//
// Safe representable range without saturation: ±32 767.9999  (Q16.16 max).
// Values larger in magnitude are saturated to ±MAXLONG / 0x80000000.
// Denormals and ±zero return 0.  NaN / Inf saturate.
// No floating-point registers are touched.
// =============================================================================

static __forceinline LONG
GvFloatToFixed16(_In_ ULONG bits)
{
    //
    // exp8 == 0 covers ±zero and all denormals.  Denormals are < 2^-126,
    // which is far below the smallest Q16.16 unit (2^-16); return 0.
    //
    const ULONG exp8 = (bits >> 23) & 0xFF;
    if (exp8 == 0)
        return 0;

    //
    // Reconstruct the 24-bit significand with the implicit leading 1 bit.
    //
    const ULONG mantissa = (bits & 0x007FFFFF) | 0x00800000;

    //
    // Compute the net left-shift needed to place the value in Q16.16.
    // Negative shift means right-shift (small float value).
    //
    const int shift = (int)exp8 - 134;

    LONG64 value;
    if (shift >= 0)
    {
        //
        // Large positive exponent: guard against left-shift overflow.
        // shift >= 32 always saturates (mantissa has at most 24 significant bits,
        // and 24 + 32 = 56 > 31, so the result never fits in a LONG).
        //
        if (shift >= 32)
            return (bits >> 31) ? (LONG)0x80000000 : MAXLONG;

        value = (LONG64)mantissa << shift;
    }
    else
    {
        //
        // Small float value: right-shift the significand.
        // If rshift >= 24 every significand bit is shifted out → rounds to 0.
        //
        const int rshift = -shift;
        if (rshift >= 24)
            return 0;

        value = (LONG64)(mantissa >> rshift);
    }

    //
    // Saturate to the signed 32-bit range before narrowing.
    //
    if (value > (LONG64)MAXLONG)
        value = (LONG64)MAXLONG;

    return (bits >> 31) ? (LONG)(-value) : (LONG)value;
}

// =============================================================================
// GvUpdateEntityData
//
// Physical Memory Object Crawler.  Walks the pointer chain:
//
//   GWorldVa  →  UWorld*  →  ULevel*  →  TArray<AActor*>
//
// then for each non-null actor:
//
//   AActor*  →  USceneComponent* (RootComponent)  →  FVector (world position)
//
// Reads are issued via GvReadGuestVirtual, which is VMX-root safe and handles
// page-boundary crossings.  Each IEEE 754 float coordinate is converted to
// Q16.16 by GvFloatToFixed16 (no FPU).  The position is then projected to
// screen space; actors behind the camera are silently discarded.
//
// Valid results are written to g_EntityTable.Entries[0..Count-1] and
// g_EntityTable.Count is updated atomically at the end of the pass so the
// renderer always sees a consistent snapshot.
// =============================================================================

ULONG
GvUpdateEntityData(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _In_  ULONG64                  Cr3,
    _In_  ULONG64                  GWorldVa,
    _In_  const GV_ENTITY_OFFSETS* Offsets,
    _In_  const GV_MATRIX4X4*      ViewProj,
    _In_  LONG                     ScreenWidth,
    _In_  LONG                     ScreenHeight)
{
    //
    // Step 1: dereference the GWorld global pointer → UWorld*.
    //
    ULONG64 worldPtr = 0;
    if (!GvReadGuestVirtual(State, Cr3, GWorldVa,
                            &worldPtr, sizeof(worldPtr)) || !worldPtr)
        return 0;

    //
    // Step 2: UWorld + WorldToPersistentLevel → ULevel*.
    //
    ULONG64 levelPtr = 0;
    if (!GvReadGuestVirtual(State, Cr3,
                            worldPtr + Offsets->WorldToPersistentLevel,
                            &levelPtr, sizeof(levelPtr)) || !levelPtr)
        return 0;

    //
    // Step 3: ULevel + LevelToActorArray → TArray<AActor*> header.
    //
    GV_TARRAY_HEADER actorArray = { 0, 0, 0 };
    if (!GvReadGuestVirtual(State, Cr3,
                            levelPtr + Offsets->LevelToActorArray,
                            &actorArray, sizeof(actorArray)))
        return 0;

    if (!actorArray.DataPtr || actorArray.Count <= 0)
        return 0;

    //
    // Cap iteration at GV_MAX_ENTITIES to bound worst-case VM-exit latency.
    //
    LONG count = actorArray.Count;
    if (count > GV_MAX_ENTITIES)
        count = GV_MAX_ENTITIES;

    //
    // Step 4: iterate the actor pointer array.
    //
    ULONG valid = 0;

    for (LONG i = 0; i < count; i++)
    {
        //
        // Read AActor* from the TArray data buffer.
        //
        ULONG64 actorPtr = 0;
        if (!GvReadGuestVirtual(State, Cr3,
                                actorArray.DataPtr + (ULONG64)i * sizeof(ULONG64),
                                &actorPtr, sizeof(actorPtr)) || !actorPtr)
            continue;

        //
        // Follow AActor + ActorToRootComponent → USceneComponent*.
        //
        ULONG64 rootComp = 0;
        if (!GvReadGuestVirtual(State, Cr3,
                                actorPtr + Offsets->ActorToRootComponent,
                                &rootComp, sizeof(rootComp)) || !rootComp)
            continue;

        //
        // Read the FVector (3 × IEEE 754 float, 12 bytes) at the position
        // offset within USceneComponent.
        //
        ULONG posRaw[3] = { 0, 0, 0 };
        if (!GvReadGuestVirtual(State, Cr3,
                                rootComp + Offsets->RootComponentToPosition,
                                posRaw, sizeof(posRaw)))
            continue;

        //
        // Convert each float bit pattern to Q16.16 fixed-point without FPU.
        //
        GV_VEC3 worldPos;
        worldPos.X = GvFloatToFixed16(posRaw[0]);
        worldPos.Y = GvFloatToFixed16(posRaw[1]);
        worldPos.Z = GvFloatToFixed16(posRaw[2]);

        //
        // Project to screen; discard actors behind the near plane (W ≤ 0).
        //
        GV_SCREEN_POS screenPos;
        if (!GvProjectWorldToScreen(&worldPos, ViewProj,
                                    ScreenWidth, ScreenHeight, &screenPos))
            continue;

        GV_ENTITY_ENTRY* entry = &g_EntityTable.Entries[valid];
        entry->WorldPos  = worldPos;
        entry->ScreenPos = screenPos;
        valid++;
    }

    //
    // Publish the completed count last so the renderer always observes
    // either the previous full snapshot or the new one, never a partial write.
    //
    g_EntityTable.Count = valid;
    return valid;
}

// =============================================================================
// GvBuildBmhTable  —  Boyer-Moore-Horspool bad-character table
//
// Standard BMH uses the last character of each window as the alignment byte.
// The shift table maps every possible byte value to the safe skip distance:
//
//   shift[c] = len - 1 - j   where j is the rightmost index in Pattern[0..len-2]
//                              where Mask[j]=='x' and Pattern[j]==c.
//   shift[c] = len            if c does not appear as a non-wildcard in [0..len-2].
//
// When the last pattern byte is a wildcard we cannot derive any useful shift,
// so every entry is set to 1 (degrades gracefully to linear scan).
// =============================================================================

static VOID
GvBuildBmhTable(
    _In_  const UCHAR* Pattern,
    _In_  const CHAR*  Mask,
    _In_  ULONG        Len,
    _Out_ LONG         Table[256])
{
    if (Mask[Len - 1] == '?')
    {
        //
        // Wildcard anchor: no byte can be excluded, so the only safe skip is 1.
        //
        for (int i = 0; i < 256; i++)
            Table[i] = 1;
        return;
    }

    //
    // Default: shift by the full pattern length (byte not found in pattern).
    //
    for (int i = 0; i < 256; i++)
        Table[i] = (LONG)Len;

    //
    // For every non-wildcard byte in positions [0, Len-2], record how far
    // it sits from the last position.  Later occurrences of the same byte
    // overwrite earlier ones, giving the rightmost (smallest) safe skip.
    //
    for (ULONG i = 0; i < Len - 1; i++)
    {
        if (Mask[i] == 'x')
            Table[Pattern[i]] = (LONG)(Len - 1 - i);
    }
}

// =============================================================================
// GvMatchPattern  —  single-window pattern+mask comparison
// =============================================================================

static __forceinline BOOLEAN
GvMatchPattern(
    _In_ const UCHAR* Buf,
    _In_ const UCHAR* Pattern,
    _In_ const CHAR*  Mask,
    _In_ ULONG        Len)
{
    for (ULONG i = 0; i < Len; i++)
    {
        if (Mask[i] == 'x' && Buf[i] != Pattern[i])
            return FALSE;
    }
    return TRUE;
}

// =============================================================================
// GvFindPatternPhysical
//
// Page-by-page scanner.  Layout of the working buffer each iteration:
//
//   pageBuf[  0  ..  overlapLen-1  ]  ← last (PatternLen-1) bytes of prev page
//   pageBuf[overlapLen .. overlapLen+toRead-1]  ← bytes just read from phys
//
// Physical address of pageBuf[i]:
//   physBase(pageBuf[0]) = pos - overlapLen
//   → matchPhys = (pos - overlapLen) + i
//
// PhysReadBytes never crosses a 4 KB boundary because toRead = pageEnd - pos
// and pageEnd = (pos + 4096) & ~0xFFF  (aligned to the NEXT page edge).
// =============================================================================

BOOLEAN
GvFindPatternPhysical(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _In_  ULONG64                  PhysStart,
    _In_  SIZE_T                   ScanRange,
    _In_  const UCHAR*             Pattern,
    _In_  const CHAR*              Mask,
    _In_  ULONG                    PatternLen,
    _Out_ PULONG64                 OutMatch)
{
    if (!State || !Pattern || !Mask || PatternLen == 0 ||
        PatternLen > GV_MAX_PATTERN_SIZE || !OutMatch)
        return FALSE;

    //
    // Build the BMH bad-character shift table.
    //
    LONG  bmhTable[256];
    GvBuildBmhTable(Pattern, Mask, PatternLen, bmhTable);

    //
    // Working buffers — stack only, no heap.
    // pageBuf holds up to one page plus a (PatternLen-1) overlap prefix.
    // overlapBuf stores the tail bytes saved between page iterations.
    //
    UCHAR pageBuf  [4096 + GV_MAX_PATTERN_SIZE];
    UCHAR overlapBuf[GV_MAX_PATTERN_SIZE];
    ULONG overlapLen = 0;

    ULONG64 pos = PhysStart;
    ULONG64 end = PhysStart + ScanRange;

    while (pos < end)
    {
        //
        // Compute how many bytes to read: advance to the next 4 KB boundary
        // (or the end of the scan range, whichever comes first).  This
        // guarantees each PhysReadBytes call stays within a single page.
        //
        ULONG64 pageEnd = (pos + 4096ULL) & ~(ULONG64)0xFFF;
        if (pageEnd > end)
            pageEnd = end;

        ULONG toRead = (ULONG)(pageEnd - pos);
        if (toRead == 0)
            break;

        //
        // Prepend overlap from the previous page, then read the current slice.
        //
        if (overlapLen > 0)
            RtlCopyMemory(pageBuf, overlapBuf, overlapLen);

        PhysReadBytes(State, pos, pageBuf + overlapLen, toRead);

        ULONG bufLen = overlapLen + toRead;

        if (bufLen < PatternLen)
        {
            //
            // Accumulate until we have enough bytes to form a window.
            //
            RtlCopyMemory(overlapBuf, pageBuf, bufLen);
            overlapLen = bufLen;
            pos        = pageEnd;
            continue;
        }

        //
        // ── BMH inner scan ────────────────────────────────────────────────
        //
        // Align the window on the LAST pattern byte (BMH convention).
        // On each step:
        //   1. Check whether the last window byte matches Pattern[Len-1].
        //      (skipped for wildcard anchor — all bytes trivially pass.)
        //   2. On anchor match, verify the full window.
        //   3. Advance by the BMH shift for the current anchor byte.
        //
        ULONG lastIdx  = PatternLen - 1;
        UCHAR lastPat  = Pattern[lastIdx];
        CHAR  lastMask = Mask[lastIdx];

        ULONG scanEnd = bufLen - PatternLen + 1;
        ULONG i       = 0;

        while (i < scanEnd)
        {
            UCHAR anchorByte = pageBuf[i + lastIdx];

            //
            // Fast pre-filter: skip full match check when anchor can't match.
            //
            if (lastMask != 'x' || anchorByte == lastPat)
            {
                if (GvMatchPattern(pageBuf + i, Pattern, Mask, PatternLen))
                {
                    //
                    // pageBuf[0] maps to physical address (pos - overlapLen).
                    //
                    *OutMatch = (pos - (ULONG64)overlapLen) + (ULONG64)i;
                    return TRUE;
                }
            }

            //
            // BMH shift: advance by the table entry for the anchor byte.
            // The table guarantees the shift is always >= 1.
            //
            i += (ULONG)bmhTable[anchorByte];
        }

        //
        // Save the last (PatternLen-1) bytes as overlap for the next page.
        //
        overlapLen = (PatternLen - 1 < bufLen) ? PatternLen - 1 : bufLen;
        if (overlapLen > 0)
            RtlCopyMemory(overlapBuf,
                          pageBuf + bufLen - overlapLen,
                          overlapLen);

        pos = pageEnd;
    }

    return FALSE;
}

// =============================================================================
// GvResolveRipRelative
//
// Resolves a RIP-relative address encoded in an x86-64 instruction.
//
// Typical instruction layout for a 7-byte MOV/LEA:
//   [prefix] [opcode] [ModRM]  [disp32: 4 bytes]
//    byte 0   byte 1   byte 2   bytes 3..6
//
// Caller provides:
//   MatchVa    — guest VA of the instruction's first byte.
//   InstrLen   — total instruction length (next RIP = MatchVa + InstrLen).
//   DispOffset — byte offset of the 4-byte signed displacement within
//                the instruction (e.g. 3 for the 7-byte encoding above).
//
// The resolved pointer is:  (MatchVa + InstrLen) + sign_extend(disp32)
// =============================================================================

ULONG64
GvResolveRipRelative(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  Cr3,
    _In_ ULONG64                  MatchVa,
    _In_ ULONG                    InstrLen,
    _In_ ULONG                    DispOffset)
{
    //
    // Read the 4-byte signed displacement from guest virtual memory.
    // GvReadGuestVirtual handles the VA → PA translation and any
    // page-boundary crossing internally.
    //
    LONG disp32 = 0;
    if (!GvReadGuestVirtual(State, Cr3,
                            MatchVa + (ULONG64)DispOffset,
                            &disp32, sizeof(disp32)))
        return 0;

    //
    // next_RIP = first byte of the instruction after this one.
    // The CPU adds disp32 (sign-extended to 64 bits) to next_RIP.
    //
    ULONG64 nextRip = MatchVa + (ULONG64)InstrLen;
    return nextRip + (ULONG64)(LONG64)disp32;
}
