#include <ntifs.h>    // MmAllocateMappingAddress / MmFreeMappingAddress
#include <intrin.h>
#include "mmio.h"

// =============================================================================
// x64 hardware PTE attribute bits  (Intel SDM Vol. 3A §4.5, Table 4-19)
// =============================================================================

#define PTE_PRESENT         (1ULL <<  0)   // P   – entry is present
#define PTE_WRITE           (1ULL <<  1)   // R/W – read/write (0 = read-only)
#define PTE_WRITE_THROUGH   (1ULL <<  3)   // PWT – page write-through
#define PTE_CACHE_DISABLE   (1ULL <<  4)   // PCD – page cache disable
#define PTE_PAT_4K          (1ULL <<  7)   // PAT – selects PAT entry (4 KB PTE)
#define PTE_NX              (1ULL << 63)   // XD  – execute disable

//
// Bits [51:12] of a PTE carry the page frame number (PFN × PAGE_SIZE).
// All other bits are attribute/software flags.
//
#define PTE_PFN_MASK        0x000FFFFFFFFFF000ULL

// =============================================================================
// IA32_PAT MSR helpers  (Intel SDM Vol. 3A §11.11.1, §11.11.2)
// =============================================================================

//
// MSR address for the Page Attribute Table.
// The 64-bit value holds eight 1-byte entries; entry N is at bits [(N*8)+7 : N*8].
//
#define IA32_PAT_MSR    0x277UL

//
// Encoded memory-type values stored in each PAT byte.
//
#define PAT_TYPE_UC     0x00   // Uncacheable
#define PAT_TYPE_WC     0x01   // Write-Combining
#define PAT_TYPE_WT     0x04   // Write-Through
#define PAT_TYPE_WP     0x05   // Write-Protected
#define PAT_TYPE_WB     0x06   // Write-Back
#define PAT_TYPE_UCM    0x07   // UC-minus (overridable by MTRR)

//
// Pool tag for all GvMapMmioRange allocations — 'Gmio' reversed.
//
#define GV_MMIO_TAG     'oimG'

// =============================================================================
// Internal helpers
// =============================================================================

//
// FindPatIndexForType
//
// Reads IA32_PAT and returns the first (lowest) entry index whose encoded
// memory type equals MemType.  Returns -1 if no entry matches.
//
// Each PAT entry controls the effective memory type selected when a PTE's
// three caching bits (PAT, PCD, PWT) form the corresponding 3-bit index.
//
// Valid at any IRQL in kernel mode; RDMSR is serialising.
//
static INT
FindPatIndexForType(_In_ UCHAR MemType)
{
    ULONG64 pat = __readmsr(IA32_PAT_MSR);

    for (INT i = 0; i < 8; i++)
    {
        if (((pat >> (i * 8)) & 0xFFULL) == (ULONG64)MemType)
            return i;
    }
    return -1;
}

//
// PatIndexToPteBits
//
// Converts a 3-bit PAT entry index into the three PTE attribute bits that
// select it.  The mapping (Intel SDM Vol. 3A §11.12.3, Table 11-11) is:
//
//   PAT index bit 0  →  PWT (PTE bit 3)
//   PAT index bit 1  →  PCD (PTE bit 4)
//   PAT index bit 2  →  PAT (PTE bit 7, for 4 KB pages)
//
// Returns the bitmask to OR into a PTE alongside the PFN and other flags.
//
static ULONG64
PatIndexToPteBits(_In_ INT PatIndex)
{
    ULONG64 bits = 0;
    if (PatIndex & 1) bits |= PTE_WRITE_THROUGH;
    if (PatIndex & 2) bits |= PTE_CACHE_DISABLE;
    if (PatIndex & 4) bits |= PTE_PAT_4K;
    return bits;
}

//
// FindPteForVa
//
// Walks the host kernel page tables rooted at the current CR3 to locate the
// leaf 4 KB PTE that maps Va.
//
// Each level is dereferenced through MmGetVirtualForPhysical, which works
// for any page that is tracked in the Windows PFN database — that is, all
// NonPagedPool and kernel-image pages.  The function does NOT use the
// scratch-PTE window and cannot be called from VMX root mode.
//
// Returns:
//   Pointer to the ULONG64 PTE on success.
//   NULL if any level is not-present.
//   NULL if a 1 GB (PDPTE bit 7) or 2 MB (PDE bit 7) large page is
//   encountered — large pages collapse two levels of the walk, so no
//   4 KB leaf PTE exists.  VMware sometimes maps NonPagedPool VAs with
//   2 MB PDEs; callers must use a System-PTE-backed VA to avoid this.
//   See GvMapMmioRange: MmAllocateMappingAddress guarantees 4 KB PTEs.
//
// Must be called at PASSIVE_LEVEL (MmGetVirtualForPhysical requirement).
//
static PULONG64
FindPteForVa(_In_ PVOID Va)
{
    PAGED_CODE();

    const ULONG64 PFN_MASK = PTE_PFN_MASK;
    const ULONG64 va64     = (ULONG64)Va;

    PHYSICAL_ADDRESS pa  = { 0 };
    PULONG64         pEntry;

    //
    // ── Level 1: PML4  (VA bits [47:39], 512 GB per entry) ──────────────────
    //
    ULONG64 cr3 = __readcr3() & PFN_MASK;

    ULONG64 idx = (va64 >> 39) & 0x1FF;
    pa.QuadPart = (LONGLONG)(cr3 + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & PTE_PRESENT))  return NULL;
    ULONG64 pml4e = *pEntry;

    //
    // ── Level 2: PDPT  (VA bits [38:30], 1 GB per entry) ───────────────────
    //
    idx = (va64 >> 30) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pml4e & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & PTE_PRESENT)) return NULL;
    ULONG64 pdpte = *pEntry;
    if (pdpte & (1ULL << 7))                 return NULL;   // 1 GB page — no PT level

    //
    // ── Level 3: PD  (VA bits [29:21], 2 MB per entry) ─────────────────────
    //
    idx = (va64 >> 21) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pdpte & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    if (!pEntry || !(*pEntry & PTE_PRESENT)) return NULL;
    ULONG64 pde = *pEntry;
    if (pde & (1ULL << 7))                   return NULL;   // 2 MB page — no PT level

    //
    // ── Level 4: PT  (VA bits [20:12], 4 KB per entry) ─────────────────────
    //
    idx = (va64 >> 12) & 0x1FF;
    pa.QuadPart = (LONGLONG)((pde & PFN_MASK) + idx * 8);
    pEntry = (PULONG64)MmGetVirtualForPhysical(pa);
    return pEntry;   // pointer to the leaf PTE; caller reads / writes it directly
}

// =============================================================================
// GvMapMmioRange
// =============================================================================

//
// Creates a kernel virtual mapping for the physical MMIO range
// [PhysBase, PhysBase + SizeBytes) using the following steps:
//
//   1. Validate inputs and resolve the caching type to a PAT entry index by
//      scanning the IA32_PAT MSR.  If the requested type is absent the
//      function falls back to UC-minus (PAT_TYPE_UCM), which in combination
//      with a WC MTRR still produces write-combining behaviour.
//
//   2. Reserve a contiguous kernel virtual address range from NonPagedPool.
//      For allocations >= PAGE_SIZE Windows guarantees the returned VA is
//      page-aligned (large-pool code path).
//
//   3. For every page in the range:
//        a. Walk PML4 → PDPT → PD → PT via FindPteForVa.
//        b. Save the original PTE value (holds the pool's backing PFN).
//        c. Write a new PTE:  MMIO_PFN | P | R/W | NX | caching_bits.
//        d. Execute INVLPG on the page's VA to flush this CPU's TLB entry.
//
//   4. Issue a compiler barrier (_ReadWriteBarrier) to prevent the compiler
//      from reordering any store across the PTE writes.
//
// On any per-page failure the function unwinds all previously patched PTEs
// and returns without leaking resources.
//
NTSTATUS
GvMapMmioRange(
    _In_  ULONG64           PhysBase,
    _In_  SIZE_T            SizeBytes,
    _In_  GV_CACHE_TYPE     CacheType,
    _Out_ PGV_MMIO_MAPPING *OutMapping)
{
    PAGED_CODE();

    if (!OutMapping)
        return STATUS_INVALID_PARAMETER;

    *OutMapping = NULL;

    //
    // PCI BARs are always 4 KB-aligned.  Reject misaligned bases early to
    // avoid silently producing an incorrect mapping.
    //
    if (PhysBase & 0xFFFULL)
    {
        DbgPrint("[GreenVisor][mmio] PhysBase 0x%016llX is not 4 KB-aligned.\n",
                 PhysBase);
        return STATUS_INVALID_PARAMETER;
    }

    if (!SizeBytes)
        return STATUS_INVALID_PARAMETER;

    SIZE_T alignedSize = ROUND_TO_PAGES(SizeBytes);
    ULONG  pageCount   = (ULONG)(alignedSize / PAGE_SIZE);

    //
    // ── Step 1: Resolve the requested caching type in the PAT MSR ───────────
    //
    UCHAR patMemType;
    switch (CacheType)
    {
    case GvCacheWriteBack:    patMemType = PAT_TYPE_WB; break;
    case GvCacheWriteCombine: patMemType = PAT_TYPE_WC; break;
    default:
        DbgPrint("[GreenVisor][mmio] Unknown CacheType %d.\n", (int)CacheType);
        return STATUS_INVALID_PARAMETER;
    }

    INT patIndex = FindPatIndexForType(patMemType);
    if (patIndex < 0)
    {
        //
        // The requested type is absent — firmware did not program the PAT to
        // the standard Windows convention.  UC-minus allows MTRR to promote
        // to WC if the range is covered by a WC MTRR region.
        //
        DbgPrint("[GreenVisor][mmio] PAT type 0x%02X not found in IA32_PAT; "
                 "falling back to UC-minus.\n", patMemType);

        patIndex = FindPatIndexForType(PAT_TYPE_UCM);
        if (patIndex < 0)
        {
            DbgPrint("[GreenVisor][mmio] UC-minus also absent from PAT MSR.\n");
            return STATUS_NOT_SUPPORTED;
        }
    }

    ULONG64 cachingBits = PatIndexToPteBits(patIndex);

    DbgPrint("[GreenVisor][mmio] MAP  PhysBase=0x%016llX  size=%zu  pages=%u  "
             "PAT[%d]=0x%02X  cacheBits=0x%llX\n",
             PhysBase, alignedSize, pageCount, patIndex, patMemType, cachingBits);

    //
    // ── Step 2: Reserve a virtual address range from System PTE space ─────────
    //
    // MmAllocateMappingAddress carves a range from the kernel's System PTE
    // region (x64: ~0xFFFFF680`00000000).  Unlike NonPagedPool, System PTE
    // space is ALWAYS backed by pre-allocated 4 KB page-table pages — the
    // kernel never uses 2 MB PDEs here.  FindPteForVa therefore finds valid
    // leaf PTEs for every page (initially zero / not-present), and we can
    // overwrite them directly with the MMIO frame's PFN.
    //
    // ExAllocatePool2 for large allocations (> ~512 KB) takes the large-pool
    // path, which Windows backs with 2 MB PDEs on modern builds — this is the
    // root cause of the "PTE walk failed for page 0" failure.
    //
    PVOID baseVa = MmAllocateMappingAddress(alignedSize, GV_MMIO_TAG);
    if (!baseVa)
    {
        DbgPrint("[GreenVisor][mmio] MmAllocateMappingAddress failed for %zu bytes.\n",
                 alignedSize);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NT_ASSERT(((ULONG64)baseVa & 0xFFF) == 0);

    //
    // ── Step 3: Allocate the mapping descriptor ──────────────────────────────
    //
    // The PteVas and OrigPtes arrays are embedded in the same allocation,
    // immediately after the GV_MMIO_MAPPING header.
    //
    SIZE_T descSize = sizeof(GV_MMIO_MAPPING)
                    + (SIZE_T)pageCount * sizeof(PULONG64)   // PteVas[]
                    + (SIZE_T)pageCount * sizeof(ULONG64);   // OrigPtes[]

    PGV_MMIO_MAPPING mapping = (PGV_MMIO_MAPPING)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, descSize, GV_MMIO_TAG);

    if (!mapping)
    {
        ExFreePoolWithTag(baseVa, GV_MMIO_TAG);
        DbgPrint("[GreenVisor][mmio] Failed to allocate mapping descriptor.\n");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    mapping->BaseVa     = baseVa;
    mapping->MappedSize = alignedSize;
    mapping->PageCount  = pageCount;
    mapping->PteVas     = (PULONG64*)((PUCHAR)mapping + sizeof(GV_MMIO_MAPPING));
    mapping->OrigPtes   = (PULONG64)((PUCHAR)mapping->PteVas
                                     + (SIZE_T)pageCount * sizeof(PULONG64));

    //
    // ── Step 4: Walk each page, swap PTE ────────────────────────────────────
    //
    // New PTE layout for a 4 KB MMIO page:
    //
    //   bit  63      : NX  = 1  (MMIO space is never executed)
    //   bits [51:12] : PFN of the MMIO physical frame
    //   bit   7      : PAT = (patIndex >> 2) & 1
    //   bit   4      : PCD = (patIndex >> 1) & 1
    //   bit   3      : PWT = (patIndex >> 0) & 1
    //   bit   1      : R/W = 1  (device registers need write access)
    //   bit   0      : P   = 1  (present)
    //
    ULONG64 pteBaseFlags = PTE_PRESENT | PTE_WRITE | PTE_NX | cachingBits;

    for (ULONG i = 0; i < pageCount; i++)
    {
        PVOID   pageVa    = (PVOID)((ULONG64)baseVa + (ULONG64)i * PAGE_SIZE);
        ULONG64 mmioFrame = PhysBase + (ULONG64)i * PAGE_SIZE;

        PULONG64 pteVa = FindPteForVa(pageVa);
        if (!pteVa)
        {
            //
            // PTE walk failed.  With MmAllocateMappingAddress this must not
            // happen: all PML4 / PDPT / PD entries for System PTE space are
            // pre-allocated by the kernel and are always 4 KB granularity.
            // If we still arrive here, the upper-level entries are absent or
            // a large page appeared unexpectedly — either way we cannot
            // proceed safely.
            //
            DbgPrint("[GreenVisor][mmio] Unexpected PTE walk failure for page "
                     "%u (VA=%p). Unwinding %u patched page(s).\n", i, pageVa, i);

            for (ULONG j = 0; j < i; j++)
            {
                *mapping->PteVas[j] = mapping->OrigPtes[j];
                __invlpg((PVOID)((ULONG64)baseVa + (ULONG64)j * PAGE_SIZE));
            }

            ExFreePoolWithTag(mapping,   GV_MMIO_TAG);
            MmFreeMappingAddress(baseVa, GV_MMIO_TAG);
            return STATUS_UNSUCCESSFUL;
        }

        mapping->PteVas[i]   = pteVa;
        mapping->OrigPtes[i] = *pteVa;

        //
        // Swap the PTE to the MMIO physical frame.
        // Aligned 64-bit stores are naturally atomic on x64 — no LOCK prefix
        // is needed for the write itself.
        //
        *pteVa = (mmioFrame & PTE_PFN_MASK) | pteBaseFlags;

        //
        // Flush this virtual address from the current CPU's TLB.
        //
        // ⚠  Multi-processor note: on an SMP system other CPUs may hold a
        //    stale TLB entry for this VA if they recently touched the pool
        //    page.  For complete correctness, broadcast an INVLPG IPI to all
        //    logical processors (e.g. via KeIpiGenericCall) after the loop.
        //    For a single-threaded driver-init path where no other CPU has
        //    mapped this pool VA since allocation, the local flush is
        //    sufficient.
        //
        __invlpg(pageVa);
    }

    //
    // Prevent the compiler from reordering any load/store across the PTE
    // write loop — pairing with the _ReadWriteBarrier in GvUnmapMmioRange.
    //
    _ReadWriteBarrier();

    DbgPrint("[GreenVisor][mmio] Mapped PA 0x%016llX + %zu bytes at VA %p  "
             "(PAT[%d] cacheBits=0x%llX)\n",
             PhysBase, alignedSize, baseVa, patIndex, cachingBits);

    *OutMapping = mapping;
    return STATUS_SUCCESS;
}

// =============================================================================
// GvUnmapMmioRange
// =============================================================================

//
// Tears down a mapping created by GvMapMmioRange:
//
//   1. For each page, restores the original PTE and executes INVLPG.
//   2. Issues _ReadWriteBarrier to order PTE restores against subsequent
//      memory operations.
//   3. Frees the pool VA range — the pool allocator sees the original PTEs
//      and its physical frames, so its accounting remains consistent.
//   4. Frees the mapping descriptor (which embeds the PteVas/OrigPtes arrays).
//
// After this function returns, Mapping is freed.  The caller must not
// access BaseVa or any field of the descriptor.
//
VOID
GvUnmapMmioRange(_In_ PGV_MMIO_MAPPING Mapping)
{
    PAGED_CODE();

    if (!Mapping)
        return;

    for (ULONG i = 0; i < Mapping->PageCount; i++)
    {
        if (!Mapping->PteVas[i])
            continue;

        *Mapping->PteVas[i] = Mapping->OrigPtes[i];

        PVOID pageVa = (PVOID)((ULONG64)Mapping->BaseVa + (ULONG64)i * PAGE_SIZE);
        __invlpg(pageVa);
    }

    _ReadWriteBarrier();

    DbgPrint("[GreenVisor][mmio] Unmapped VA %p  (%u pages restored).\n",
             Mapping->BaseVa, Mapping->PageCount);

    //
    // MmFreeMappingAddress releases the System PTE VA reservation.
    // The mapping descriptor (which embeds PteVas / OrigPtes) is a
    // regular NonPagedPool block — freed separately with ExFreePoolWithTag.
    //
    MmFreeMappingAddress(Mapping->BaseVa, GV_MMIO_TAG);
    ExFreePoolWithTag(Mapping,            GV_MMIO_TAG);
}
