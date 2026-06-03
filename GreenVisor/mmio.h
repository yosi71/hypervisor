#pragma once
#include <ntddk.h>

// =============================================================================
// GvMapMmioRange / GvUnmapMmioRange
//
// Manual 4-level x64 page-table walk (PML4 → PDPT → PD → PTE) that creates
// a kernel virtual mapping for a physical MMIO range found via a PCI BAR scan.
//
// Design notes:
//   • Virtual address space is obtained from NonPagedPool; PTEs are swapped to
//     point at the MMIO physical frames with the requested PAT memory type.
//   • GvUnmapMmioRange restores the original PTEs before freeing, so the pool
//     allocator sees consistent state.
//   • Must be called at PASSIVE_LEVEL (MmGetVirtualForPhysical restriction).
//   • For multi-processor deployments the caller should issue an IPI-based
//     TLB shootdown after mapping (e.g. KeIpiGenericCall + __invlpg); this
//     implementation flushes only the calling CPU.
// =============================================================================

typedef enum _GV_CACHE_TYPE
{
    GvCacheWriteBack    = 0,   // PAT type WB (0x06)
    GvCacheWriteCombine = 1,   // PAT type WC (0x01)
} GV_CACHE_TYPE;

//
// Opaque descriptor returned by GvMapMmioRange.
// Treat as read-only; pass intact to GvUnmapMmioRange.
//
// Memory layout of the heap block:
//   [GV_MMIO_MAPPING header]
//   [PULONG64 PteVas[PageCount]]
//   [ULONG64  OrigPtes[PageCount]]
//
typedef struct _GV_MMIO_MAPPING
{
    PVOID    BaseVa;      // first usable byte of the virtual mapping
    SIZE_T   MappedSize;  // byte length; always a multiple of PAGE_SIZE
    ULONG    PageCount;   // number of 4 KB pages
    PULONG64 *PteVas;     // [PageCount] kernel VA of each leaf PTE
    PULONG64 OrigPtes;    // [PageCount] saved original PTE values
} GV_MMIO_MAPPING, *PGV_MMIO_MAPPING;

//
// Maps [PhysBase, PhysBase + SizeBytes) into kernel virtual address space.
// PhysBase must be 4 KB-aligned (PCI BARs always satisfy this).
// SizeBytes is rounded up to the nearest PAGE_SIZE.
//
// On success sets *OutMapping and returns STATUS_SUCCESS.
// On failure *OutMapping is NULL; no resources are leaked.
//
NTSTATUS GvMapMmioRange(
    _In_  ULONG64           PhysBase,
    _In_  SIZE_T            SizeBytes,
    _In_  GV_CACHE_TYPE     CacheType,
    _Out_ PGV_MMIO_MAPPING *OutMapping);

//
// Restores original PTEs, flushes TLB entries, and frees all resources.
// After return, Mapping is invalid — do not dereference.
//
VOID GvUnmapMmioRange(_In_ PGV_MMIO_MAPPING Mapping);
