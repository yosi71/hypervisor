#pragma once

#include <ntddk.h>
#include "vmx.h"
#include "vmcs.h"

// =============================================================================
// EPT Permission and Attribute Bits  (Intel SDM Vol. 3C §28.2.2)
// =============================================================================

#define EPT_READ            (1ULL << 0)
#define EPT_WRITE           (1ULL << 1)
#define EPT_EXECUTE         (1ULL << 2)
#define EPT_RWX             (EPT_READ | EPT_WRITE | EPT_EXECUTE)

#define EPT_MEMTYPE_UC      (0ULL << 3)   // Uncacheable — MMIO / device memory (matches UC MTRR)
#define EPT_MEMTYPE_WB      (6ULL << 3)   // Write-Back — normal system RAM
#define EPT_LARGE_PAGE      (1ULL << 7)   // 2 MB large page flag in PDE

//
// Physical-address mask for EPT entries: only bits [51:12] carry the PFN.
// Masking before OR-ing with permission flags prevents reserved-bit faults.
//
#define EPT_PHYS_MASK       0x000FFFFFFFFFF000ULL

// EPTP field constants  (SDM Vol. 3C §24.6.11)
#define EPT_WALK_LENGTH     (3ULL << 3)   // 4-level walk: walk length - 1 = 3
#define EPT_MEMTYPE_WB_VAL  6ULL          // Write-Back type for EPT paging structures

// Layout within the single contiguous EPT allocation
#define EPT_TABLE_SIZE      4096UL
#define EPT_ENTRIES         512UL
#define EPT_PML4_PAGE       0UL
#define EPT_PDPT_PAGE       1UL
#define EPT_PD_PAGE(i)      (2UL + (i))
#define EPT_TOTAL_PAGES     (2UL + EPT_ENTRIES)   // 514 pages = PML4 + PDPT + 512 PDs

// =============================================================================
// EPT Paging-Structure Entry Types  (SDM §28.2.2 – §28.2.5)
// =============================================================================

//
// EPT PML4E — covers 512 GB; points to an EPT PDPT.
//
typedef union _EPT_PML4E
{
    ULONG64 Value;
    struct
    {
        ULONG64 ReadAccess      : 1;   // Bit  0
        ULONG64 WriteAccess     : 1;   // Bit  1
        ULONG64 ExecuteAccess   : 1;   // Bit  2
        ULONG64 Reserved1       : 5;   // Bits  7:3
        ULONG64 Accessed        : 1;   // Bit  8
        ULONG64 Reserved2       : 3;   // Bits 11:9
        ULONG64 PageFrameNumber : 40;  // Bits 51:12  (PA of PDPT >> 12)
        ULONG64 Reserved3       : 12;  // Bits 63:52
    };
} EPT_PML4E, *PEPT_PML4E;

//
// EPT PDPTE — covers 1 GB; LargePage=0 points to a PD,
//             LargePage=1 maps a 1 GB page (not used here).
//
typedef union _EPT_PDPTE
{
    ULONG64 Value;
    struct
    {
        ULONG64 ReadAccess      : 1;   // Bit  0
        ULONG64 WriteAccess     : 1;   // Bit  1
        ULONG64 ExecuteAccess   : 1;   // Bit  2
        ULONG64 Reserved1       : 4;   // Bits  6:3
        ULONG64 LargePage       : 1;   // Bit  7  (1 = 1 GB page)
        ULONG64 Reserved2       : 4;   // Bits 11:8
        ULONG64 PageFrameNumber : 40;  // Bits 51:12  (PA of PD >> 12)
        ULONG64 Reserved3       : 12;  // Bits 63:52
    };
} EPT_PDPTE, *PEPT_PDPTE;

//
// EPT PDE — LargePage=1: identity-maps one 2 MB frame (used here).
//           LargePage=0: points to a 4 KB EPT PT (not used here).
//
typedef union _EPT_PDE
{
    ULONG64 Value;
    struct
    {
        ULONG64 ReadAccess      : 1;   // Bit  0
        ULONG64 WriteAccess     : 1;   // Bit  1
        ULONG64 ExecuteAccess   : 1;   // Bit  2
        ULONG64 MemoryType      : 3;   // Bits  5:3  (EPT memory type for this page)
        ULONG64 IgnorePat       : 1;   // Bit  6
        ULONG64 LargePage       : 1;   // Bit  7  (must be 1 for 2 MB)
        ULONG64 Accessed        : 1;   // Bit  8
        ULONG64 Dirty           : 1;   // Bit  9
        ULONG64 Reserved1       : 11;  // Bits 20:10
        ULONG64 PageFrameNumber : 31;  // Bits 51:21  (2 MB-aligned PA >> 21)
        ULONG64 Reserved2       : 11;  // Bits 62:52
        ULONG64 SuppressVe      : 1;   // Bit 63
    };
} EPT_PDE, *PEPT_PDE;

//
// EPT PTE — maps a single 4 KB page (defined for completeness;
//           not populated in the Phase 5 identity map).
//
typedef union _EPT_PTE
{
    ULONG64 Value;
    struct
    {
        ULONG64 ReadAccess      : 1;   // Bit  0
        ULONG64 WriteAccess     : 1;   // Bit  1
        ULONG64 ExecuteAccess   : 1;   // Bit  2
        ULONG64 MemoryType      : 3;   // Bits  5:3
        ULONG64 IgnorePat       : 1;   // Bit  6
        ULONG64 Reserved1       : 1;   // Bit  7
        ULONG64 Accessed        : 1;   // Bit  8
        ULONG64 Dirty           : 1;   // Bit  9
        ULONG64 Reserved2       : 2;   // Bits 11:10
        ULONG64 PageFrameNumber : 40;  // Bits 51:12  (PA >> 12)
        ULONG64 Reserved3       : 11;  // Bits 62:52
        ULONG64 SuppressVe      : 1;   // Bit 63
    };
} EPT_PTE, *PEPT_PTE;

// =============================================================================
// INVEPT Descriptor  (SDM Vol. 3C §30.3 INVEPT)
// =============================================================================

typedef struct _INVEPT_DESCRIPTOR
{
    ULONG64 EptPointer;  // EPTP value for single-context invalidation
    ULONG64 Reserved;    // Must be zero
} INVEPT_DESCRIPTOR, *PINVEPT_DESCRIPTOR;

// =============================================================================
// EPT Function Declarations  (ept.cpp)
// =============================================================================

NTSTATUS InitializeEpt(_Inout_ PVMX_PER_PROCESSOR_STATE State);
VOID     FreeEpt(_Inout_ PVMX_PER_PROCESSOR_STATE State);

//
// Splits the 2 MB EPT large page covering PhysAddr into 512 × 4 KB PTEs,
// enabling per-page permission control. Callable only at PASSIVE_LEVEL.
//
NTSTATUS SplitLargePage(_Inout_ PVMX_PER_PROCESSOR_STATE State,
                       _In_    ULONG64                  PhysAddr);

//
// Protects every 4 KB page in [DriverBase, DriverBase+RegionSize) using an
// EPT read/execute split:
//   - Real page  → Execute-only  (no Read/Write)
//   - Shadow page → Read/Write-only (zeroed; no Execute)
//
// HandleEptViolation swaps between them transparently on each access.
// Must be called at PASSIVE_LEVEL before VMLAUNCH.
//
NTSTATUS ProtectDriverMemory(_In_ PVMX_PER_PROCESSOR_STATE State,
                             _In_ PVOID  DriverBase,
                             _In_ SIZE_T RegionSize);

//
// GvHookOverlayPage
//
// Installs an EPT overlay-hijack hook (HookType 1) on a single 4 KB guest
// physical page:
//
//   Read  access → OSD shadow page (guest/GPU reads our rendered overlay)
//   Write access → real page       (target app writes go to its own buffer)
//
// TargetGpa    — guest physical address of the Discord overlay surface page.
// OsdPhysical  — physical address of our OSD buffer page (must be 4 KB-aligned,
//                NonPagedPoolNx, live for the hypervisor lifetime).
// OsdVirtual   — kernel VA of the same OSD buffer page.
//
// Must be called at PASSIVE_LEVEL before VMLAUNCH.
//
NTSTATUS GvHookOverlayPage(_In_ PVMX_PER_PROCESSOR_STATE State,
                            _In_ ULONG64                  TargetGpa,
                            _In_ ULONG64                  OsdPhysical,
                            _In_ PVOID                    OsdVirtual,
                            _In_ ULONG64                  PixelOffset);

//
// VM-exit handler for EXIT_REASON_EPT_VIOLATION (reason 48).
// Logs the faulting GPA/qualification. Non-paged — called at VM-exit IRQL.
//
VOID HandleEptViolation(_In_ PGUEST_CONTEXT Context);

//
// VM-exit handler for EXIT_REASON_EPT_MISCONFIGURATION (reason 49).
// Repairs invalid EPT entries (e.g. write-only W=1,R=0 per SDM §28.2.3).
// Non-paged — called at VM-exit IRQL.
//
VOID HandleEptMisconfiguration(VOID);

//
// Walks the x64 guest page tables rooted at Cr3 to translate a guest
// virtual address to its guest/host physical address.
//
// Handles 4 KB, 2 MB (PS bit in PDE), and 1 GB (PS bit in PDPTE) pages.
// Uses the per-CPU physical scratch window (State->PhysScratchPteVa) to
// read page-table frames via PTE-swap + INVLPG — safe for user-mode PT
// pages that MmGetVirtualForPhysical cannot map.
// Returns 0 if any level is not-present or the scratch window is missing.
//
// Non-paged — safe to call from VMX root mode at any IRQL.
//
ULONG64 TranslateVirtualToPhysical(_In_ PVMX_PER_PROCESSOR_STATE State,
                                   _In_ ULONG64                  Cr3,
                                   _In_ ULONG64                  Va);

//
// Read/write a contiguous range of bytes through the per-CPU physical
// scratch window.  The physical address range must not cross a 4 KB page
// boundary (callers are responsible for splitting at page boundaries).
// Safe at VMX root mode — only uses PTE-swap, INVLPG, and byte copies.
//
VOID PhysReadBytes(_In_  PVMX_PER_PROCESSOR_STATE State,
                   _In_  ULONG64                  PhysAddr,
                   _Out_ PVOID                    Buffer,
                   _In_  ULONG                    Size);

VOID PhysWriteBytes(_In_ PVMX_PER_PROCESSOR_STATE State,
                    _In_ ULONG64                  PhysAddr,
                    _In_ const VOID*              Buffer,
                    _In_ ULONG                    Size);

//
// Executes the INVEPT instruction to invalidate EPT-derived TLB entries.
// Non-paged (implemented in exit_handler.asm).
//
extern "C" VOID AsmInvEpt(_In_ ULONG64           Type,
                          _In_ PINVEPT_DESCRIPTOR Descriptor);

// =============================================================================
// GvPhysPatternScan
//
// Scans a contiguous physical address range for a byte signature.
//
// Signature format — IDA-style space-separated hex tokens:
//   "48 8B 05 ? ? ? ? 48 89"
//   Both '?' and '??' are accepted as single-byte wildcards.
//   Tokens are separated by one or more space characters.
//
// patSize limit: GV_MAX_PATTERN_SIZE (256 bytes).
//
// On the first match, *OutMatch receives the physical address of the
// pattern's first byte and the function returns TRUE.
// Returns FALSE if the signature is empty, fails to parse, is longer than
// GV_MAX_PATTERN_SIZE, or no match is found within [PhysStart, PhysStart+ScanRange).
//
// VMX root safe: all working buffers are stack-allocated; no heap use.
// PhysReadBytes uses the per-CPU scratch-PTE window (RFLAGS.IF = 0 in VMX
// root), so this function must be called from VMX root mode only.
// At PASSIVE_LEVEL use MmMapIoSpace for physically-contiguous VA access.
//
// =============================================================================
// GvEnumProcessesPhysical
//
// Walks the Windows EPROCESS ActiveProcessLinks circular list in physical
// memory and populates an array of GV_PROCESS_ENTRY records.
//
// Operates entirely in VMX-root mode: no exported kernel APIs are called,
// no IAT dependencies, no page faults possible.  Uses only
// TranslateVirtualToPhysical + PhysReadBytes via the per-CPU scratch-PTE
// window, driven by the per-build offsets in g_EprocOffsets.
//
// Parameters:
//   State      — per-CPU VMX state (scratch-PTE window must be initialised).
//   Entries    — caller-supplied output array; must hold at least MaxEntries.
//   MaxEntries — capacity of Entries[]; enumeration stops when this is full.
//
// Returns the number of entries written (0 on any early-exit condition).
// The System process (PID 4) is included as the first entry.
// =============================================================================

// =============================================================================
// EPROCESS walking types and globals — consumed by GvEnumProcessesPhysical
// =============================================================================

//
// Per-build EPROCESS field offsets populated by DriverEntry from the Windows
// build number (NtBuildNumber read from KUSER_SHARED_DATA+0x260).  Consumed at
// VMX root time — never modified after init.
//
// DirectoryTableBase lives inside _KPROCESS (EPROCESS+0), so its offset is
// always 0x028 across supported builds.  The other fields shift when Microsoft
// extends _KPROCESS or inserts new fields before them.
//
typedef struct _GV_EPROCESS_OFFSETS
{
    ULONG64 DirectoryTableBase;   // KPROCESS+0x028 (stable)
    ULONG64 UniqueProcessId;
    ULONG64 ActiveProcessLinks;   // .Flink — used as list cursor
    ULONG64 SectionBaseAddress;   // == ImageBase for user processes
    ULONG64 PebBaseAddress;
    ULONG64 ImageFileName;        // CHAR[15] — short process name (e.g. "System")
    ULONG   OsBuildNumber;        // copy of NtBuildNumber for diagnostics
} GV_EPROCESS_OFFSETS, *PGV_EPROCESS_OFFSETS;

//
// VA of the System (PID 4) EPROCESS — head of ActiveProcessLinks.
// Populated by DriverEntry (Stage 3) before VMLAUNCH.
//
extern "C" ULONG64 g_SystemProcessEproc;

//
// CR3 of the kernel address space (System process DirectoryTableBase).
// Used by GvEnumProcessesPhysical to translate kernel virtual addresses.
//
extern "C" ULONG64 g_KernelCr3;

//
// Per-build EPROCESS field offsets set by DriverEntry before VMLAUNCH.
//
extern "C" GV_EPROCESS_OFFSETS g_EprocOffsets;

#define GV_IMAGE_NAME_LEN  16   // EPROCESS.ImageFileName: 15 chars + null

typedef struct _GV_PROCESS_ENTRY
{
    ULONG64 Pid;
    ULONG64 DirectoryTableBase;               // CR3, PCID bits stripped
    CHAR    ImageFileName[GV_IMAGE_NAME_LEN]; // null-terminated short name
} GV_PROCESS_ENTRY, *PGV_PROCESS_ENTRY;

ULONG GvEnumProcessesPhysical(_In_  PVMX_PER_PROCESSOR_STATE State,
                               _Out_ PGV_PROCESS_ENTRY        Entries,
                               _In_  ULONG                    MaxEntries);

//
// Read an arbitrary number of bytes from a guest virtual address.
//
// Cr3    — DirectoryTableBase of the target process (KPROCESS+0x028),
//           stripped of PCID/flag bits before use.
// Va     — guest virtual address to read from.
// Buffer — host-side destination buffer (must be Size bytes or larger).
// Size   — number of bytes to read; must be > 0.
//
// Internally calls TranslateVirtualToPhysical for every page boundary
// crossed, so multi-page reads are handled correctly.
// Returns TRUE on success; FALSE if any translation fails (page not
// present, bad CR3, or scratch window unavailable).
//
// VMX root safe: no heap use, no IRQL change.
//
BOOLEAN GvReadGuestVirtual(_In_  PVMX_PER_PROCESSOR_STATE State,
                           _In_  ULONG64                  Cr3,
                           _In_  ULONG64                  Va,
                           _Out_ PVOID                    Buffer,
                           _In_  ULONG                    Size);

#define GV_MAX_PATTERN_SIZE  256

BOOLEAN GvPhysPatternScan(_In_  PVMX_PER_PROCESSOR_STATE State,
                          _In_  ULONG64                  PhysStart,
                          _In_  SIZE_T                   ScanRange,
                          _In_  const CHAR*              Signature,
                          _Out_ PULONG64                 OutMatch);

//
// High-performance physical memory pattern scanner.
//
// Searches [PhysStart, PhysStart + ScanRange) for a byte sequence described
// by a raw pattern buffer and a same-length mask string:
//   Mask[i] == 'x'  → Pattern[i] must match exactly.
//   Mask[i] == '?'  → byte is a wildcard; any value matches.
//
// Uses a Boyer-Moore-Horspool bad-character table for O(n/m) average-case
// performance when the last pattern byte is non-wildcard, and falls back to
// a linear scan otherwise.  Page boundaries (4 KB) are handled transparently
// via a (PatternLen-1)-byte overlap buffer between successive page reads.
//
// PatternLen must be > 0 and <= GV_MAX_PATTERN_SIZE.
//
// On the first match *OutMatch receives the physical address of Pattern[0].
// Returns FALSE if PatternLen is out of range or no match is found.
//
// VMX root safe: all buffers are stack-allocated; uses only PhysReadBytes.
//
BOOLEAN GvFindPatternPhysical(_In_  PVMX_PER_PROCESSOR_STATE State,
                               _In_  ULONG64                  PhysStart,
                               _In_  SIZE_T                   ScanRange,
                               _In_  const UCHAR*             Pattern,
                               _In_  const CHAR*              Mask,
                               _In_  ULONG                    PatternLen,
                               _Out_ PULONG64                 OutMatch);

//
// RIP-relative displacement resolver.
//
// Many x86-64 signatures identify instructions of the form:
//   48 8B 05 XX XX XX XX     MOV RAX, [RIP + disp32]
//   4C 8D 0D XX XX XX XX     LEA R9,  [RIP + disp32]
//
// Given the guest virtual address of the instruction's first byte (MatchVa),
// the total instruction length (InstrLen), and the byte offset of the 4-byte
// signed displacement within the instruction (DispOffset), this function:
//   1. Reads the little-endian INT32 at MatchVa + DispOffset via GvReadGuestVirtual.
//   2. Returns  (MatchVa + InstrLen) + disp32  — the pointer the instruction
//      encodes at runtime.
//
// Returns 0 if the virtual-to-physical translation or memory read fails.
//
// VMX root safe: no heap use, no IRQL change.
//
ULONG64 GvResolveRipRelative(_In_ PVMX_PER_PROCESSOR_STATE State,
                              _In_ ULONG64                  Cr3,
                              _In_ ULONG64                  MatchVa,
                              _In_ ULONG                    InstrLen,
                              _In_ ULONG                    DispOffset);

// =============================================================================
// 3D-to-2D Projection Utilities  (ept.cpp)
//
// All geometric values use 16.16 signed fixed-point arithmetic: an integer N
// represents the real number N / GV_PROJ_SCALE.  LONG64 intermediates are
// used throughout to keep every operation overflow-free for:
//   World coordinates  up to ±16 383  → raw integer ±0x3FFF_0000
//   Matrix elements    up to ±1 000   → raw integer ±0x03E8_0000
//   Worst-case dot product sum ≈ 2.6 × 10¹⁷  <<  LONG64_MAX ≈ 9.2 × 10¹⁸
//
// No floating-point instructions are emitted; the FPU state is never
// touched, keeping VM-exit overhead to a minimum.
// =============================================================================

#define GV_PROJ_SHIFT  16
#define GV_PROJ_SCALE  (1L << GV_PROJ_SHIFT)    // 65 536  —  1.0 in Q16.16

//
// 3D world-space position in 16.16 fixed-point.
//
typedef struct _GV_VEC3
{
    LONG X;
    LONG Y;
    LONG Z;
} GV_VEC3, *PGV_VEC3;

//
// 2D pixel-space output from GvProjectWorldToScreen.
// May lie outside [0, Width) × [0, Height) for off-screen points that are
// still in front of the camera; callers must bounds-check before drawing.
//
typedef struct _GV_SCREEN_POS
{
    LONG X;   // pixel column  (0 = left edge)
    LONG Y;   // pixel row     (0 = top edge)
} GV_SCREEN_POS, *PGV_SCREEN_POS;

//
// Row-major 4×4 View-Projection matrix in 16.16 fixed-point.
// M[row][col].  Clip-space result: Clip = M × [X Y Z 1]ᵀ
//
typedef struct _GV_MATRIX4X4
{
    LONG M[4][4];
} GV_MATRIX4X4, *PGV_MATRIX4X4;

//
// Multiplies a 3D world-space vector (implicit W = 1) by a 4×4 matrix and
// writes the resulting homogeneous clip-space vector to Clip[4].
// All inputs and outputs are 16.16 fixed-point.
//
VOID GvMultiplyVec3ByMatrix(_In_  const GV_VEC3*      Vec,
                             _In_  const GV_MATRIX4X4* Mat,
                             _Out_ LONG                Clip[4]);

//
// Projects a 3D world-space position to 2D screen pixels.
//
// Returns TRUE  — point is in front of the near plane; *ScreenPos written.
// Returns FALSE — point is on or behind the camera; *ScreenPos not written.
//
// ScreenWidth / ScreenHeight are in pixels (e.g. 1920 / 1080).
//
BOOLEAN GvProjectWorldToScreen(_In_  const GV_VEC3*      WorldPos,
                                _In_  const GV_MATRIX4X4* ViewProj,
                                _In_  LONG                ScreenWidth,
                                _In_  LONG                ScreenHeight,
                                _Out_ PGV_SCREEN_POS      ScreenPos);

// =============================================================================
// Physical Memory Object Crawler — Entity Data Structures
// =============================================================================

//
// Standard Unreal Engine TArray<T*> header (16 bytes on 64-bit).
// DataPtr points to a contiguous buffer of pointer-sized elements.
//
typedef struct _GV_TARRAY_HEADER
{
    ULONG64 DataPtr;   // pointer to the element buffer
    LONG    Count;     // number of live elements
    LONG    Max;       // allocated capacity
} GV_TARRAY_HEADER, *PGV_TARRAY_HEADER;

//
// Game-specific pointer-chain offsets used to walk from GWorld to each
// actor's world-space FVector.  Fill from a PDB, Reclass, or dump analysis.
//
typedef struct _GV_ENTITY_OFFSETS
{
    ULONG64 WorldToPersistentLevel;    // UWorld          + offset → ULevel*
    ULONG64 LevelToActorArray;         // ULevel          + offset → TArray<AActor*>
    ULONG64 ActorToRootComponent;      // AActor          + offset → USceneComponent*
    ULONG64 RootComponentToPosition;   // USceneComponent + offset → FVector (3 × float)
} GV_ENTITY_OFFSETS, *PGV_ENTITY_OFFSETS;

//
// Per-entity output record.  WorldPos is in Q16.16; ScreenPos is in pixels.
//
typedef struct _GV_ENTITY_ENTRY
{
    GV_VEC3       WorldPos;    // Q16.16 world-space origin
    GV_SCREEN_POS ScreenPos;   // projected pixel coordinate
} GV_ENTITY_ENTRY, *PGV_ENTITY_ENTRY;

#define GV_MAX_ENTITIES  256

//
// Global output table written by GvUpdateEntityData each crawler pass.
// graphics.cpp reads Count and Entries[] to draw per-entity overlays.
//
typedef struct _GV_ENTITY_TABLE
{
    GV_ENTITY_ENTRY Entries[GV_MAX_ENTITIES];
    ULONG           Count;    // number of valid entries after the last update
} GV_ENTITY_TABLE, *PGV_ENTITY_TABLE;

//
// Global output table written by GvUpdateEntityData; read by the OSD renderer.
//
extern "C" GV_ENTITY_TABLE g_EntityTable;

//
// Physical Memory Object Crawler.
//
// Walks the guest virtual address space starting from GWorldVa:
//   GWorldVa → UWorld* → PersistentLevel* → TArray<AActor*>
//
// For every non-null actor pointer in the array, follows AActor →
// USceneComponent* → FVector to read the world-space position, converts it
// from IEEE 754 floats to Q16.16 fixed-point (FPU-free), and projects it to
// screen coordinates via GvProjectWorldToScreen.  Valid results are stored
// sequentially in g_EntityTable.Entries[]; g_EntityTable.Count is updated.
//
// All reads go through GvReadGuestVirtual — VMX-root safe, handles multi-page
// spans.  Invalid/null pointers at any chain link are silently skipped.
//
// Returns the number of entities written (= g_EntityTable.Count after call).
//
ULONG GvUpdateEntityData(_In_  PVMX_PER_PROCESSOR_STATE State,
                          _In_  ULONG64                  Cr3,
                          _In_  ULONG64                  GWorldVa,
                          _In_  const GV_ENTITY_OFFSETS* Offsets,
                          _In_  const GV_MATRIX4X4*      ViewProj,
                          _In_  LONG                     ScreenWidth,
                          _In_  LONG                     ScreenHeight);

// =============================================================================
// Physical Scratch-Window Primitives
// =============================================================================
//
// Safe at VMX root (HIGH_LEVEL, RFLAGS.IF=0).  All access goes through the
// per-CPU PhysScratchVa/PhysScratchPteVa PTE-swap mechanism — no calls to
// MmGetVirtualForPhysical (which cannot map user-mode frames) and no paged
// pool APIs.
//
// RFLAGS.IF=0 during the entire PTE-swap window guarantees that no other CPU
// context can observe the transient re-mapping.
//
// AsmInvlpg — INVLPG for a single VA (no MSVC intrinsic exists for this).
//
extern "C" VOID AsmInvlpg(_In_ PVOID Va);

//
// PhysReadBytes — copy `Size` bytes from physical address `PhysAddr` into
// `Buffer` using the scratch PTE window.
// The caller MUST ensure `PhysAddr + Size` does not cross a 4 KB page boundary.
//
VOID PhysReadBytes(
    _In_  PVMX_PER_PROCESSOR_STATE State,
    _In_  ULONG64                  PhysAddr,
    _Out_writes_bytes_(Size) PVOID  Buffer,
    _In_  ULONG                    Size);

//
// PhysWriteBytes — copy `Size` bytes from `Buffer` into physical address
// `PhysAddr` using the scratch PTE window.
// The caller MUST ensure `PhysAddr + Size` does not cross a 4 KB page boundary.
//
VOID PhysWriteBytes(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  PhysAddr,
    _In_reads_bytes_(Size) PVOID  Buffer,
    _In_ ULONG                    Size);

//
// TranslateVirtualToPhysical — walk the 4-level x64 page tables rooted at
// `Cr3` to translate `Va` to its physical address.
// Returns 0 if any level is not-present or if the scratch window is absent.
// Handles 1 GB and 2 MB large pages transparently.
//
ULONG64 TranslateVirtualToPhysical(
    _In_ PVMX_PER_PROCESSOR_STATE State,
    _In_ ULONG64                  Cr3,
    _In_ ULONG64                  Va);
